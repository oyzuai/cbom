//! .NET assemblies. Each one has a table of the members it uses from others
//! (ECMA-335, partition II), and .NET has one type for each algorithm.

use super::{
    algorithms::{bouncy_castle, hash, hmac, named, size, tls, Algorithm},
    without_end, Cryptography, Evidence, File, Occurrence, LIBRARY,
};
use crate::{Budget, SPENT};
use std::collections::BTreeMap;

/// The table of members, as the first byte of a reference to one.
const MEMBER: u32 = 0x0a00_0000;
const METHOD: u32 = 0x0600_0000;
const CRYPTOGRAPHY: &str = "System.Security.Cryptography";
const BOUNCY_CASTLE: &str = "Org.BouncyCastle.";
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
struct Member<'a> {
    namespace: &'a str,
    kind: &'a str,
    name: &'a str,
}

/// A method of the assembly itself.
struct Method<'a> {
    /// The number that code has for it.
    token: u32,
    /// It returns a cipher.
    gives_cipher: bool,
    kind: (&'a str, &'a str),
    name: &'a str,
    code: &'a [u8],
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
    /// The native libraries for cryptography that it calls.
    native: Vec<&'a str>,
    /// What it uses from others, by the number its code has for each.
    members: BTreeMap<u32, Member<'a>>,
    /// The highest of these numbers.
    last: u32,
    methods: Vec<Method<'a>>,
}

fn assembly<'a>(image: &Image<'a>, budget: &Budget) -> Option<Assembly<'a>> {
    let metadata = image.metadata;
    let mut at = 16 + u32_at(metadata, 12)?;
    let (mut tables, mut strings, mut blobs) = (None, None, None);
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
    // Whether the signature says that the method returns a cipher.
    let gives_cipher = |at: usize| {
        let signature = blobs?.get(read(at, blob)?..)?;
        let signature = signature.get(compressed(signature)?.0..)?;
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
        Some(space == CRYPTOGRAPHY && (kind == "SymmetricAlgorithm" || cipher(kind).is_some()))
    };
    let native = strings.split(|byte| *byte == 0).filter_map(|name| {
        let name = std::str::from_utf8(name).ok()?;
        // Without the ending, types are called so too, but not in small letters.
        let is = NATIVE.contains(&name)
            || name.contains('.') && NATIVE.contains(&&*name.to_ascii_lowercase());
        (is || NATIVE_STARTS.iter().any(|start| name.starts_with(start))).then_some(name)
    });
    let native: Vec<_> = native.take(8).collect();
    let mut broken = Broken::default();
    let mut members = BTreeMap::new();
    for row in 0..rows[0x0a] {
        let member = start(0x0a) + row * (parent + string + blob);
        let owner = read(member, parent)?;
        // Tag 1 is a type of another assembly.
        let (tag, index) = (owner & 7, owner >> 3);
        if tag != 1 {
            continue;
        }
        if index == 0 || index > rows[0x01] {
            return None;
        }
        let owner = start(0x01) + (index - 1) * widths[0x01] + scope;
        members.insert(
            MEMBER | (row as u32 + 1),
            Member {
                namespace: text(owner + string)?,
                kind: text(owner)?,
                name: text(member + parent)?,
            },
        );
    }
    // Each type names its first method, and has all up to the next type's.
    let first = |kind: usize| {
        let row = start(0x02) + kind * widths[0x02];
        let width = to(0, &[0x06]);
        read(row + widths[0x02] - width, width)
    };
    let mut methods = Vec::new();
    for kind in 0..rows[0x02] {
        let row = start(0x02) + kind * widths[0x02];
        let owner = (text(row + 4 + string)?, text(row + 4)?);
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
                    gives_cipher: gives_cipher(row + 8 + string).unwrap_or(false),
                    kind: owner,
                    name: text(row + 8)?,
                    code,
                }),
                None => broken.code = true,
            }
        }
    }
    Some(Assembly {
        broken,
        native,
        members,
        last: MEMBER | u32::try_from(rows[0x0a]).ok()?,
        methods,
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
    /// Another method is called, or passed on.
    Member(u32),
    /// A variable of the method is read, or set.
    Load(usize),
    Store(usize),
    Other,
    /// What stands here is no instruction, or only half of one.
    Broken,
}

/// The instructions of a method (ECMA-335, partition III).
fn steps(code: &[u8]) -> impl Iterator<Item = Step> + '_ {
    let mut at = 0;
    std::iter::from_fn(move || {
        if at >= code.len() {
            return None;
        }
        let read = step(code, at).filter(|(next, _)| *next <= code.len());
        let (next, step) = read.unwrap_or((code.len(), Step::Broken));
        at = next;
        Some(step)
    })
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
        0x06..=0x09 => (0, Step::Load(usize::from(opcode) - 0x06)),
        0x0a..=0x0d => (0, Step::Store(usize::from(opcode) - 0x0a)),
        0x11 => (1, Step::Load((*code.get(operand)?).into())),
        0x13 => (1, Step::Store((*code.get(operand)?).into())),
        0x0e..=0x10 | 0x12 | 0x2b..=0x37 | 0xde => (1, Step::Other),
        0x22 | 0x27 | 0x29 | 0x38..=0x44 | 0x70..=0x72 | 0x74 | 0x75 | 0x79 => (4, Step::Other),
        0x7b..=0x81 | 0x8c | 0x8d | 0x8f | 0xa3..=0xa5 | 0xc2 | 0xc6 | 0xd0 | 0xdd => {
            (4, Step::Other)
        }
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
    let image = Image::read(file.bytes).ok_or(DAMAGED)?;
    let assembly = assembly(&image, file.budget).ok_or(DAMAGED)?;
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
        into.missed(file.path, format!("names native libraries for cryptography, and what it asks them for is not read: {names}"));
    }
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
    for method in assembly.methods.iter().filter(|method| method.gives_cipher) {
        file.budget.spend(4 * method.code.len()).ok_or(SPENT)?;
        let mut ciphers = steps(method.code).filter_map(|step| match step {
            Step::Member(token) => {
                let member = assembly.members.get(&token)?;
                let makes = matches!(member.name, "Create" | ".ctor");
                (makes && member.namespace == CRYPTOGRAPHY).then(|| cipher(member.kind))?
            }
            _ => None,
        });
        if let Some(cipher) = ciphers.next() {
            if ciphers.all(|other| other == cipher) {
                made.insert(method.token, cipher);
            }
        }
    }
    for method in &assembly.methods {
        let ((space, kind), name) = (method.kind, method.name);
        // It contains every algorithm it offers, which says nothing about use.
        if space.starts_with(BOUNCY_CASTLE) {
            library = true;
            continue;
        }
        // Any number of methods can have the same code.
        file.budget
            .spend(4 * method.code.len() + space.len() + kind.len() + name.len())
            .ok_or(SPENT)?;
        let caller = match space {
            "" => format!("{kind}.{name}"),
            _ => format!("{space}.{kind}.{name}"),
        };
        let mut reader = Reader {
            into,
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
        };
        let mut number = None;
        // The numbers that each variable was set to, where each bit has a
        // meaning, and what the last instruction read of them.
        let mut variables = BTreeMap::new();
        let mut bits = 0;
        for step in steps(method.code) {
            broken |= step == Step::Broken;
            if let Step::Member(token) = step {
                if let Some(cipher) = made.get(&token) {
                    reader.cipher = Some(*cipher);
                }
                match assembly.members.get(&token) {
                    Some(member) => reader.member(member, number, bits),
                    None => broken |= token > assembly.last && token >> 24 == MEMBER >> 24,
                }
            }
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

/// These take the name of an algorithm, or make whichever is the default.
const CHOOSES: &[(&str, &str)] = &[
    ("AsymmetricAlgorithm", "Create"),
    ("CryptoConfig", "CreateFromName"),
    ("HMAC", "Create"),
    ("HashAlgorithm", "Create"),
    ("HashAlgorithmName", ".ctor"),
    ("HashAlgorithmName", "FromOid"),
    ("KeyedHashAlgorithm", "Create"),
    ("SymmetricAlgorithm", "Create"),
];

/// Types that stand for no algorithm, or whose members only sometimes do.
const NEUTRAL: &[&str] = &[
    "AsnEncodedData",
    "AsymmetricAlgorithm",
    "AuthenticationTagMismatchException",
    "CryptoConfig",
    "CryptoStream",
    "CryptographicException",
    "CryptographicOperations",
    "CryptographicUnexpectedOperationException",
    "CspParameters",
    "DSAParameters",
    "DeriveBytes",
    "ECCurve",
    "ECDiffieHellmanPublicKey",
    "ECParameters",
    "ECPoint",
    "FromBase64Transform",
    "HMAC",
    "HashAlgorithm",
    "HashAlgorithmName",
    "ICryptoTransform",
    "IncrementalHash",
    "KeySizes",
    "KeyedHashAlgorithm",
    "Oid",
    "OidCollection",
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

/// Reads one method, and remembers what belongs to a later call.
struct Reader<'a> {
    into: &'a mut Cryptography,
    place: Occurrence,
    /// A curve is named before the key that uses it.
    curve: Option<&'static str>,
    /// So is the digest that a key is derived with.
    digest: Option<&'static str>,
    /// The mode is set on a cipher that was made before.
    cipher: Option<Algorithm>,
}

impl Reader<'_> {
    /// `number` is the one that was written right before the call, and `bits`
    /// those that can be set in it, also when it is in a variable.
    fn member(&mut self, member: &Member, number: Option<i32>, bits: i32) {
        let Member {
            namespace,
            kind,
            name,
        } = *member;
        let tail = name.strip_prefix("get_").unwrap_or(name);
        let known = match (namespace, kind) {
            (_, "NamedCurves") => {
                self.curve = super::algorithms::curve(tail);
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
                let cipher = self.cipher;
                mode.and_then(|mode| Some(cipher?.in_mode(mode)))
            }
            (CRYPTOGRAPHY, _) => algorithm(kind, name),
            ("System.Net.Security", "SslStream") => Some(tls()),
            ("System.Net.Security", _) if name == "set_EnabledSslProtocols" => Some(tls()),
            ("System.Net", "ServicePointManager") if name == "set_SecurityProtocol" => Some(tls()),
            (space, _) if space.starts_with(BOUNCY_CASTLE) => {
                bouncy_castle(kind).map(|(algorithm, _)| algorithm)
            }
            _ => None,
        };
        let Some(algorithm) = known else {
            if namespace == CRYPTOGRAPHY {
                let path = &self.place.location;
                if CHOOSES.contains(&(kind, name)) {
                    let reason = "an algorithm is chosen by its name when it runs";
                    self.into.missed(path, reason);
                } else if !NEUTRAL.contains(&kind) {
                    let reason = format!("uses .NET's {kind}, which is not known");
                    self.into.missed(path, reason);
                }
            }
            return;
        };
        let makes = matches!(name, "Create" | ".ctor");
        let digest = match (kind, name) {
            ("HashAlgorithmName", _) => None,
            _ => self.digest.take(),
        };
        let parameter = match algorithm.name {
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
        let finding = self
            .into
            .found(algorithm.with(parameter), function(name), place);
        if matches!(name, "set_EnabledSslProtocols" | "set_SecurityProtocol") {
            finding.versions.extend(versions(bits));
        }
    }
}

/// The bits of `SslProtocols`.
fn versions(bits: i32) -> impl Iterator<Item = &'static str> {
    [
        (0x30, "SSL 3.0"),
        (0xc0, "1.0"),
        (0x300, "1.1"),
        (0xc00, "1.2"),
        (0x3000, "1.3"),
    ]
    .into_iter()
    .filter(move |(bit, _)| bits & bit != 0)
    .map(|(_, version)| version)
}

fn algorithm(kind: &str, member: &str) -> Option<Algorithm> {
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
        "Aes" | "Rijndael" => "AES",
        "AesCcm" => "AES-CCM",
        "AesGcm" => "AES-GCM",
        "ChaCha20Poly1305" => "ChaCha20-Poly1305",
        "DES" => "DES",
        "DSA" => "DSA",
        "ECDiffieHellman" => "ECDH",
        "ECDsa" => "ECDSA",
        "HKDF" => "HKDF",
        "MLDsa" => "ML-DSA",
        "MLKem" => "ML-KEM",
        "RC2" => "RC2",
        "RSA" => "RSA",
        "RSAEncryptionPadding" if mode("Oaep") => "RSAES-OAEP",
        "RSAEncryptionPadding" if mode("Pkcs1") => "RSAES-PKCS1",
        "RSASignaturePadding" if mode("Pss") => "RSASSA-PSS",
        "RSASignaturePadding" if mode("Pkcs1") => "RSASSA-PKCS1",
        "ProtectedData" | "ProtectedMemory" => "DPAPI",
        "Rfc2898DeriveBytes" => "PBKDF2",
        "SlhDsa" => "SLH-DSA",
        "TripleDES" => "3DES",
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
    use super::{steps, versions, Step};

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
    fn versions_are_bits() {
        assert_eq!(versions(0xc00 | 0x3000).collect::<Vec<_>>(), ["1.2", "1.3"]);
        assert_eq!(versions(0).count(), 0);
    }
}
