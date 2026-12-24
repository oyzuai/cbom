//! .NET assemblies. Each one has a table of the members it uses from others
//! (ECMA-335, partition II), and .NET has one type for each algorithm.

use super::{
    algorithms::{bouncy_castle, hash, hmac, named, size, tls, Algorithm},
    Cryptography, Evidence, File, Occurrence,
};
use std::collections::BTreeMap;

/// The table of members, as the first byte of a reference to one.
const MEMBER: u32 = 0x0a00_0000;
const DAMAGED: &str = "is not an assembly that can be read";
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
    kind: (&'a str, &'a str),
    name: &'a str,
    code: &'a [u8],
}

struct Assembly<'a> {
    /// What it uses from others, by the number its code has for each.
    members: BTreeMap<u32, Member<'a>>,
    methods: Vec<Method<'a>>,
}

fn assembly<'a>(image: &Image<'a>) -> Option<Assembly<'a>> {
    let metadata = image.metadata;
    let mut at = 16 + u32_at(metadata, 12)?;
    let (mut tables, mut strings) = (None, None);
    let streams = u16_at(metadata, at + 2)?;
    at += 4;
    for _ in 0..streams {
        let content = metadata.get(u32_at(metadata, at)?..)?;
        let name = metadata.get(at + 8..)?;
        let length = name.iter().position(|byte| *byte == 0)?;
        match &name[..length] {
            b"#~" => tables = Some(content),
            b"#Strings" => strings = Some(content),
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
        std::str::from_utf8(&text[..length]).ok()
    };
    let mut members = BTreeMap::new();
    for row in 0..rows[0x0a] {
        let member = start(0x0a) + row * (parent + string + blob);
        let owner = read(member, parent)?;
        // Tag 1 is a type of another assembly.
        let (tag, index) = (owner & 7, owner >> 3);
        if tag != 1 || index == 0 || index > rows[0x01] {
            continue;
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
            if let Some(code) = image.code(u32_at(tables, row)?) {
                methods.push(Method {
                    kind: owner,
                    name: text(row + 8)?,
                    code,
                });
            }
        }
    }
    Some(Assembly { members, methods })
}

/// What of a method's code is of interest here.
#[derive(Debug, PartialEq)]
enum Step {
    Number(i32),
    /// Another method is called, or passed on.
    Member(u32),
    Other,
}

/// The instructions of a method (ECMA-335, partition III).
fn steps(code: &[u8]) -> impl Iterator<Item = Step> + '_ {
    let mut at = 0;
    std::iter::from_fn(move || {
        let opcode = *code.get(at)?;
        let operand = at + 1;
        let (length, step) = match opcode {
            // Numbers from -1 to 8 have instructions of their own.
            0x15..=0x1e => (0, Step::Number(i32::from(opcode) - 0x16)),
            0x1f => (1, Step::Number((*code.get(operand)? as i8).into())),
            0x20 => (4, Step::Number(u32_at(code, operand)? as u32 as i32)),
            0x28 | 0x6f | 0x73 => (4, Step::Member(u32_at(code, operand)? as u32)),
            0x0e..=0x13 | 0x2b..=0x37 | 0xde => (1, Step::Other),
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
                0x09..=0x0e => (3, Step::Other),
                0x12 | 0x19 => (2, Step::Other),
                0x15 | 0x16 | 0x1c => (5, Step::Other),
                _ => (1, Step::Other),
            },
            _ => (0, Step::Other),
        };
        at = operand.checked_add(length)?;
        Some(step)
    })
}

pub(super) fn read(into: &mut Cryptography, file: &File) -> Result<(), &'static str> {
    let image = Image::read(file.bytes).ok_or(DAMAGED)?;
    let assembly = assembly(&image).ok_or(DAMAGED)?;
    let name = file.name();
    let name = name.rsplit_once('.').map_or(name, |(name, _)| name);
    let name = name.to_lowercase();
    // It contains every algorithm it offers, which says nothing about use.
    if name.starts_with("bouncycastle.") {
        return Ok(());
    }
    let platform = ["system.", "microsoft."]
        .iter()
        .any(|prefix| name.starts_with(prefix));
    let evidence = if platform || into.packages.contains(&name) {
        Evidence::DependencyCall
    } else {
        Evidence::OwnCall
    };
    for method in &assembly.methods {
        let ((space, kind), name) = (method.kind, method.name);
        let caller = match space {
            "" => format!("{kind}.{name}"),
            _ => format!("{space}.{kind}.{name}"),
        };
        let mut reader = Reader {
            into,
            place: Occurrence {
                evidence,
                location: file.path.to_owned(),
                symbol: String::new(),
                caller: Some(caller),
            },
            curve: None,
            cipher: None,
        };
        let mut number = None;
        for step in steps(method.code) {
            if let Step::Member(token) = step {
                if let Some(member) = assembly.members.get(&token) {
                    reader.member(member, number);
                }
            }
            number = match step {
                Step::Number(number) => Some(number),
                _ => None,
            };
        }
    }
    Ok(())
}

/// Reads one method, and remembers what belongs to a later call.
struct Reader<'a> {
    into: &'a mut Cryptography,
    place: Occurrence,
    /// A curve is named before the key that uses it.
    curve: Option<&'static str>,
    /// The mode is set on a cipher that was made before.
    cipher: Option<Algorithm>,
}

impl Reader<'_> {
    /// `number` is the one that was written right before the call.
    fn member(&mut self, member: &Member, number: Option<i32>) {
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
            ("System.Security.Cryptography", "HashAlgorithmName") => hash(tail),
            ("System.Security.Cryptography", _) if name == "set_Mode" => {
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
            ("System.Security.Cryptography", _) => algorithm(kind, name),
            ("System.Net.Security", "SslStream") => Some(tls()),
            ("System.Net.Security", _) if name == "set_EnabledSslProtocols" => Some(tls()),
            (space, _) if space.starts_with("Org.BouncyCastle.") => {
                bouncy_castle(kind).map(|(algorithm, _)| algorithm)
            }
            _ => None,
        };
        let Some(algorithm) = known else {
            return;
        };
        let makes = matches!(name, "Create" | ".ctor");
        let parameter = match algorithm.name {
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
        if name == "set_EnabledSslProtocols" {
            finding.versions.extend(versions(number.unwrap_or(0)));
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
        "Rfc2898DeriveBytes" => "PBKDF2",
        "SlhDsa" => "SLH-DSA",
        "TripleDES" => "3DES",
        other => return hash(other),
    })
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
        assert_eq!(steps(&[0x20, 1]).count(), 0);
        assert_eq!(steps(&[0x45, 255, 255, 255, 255, 0]).count(), 1);
    }

    #[test]
    fn versions_are_bits() {
        assert_eq!(versions(0xc00 | 0x3000).collect::<Vec<_>>(), ["1.2", "1.3"]);
        assert_eq!(versions(0).count(), 0);
    }
}
