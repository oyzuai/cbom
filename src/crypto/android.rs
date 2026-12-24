//! What an Android app has besides its code: its manifest and other pages in the
//! form that Android compiles them to, its table of texts, and the signature that
//! stands between the files of an apk and the list of them.

use super::{java, material, File};
use super::{Cryptography, SPENT};
use crate::archive::SIGNATURE_END;
use std::collections::BTreeSet;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Kind {
    /// `AndroidManifest.xml`, layouts and settings, in Android's binary form.
    Page,
    /// `resources.arsc`, with every text that can be translated.
    Table,
    /// The same two in an app bundle, which has them as protocol buffers.
    Bundled,
    /// The signature of a whole apk.
    Signature,
    /// What the shrinker calls each class.
    Mapping,
}

/// Parts of an app that hold no code and no settings.
pub(super) fn is_inert(bytes: &[u8], name: &str) -> bool {
    // Which methods to compile first.
    name.ends_with(".prof") && is_profile(bytes, b"pro\x00010\0", 9)
        || name.ends_with(".profm")
            && (is_profile(bytes, b"prm\x00001\0", 9) || is_profile(bytes, b"prm\x00002\0", 10))
        // The types that Kotlin has built in.
        || name.ends_with(".kotlin_builtins") && matches!(bytes, [0, 0, 0, 1..=8, ..])
        // Only a digest, of the certificate that an app store signed with.
        || name == "stamp-cert-sha256" && bytes.len() == 32
}

/// Whether it is a list of methods from one end to the other: its kind and
/// version, a count, two sizes, and as many compressed bytes as it says.
fn is_profile(bytes: &[u8], start: &[u8], sizes: usize) -> bool {
    let data = sizes + 8;
    bytes.starts_with(start)
        && u4(bytes, sizes + 4).and_then(|size| size.checked_add(data)) == Some(bytes.len())
        && (bytes.len() == data || bytes[data] == 0x78)
}

pub(super) fn kind(bytes: &[u8], name: &str, is_text: bool) -> Option<Kind> {
    const BUNDLED: &[&str] = &[
        "resources.pb",
        "bundleconfig.pb",
        "assets.pb",
        "native.pb",
        "dependencies.pb",
        "app-dependencies.pb",
    ];
    let mut chunk = Chunks(bytes);
    let mut whole = || chunk.next()?.filter(|chunk| chunk.is_all);
    Some(match bytes.first_chunk()? {
        [3, 0, 8, 0] => whole().map(|_| Kind::Page)?,
        [2, 0, 12, 0] => whole().map(|_| Kind::Table)?,
        _ if bytes.ends_with(SIGNATURE_END) => Kind::Signature,
        _ if is_text
            && matches!(name, "proguard.map" | "mapping.txt")
            && java::is_mapping(bytes) =>
        {
            Kind::Mapping
        }
        _ if BUNDLED.contains(&name) || !is_text && name.ends_with(".xml") => Kind::Bundled,
        _ => return None,
    })
}

/// `Err` also when it is something else after all.
pub(super) fn read(into: &mut Cryptography, file: &File, kind: Kind) -> Result<(), &'static str> {
    let read = match kind {
        Kind::Page => page(into, file),
        Kind::Table => table(into, file),
        Kind::Bundled => message(into, file, file.bytes, 0),
        Kind::Signature => signature(into, file),
        Kind::Mapping => {
            java::mapping(into, file);
            Some(())
        }
    };
    read.ok_or(if file.budget.is_spent() {
        SPENT
    } else {
        "is damaged, or in a form that is not known"
    })
}

fn u2(bytes: &[u8], at: usize) -> Option<usize> {
    let two = bytes.get(at..at.checked_add(2)?)?;
    Some(u16::from_le_bytes(two.try_into().ok()?).into())
}

fn u4(bytes: &[u8], at: usize) -> Option<usize> {
    let four = bytes.get(at..at.checked_add(4)?)?;
    usize::try_from(u32::from_le_bytes(four.try_into().ok()?)).ok()
}

/// Android's resources are made of these, one behind the other and in each other.
struct Chunk<'a> {
    what: usize,
    /// How much of it is its head.
    head: usize,
    bytes: &'a [u8],
    /// Whether nothing is behind it.
    is_all: bool,
}

struct Chunks<'a>(&'a [u8]);

impl<'a> Chunks<'a> {
    /// `None` if there is no more, and `Some(None)` if that can't be read.
    #[allow(clippy::option_option)]
    fn next(&mut self) -> Option<Option<Chunk<'a>>> {
        if self.0.is_empty() {
            return None;
        }
        let chunk = || {
            let (what, head, size) = (u2(self.0, 0)?, u2(self.0, 2)?, u4(self.0, 4)?);
            let bytes = self.0.get(..size)?;
            (head >= 8 && head <= size).then_some(Chunk {
                what,
                head,
                bytes,
                is_all: size == self.0.len(),
            })
        };
        let chunk = chunk();
        self.0 = match &chunk {
            Some(chunk) => &self.0[chunk.bytes.len()..],
            None => &[],
        };
        Some(chunk)
    }
}

const TEXTS: usize = 0x0001;

/// One text of a chunk that has a list of them.
fn text(chunk: &Chunk, index: usize) -> Option<String> {
    let bytes = chunk.bytes;
    let at = u4(bytes, chunk.head.checked_add(index.checked_mul(4)?)?)?;
    let at = u4(bytes, 20)?.checked_add(at)?;
    // A size takes twice the room if its first bit is set.
    if u4(bytes, 16)? & 0x100 != 0 {
        let byte = |at: usize| bytes.get(at).copied().map(usize::from);
        // First in letters, and then in bytes.
        let at = at + 1 + usize::from(byte(at)? & 0x80 != 0);
        let (size, at) = match byte(at)? {
            first @ 0x80.. => ((first & 0x7f) << 8 | byte(at + 1)?, at + 2),
            size => (size, at + 1),
        };
        let text = bytes.get(at..at + size)?;
        return Some(String::from_utf8_lossy(&text[..size.min(MAX_TEXT)]).into_owned());
    }
    let (size, at) = match u2(bytes, at)? {
        first @ 0x8000.. => ((first & 0x7fff) << 16 | u2(bytes, at + 2)?, at + 4),
        size => (size, at + 2),
    };
    let units: Option<Vec<_>> = (0..size.min(MAX_TEXT))
        .map(|index| u2(bytes, at + 2 * index).map(|unit| unit as u16))
        .collect();
    Some(String::from_utf16_lossy(&units?))
}

/// No name of an algorithm is longer.
const MAX_TEXT: usize = 200;

/// Look at each text of a chunk that has a list of them.
fn texts(into: &mut Cryptography, file: &File, chunk: &Chunk) -> Option<()> {
    for index in 0..u4(chunk.bytes, 8)? {
        let text = text(chunk, index)?;
        file.budget.spend(1 + text.len())?;
        java::choices_outside(into, file, std::iter::once(&*text));
    }
    Some(())
}

fn page(into: &mut Cryptography, file: &File) -> Option<()> {
    const ELEMENT: usize = 0x0102;
    let mut chunks = Chunks(&file.bytes[8..]);
    let mut known = None;
    let mut root = None;
    while let Some(chunk) = chunks.next() {
        let chunk = chunk?;
        file.budget.spend(1)?;
        match chunk.what {
            TEXTS => {
                texts(into, file, &chunk)?;
                known = Some(chunk);
            }
            ELEMENT if root.is_none() => {
                let name = u4(chunk.bytes, chunk.head.checked_add(4)?)?;
                root = Some(text(known.as_ref()?, name)?);
            }
            // The numbers of its attributes, and what else a page is made of.
            0x0100..=0x0104 | 0x0180 => {}
            _ => return None,
        }
    }
    if root? == "network-security-config" {
        into.missed(
            file.path,
            "says how connections are secured, which is not read yet",
        );
    }
    Some(())
}

fn table(into: &mut Cryptography, file: &File) -> Option<()> {
    let mut chunks = Chunks(&file.bytes[12..]);
    while let Some(chunk) = chunks.next() {
        let chunk = chunk?;
        file.budget.spend(1)?;
        match chunk.what {
            TEXTS => texts(into, file, &chunk)?,
            // Which text has which number, for each language and screen.
            0x0200 => {}
            _ => return None,
        }
    }
    Some(())
}

/// The texts in a protocol buffer. What it means isn't known, only that it is one
/// to its end. Something that can be a text or a message is taken for both.
fn message(into: &mut Cryptography, file: &File, bytes: &[u8], depth: usize) -> Option<()> {
    let mut at = 0;
    let number = |at: &mut usize| {
        let mut number = 0_u64;
        for shift in (0..64).step_by(7) {
            let byte = *bytes.get(*at)?;
            *at += 1;
            number |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Some(number);
            }
        }
        None
    };
    while at < bytes.len() {
        file.budget.spend(1)?;
        let tag = number(&mut at)?;
        if tag >> 3 == 0 || tag >> 3 > 0x1fff_ffff {
            return None;
        }
        match tag & 7 {
            0 => {
                number(&mut at)?;
            }
            1 => at = at.checked_add(8)?,
            5 => at = at.checked_add(4)?,
            2 => {
                let size = usize::try_from(number(&mut at)?).ok()?;
                let inner = bytes.get(at..at.checked_add(size)?)?;
                at += size;
                if let Ok(text) = std::str::from_utf8(inner) {
                    if text.len() < 64 {
                        java::choices_outside(into, file, std::iter::once(text));
                    }
                }
                if depth < 32 {
                    // It was a text or something else if this fails.
                    let _ = message(into, file, inner, depth + 1);
                    if file.budget.is_spent() {
                        return None;
                    }
                }
            }
            _ => return None,
        }
    }
    (at == bytes.len()).then_some(())
}

/// Takes a part from the front whose size is written before it.
fn part<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
    let size = u4(rest, 0)?;
    let part = rest.get(4..size.checked_add(4)?)?;
    *rest = &rest[4 + size..];
    Some(part)
}

fn take(rest: &mut &[u8]) -> Option<usize> {
    let number = u4(rest, 0)?;
    *rest = &rest[4..];
    Some(number)
}

/// The names of what an apk can be signed with.
fn scheme(id: usize) -> Option<&'static [&'static str]> {
    Some(match id {
        0x0101 => &["RSASSA-PSS", "SHA-256"],
        0x0102 => &["RSASSA-PSS", "SHA-512"],
        0x0103 | 0x0421 => &["RSASSA-PKCS1", "SHA-256"],
        0x0104 => &["RSASSA-PKCS1", "SHA-512"],
        0x0201 | 0x0423 => &["ECDSA", "SHA-256"],
        0x0202 => &["ECDSA", "SHA-512"],
        0x0301 | 0x0425 => &["DSA", "SHA-256"],
        _ => return None,
    })
}

/// The block that a zip doesn't know of (Android's signature schemes 2 to 3.1).
fn signature(into: &mut Cryptography, file: &File) -> Option<()> {
    let mut unknown = Unknown::default();
    let read = parts(into, file, &mut unknown);
    for (what, ids) in [
        ("is signed with an algorithm", unknown.algorithms),
        ("has a part of a kind", unknown.parts),
    ] {
        let Some(first) = ids.first() else { continue };
        let others = match ids.len() - 1 {
            0 => String::new(),
            more => format!(", and {more} others"),
        };
        into.missed(
            file.path,
            format!("{what} that is not known, {first:#x}{others}"),
        );
    }
    read
}

/// Numbers in a signature that nothing is known of. A file can have millions.
#[derive(Default)]
struct Unknown {
    algorithms: BTreeSet<usize>,
    parts: BTreeSet<usize>,
}

fn parts(into: &mut Cryptography, file: &File, unknown: &mut Unknown) -> Option<()> {
    let end = file.bytes.len().checked_sub(24)?;
    let mut rest = file.bytes.get(8..end)?;
    while !rest.is_empty() {
        file.budget.spend(1)?;
        // A size takes eight bytes here, and no block is that large.
        let size = u4(rest, 0)?;
        if u4(rest, 4)? != 0 {
            return None;
        }
        let entry = rest.get(8..size.checked_add(8)?)?;
        rest = &rest[8 + size..];
        let value = entry.get(4..)?;
        match u4(entry, 0)? {
            0x7109_871a => signers(into, file, value, false, unknown)?,
            0xf053_68c0 | 0x1b93_ad61 => signers(into, file, value, true, unknown)?,
            // Only fills up, with zeros.
            0x4272_6577 if value.iter().all(|byte| *byte == 0) => {}
            0x4272_6577 => into.missed(file.path, "has something where it is only filled up"),
            0x504b_4453 => into.missed(
                file.path,
                "has a list of dependencies that only Google can read",
            ),
            0x2b09_189e | 0x6dff_800d => {
                into.missed(
                    file.path,
                    "has a stamp of an app store, which is not read yet",
                );
            }
            id => {
                unknown.parts.insert(id);
            }
        }
    }
    Some(())
}

fn signers(
    into: &mut Cryptography,
    file: &File,
    mut value: &[u8],
    has_versions: bool,
    unknown: &mut Unknown,
) -> Option<()> {
    let mut signers = part(&mut value)?;
    while !signers.is_empty() {
        file.budget.spend(1)?;
        let mut signer = part(&mut signers)?;
        let mut signed = part(&mut signer)?;
        if has_versions {
            take(&mut signer)?;
            take(&mut signer)?;
        }
        let mut signatures = part(&mut signer)?;
        while !signatures.is_empty() {
            file.budget.spend(1)?;
            uses(into, file, take(&mut part(&mut signatures)?)?, unknown);
        }
        part(&mut signed)?;
        let mut certificates = part(&mut signed)?;
        while !certificates.is_empty() {
            certificate(into, file, part(&mut certificates)?)?;
        }
        if has_versions {
            take(&mut signed)?;
            take(&mut signed)?;
        }
        let mut attributes = part(&mut signed)?;
        while !attributes.is_empty() {
            let mut attribute = part(&mut attributes)?;
            // The certificates that it was signed with before.
            if take(&mut attribute)? == 0x3ba0_6f8c {
                take(&mut attribute)?;
                while !attribute.is_empty() {
                    let mut level = part(&mut attribute)?;
                    let mut signed = part(&mut level)?;
                    certificate(into, file, part(&mut signed)?)?;
                    take(&mut level)?;
                    let id = take(&mut level)?;
                    // The last one has not signed another yet.
                    if id != 0 {
                        uses(into, file, id, unknown);
                    }
                }
            }
        }
    }
    Some(())
}

fn certificate(into: &mut Cryptography, file: &File, der: &[u8]) -> Option<()> {
    file.budget.spend(1 + der.len())?;
    material::certificate(into, file, der).then_some(())
}

fn uses(into: &mut Cryptography, file: &File, id: usize, unknown: &mut Unknown) {
    match scheme(id) {
        Some(names) => {
            for name in names {
                material::used(into, file, name, "APK signature");
            }
        }
        None => {
            unknown.algorithms.insert(id);
        }
    }
}
