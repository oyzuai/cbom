//! RPM packages: a header with a signature, a header with everything about the
//! package, and a compressed cpio archive with its files.

use super::{compress, cpio, damaged, exactly, skip, Out};
use std::{
    collections::{BTreeMap, HashMap},
    io::{self, Read},
    ops::Range,
};

const LEAD: u64 = 96;
const MARK: [u8; 4] = [0xed, 0xab, 0xee, 0xdb];
const HEADER: [u8; 4] = [0x8e, 0xad, 0xe8, 0x01];
/// Those of the largest packages there are have some ten.
const MAX_HEADER: u32 = 64 << 20;
const MAX_TAGS: u32 = 1 << 16;
const MAX_FILES: usize = 1_000_000;

/// The tags of what is in the package's headers, from its `rpmtag.h`.
mod tag {
    pub const FILE_SIZES: u32 = 1028;
    pub const FILE_MODES: u32 = 1030;
    pub const FILE_DEVICES: u32 = 1095;
    pub const FILE_INODES: u32 = 1096;
    pub const FOLDER_INDEXES: u32 = 1116;
    pub const BASE_NAMES: u32 = 1117;
    pub const FOLDER_NAMES: u32 = 1118;
    pub const PAYLOAD_FORMAT: u32 = 1124;
    pub const LONG_FILE_SIZES: u32 = 5008;
}

/// What the first header has besides signatures: where it is, sizes and lengths, room
/// for more, and sums. Whatever isn't listed here is shown.
const NO_SIGNATURES: [u32; 18] = [
    62, 63, 257, 258, 260, 261, 264, 265, 269, 270, 271, 273, 275, 277, 1000, 1004, 1007, 1008,
];
/// Signatures and keys, from the same file.
const SIGNATURES: [(u32, &str); 9] = [
    (266, "keys"),
    (267, "dsa"),
    (268, "rsa"),
    (274, "files"),
    (276, "verity"),
    (278, "openpgp"),
    (1002, "pgp"),
    (1005, "gpg"),
    (1006, "pgp5"),
];
/// The second header can have those of the files, in two ways.
const FILE_SIGNATURES: [(u32, &str); 2] = [(276, "verity"), (5090, "files")];

/// Scripts that run when the package is installed or removed, or when others are,
/// each with the tag of the program that runs it.
const SCRIPTS: [(u32, u32, &str); 12] = [
    (1023, 1085, "prein"),
    (1024, 1086, "postin"),
    (1025, 1087, "preun"),
    (1026, 1088, "postun"),
    (1065, 1092, "trigger"),
    (1079, 1091, "verify"),
    (1151, 1153, "pretrans"),
    (1152, 1154, "posttrans"),
    (5066, 5067, "filetrigger"),
    (5076, 5077, "transfiletrigger"),
    (5103, 5105, "preuntrans"),
    (5104, 5106, "postuntrans"),
];

pub fn is_rpm(head: &[u8]) -> bool {
    head.starts_with(&MARK)
}

struct Header {
    /// By tag: the kind of the value, and where it is.
    tags: BTreeMap<u32, (u32, Range<usize>)>,
    store: Vec<u8>,
}

fn big(bytes: &[u8]) -> u64 {
    bytes
        .iter()
        .fold(0, |sum, byte| sum << 8 | u64::from(*byte))
}

impl Header {
    fn read(input: &mut dyn Read, out: &mut dyn Out) -> io::Result<(Self, u64)> {
        let start = exactly(input, 16)?;
        let long = |at: usize| big(&start[at..at + 4]) as u32;
        let (count, size) = (long(8), long(12));
        if start[..4] != HEADER || count > MAX_TAGS || size > MAX_HEADER {
            return Err(damaged());
        }
        out.pay(count as usize * 16 + size as usize)?;
        out.hold(u64::from(count) * 64 + 3 * u64::from(size))?;
        let index = exactly(input, u64::from(count) * 16)?;
        let store = exactly(input, size.into())?;
        let mut tags = BTreeMap::new();
        for entry in index.as_chunks::<16>().0 {
            let field = |at: usize| big(&entry[at..at + 4]) as usize;
            let (kind, at, count) = (field(4) as u32, field(8), field(12));
            let rest = store.get(at..).ok_or_else(damaged)?;
            let size = match kind {
                0 => 0,
                1 | 2 | 7 => count,
                3 => count.saturating_mul(2),
                4 => count.saturating_mul(4),
                5 => count.saturating_mul(8),
                6 | 8 | 9 => {
                    let ends = rest.iter().enumerate().filter(|(_, byte)| **byte == 0);
                    let mut ends = ends.map(|(end, _)| end + 1);
                    // Many can be at the same place, and each has to be gone through.
                    let size = match count {
                        0 => 0,
                        _ => ends.nth(count - 1).unwrap_or(usize::MAX),
                    };
                    out.pay(size.min(rest.len()))?;
                    size
                }
                _ => return Err(damaged()),
            };
            // No program that installs it takes one that isn't all there, and none
            // agrees with another on which of two to take.
            let is_there = size <= rest.len();
            if !is_there
                || tags
                    .insert(field(0) as u32, (kind, at..at + size))
                    .is_some()
            {
                return Err(damaged());
            }
        }
        let header = Self { tags, store };
        Ok((header, 16 + u64::from(count) * 16 + u64::from(size)))
    }

    /// The kind of a value, and all of its bytes.
    fn value(&self, tag: u32) -> (u32, &[u8]) {
        let value = self.tags.get(&tag);
        value.map_or((0, &[]), |(kind, place)| {
            (*kind, self.store.get(place.clone()).unwrap_or_default())
        })
    }

    fn texts(&self, tag: u32) -> Vec<&[u8]> {
        let (6 | 8 | 9, bytes) = self.value(tag) else {
            return Vec::new();
        };
        let texts = bytes.split_inclusive(|byte| *byte == 0);
        let texts = texts.map(|text| text.strip_suffix(b"\0").unwrap_or(text));
        texts.take(MAX_FILES).collect()
    }

    fn numbers(&self, tag: u32) -> Vec<u64> {
        let (kind @ 2..=5, bytes) = self.value(tag) else {
            return Vec::new();
        };
        let values = bytes.chunks_exact(1 << (kind - 2)).take(MAX_FILES);
        values.map(big).collect()
    }

    /// RPM's rpmtag.h uses OpenPGP digest identifiers (RFC 9580, Table 23).
    /// Older packages with no FILEDIGESTALGO use MD5. The payload default is SHA-256.
    fn algorithm(&self, tag: u32, default: u64) -> u64 {
        match self.value(tag) {
            (0, []) => default,
            (4, bytes) if bytes.len() == 4 => big(bytes),
            _ => 0,
        }
    }

    fn checksum(&self, tag: u32, field: &str, id: u64, out: &mut dyn Out) -> io::Result<()> {
        let (kind, bytes) = self.value(tag);
        if bytes.is_empty() {
            return Ok(());
        }
        out.pay(bytes.len() + 1)?;
        let name = format!("(RPM)/{field}");
        let (algorithm, digits) = match id {
            1 => ("MD5", 32),
            2 => ("SHA-1", 40),
            3 => ("RIPEMD-160", 40),
            8 => ("SHA-256", 64),
            9 => ("SHA-384", 96),
            10 => ("SHA-512", 128),
            11 => ("SHA-224", 56),
            12 => ("SHA3-256", 64),
            14 => ("SHA3-512", 128),
            _ => {
                out.missed(&name, super::BAD_SUM);
                return Ok(());
            }
        };
        let (mut any, mut bad) = (false, false);
        match kind {
            7 if tag == 1004 && bytes.len() == 16 => any = true,
            6 | 8 => {
                for value in bytes.split(|b| *b == 0).filter(|value| !value.is_empty()) {
                    if super::hex_sum(value, digits) {
                        any = true;
                    } else {
                        bad = true;
                    }
                }
            }
            _ => bad = true,
        }
        if any {
            let purpose = if id == 1 {
                "RPM checksum (damage detection only)"
            } else {
                "RPM checksum"
            };
            out.checksum(&name, algorithm, purpose);
        }
        if bad {
            out.missed(&name, super::BAD_SUM);
        }
        Ok(())
    }

    /// One file for each, whatever is in it. A list of them is one too.
    fn signature(&self, tag: u32, name: &str, out: &mut dyn Out) -> io::Result<()> {
        let (_, bytes) = self.value(tag);
        out.pay(bytes.len() + 1)?;
        if !bytes.is_empty() {
            let name = format!("(signature)/{name}");
            if matches!(tag, 266 | 267 | 268 | 278 | 1002 | 1005 | 1006) {
                out.file(&name, &mut &bytes[..]);
            } else {
                out.missed(&name, super::SIGNATURE);
            }
        }
        Ok(())
    }
}

pub fn read(input: &mut dyn Read, out: &mut dyn Out) -> io::Result<()> {
    skip(input, LEAD, out)?;
    let (signature, size) = Header::read(input, out)?;
    skip(input, (8 - size % 8) % 8, out)?;
    signature.checksum(269, "SHA1HEADER", 2, out)?;
    signature.checksum(273, "SHA256HEADER", 8, out)?;
    signature.checksum(1004, "SIGMD5", 1, out)?;
    for tag in signature.tags.keys() {
        if !NO_SIGNATURES.contains(tag) {
            let known = SIGNATURES.iter().find(|(known, _)| known == tag);
            let name = known.map_or_else(|| tag.to_string(), |(_, name)| (*name).to_owned());
            signature.signature(*tag, &name, out)?;
        }
    }
    let (header, _) = Header::read(input, out)?;
    header.checksum(1035, "FILEDIGESTS", header.algorithm(5011, 1), out)?;
    let payload_algorithm = header.algorithm(5093, 8);
    header.checksum(5092, "PAYLOADDIGEST", payload_algorithm, out)?;
    header.checksum(5097, "PAYLOADDIGESTALT", payload_algorithm, out)?;
    for (tag, name) in FILE_SIGNATURES {
        header.signature(tag, name, out)?;
    }
    for (tag, program, name) in SCRIPTS {
        let programs = header.texts(program);
        for (index, script) in header.texts(tag).into_iter().enumerate() {
            out.pay(script.len() + 1)?;
            if script.is_empty() {
                continue;
            }
            let end = programs.get(index).map_or("sh", |program| ending(program));
            let name = match index {
                0 => format!("(scripts)/{name}.{end}"),
                _ => format!("(scripts)/{name}-{}.{end}", index + 1),
            };
            out.file(&name, &mut &*script);
        }
    }
    if header
        .texts(tag::PAYLOAD_FORMAT)
        .first()
        .is_some_and(|format| *format != b"cpio")
    {
        out.missed("(files)", "is a kind of RPM package that is not read yet");
        return Ok(());
    }
    // How each file begins is only known once it is unpacked.
    let mut head = Vec::new();
    (&mut *input).take(512).read_to_end(&mut head)?;
    let whole = io::Cursor::new(head.clone()).chain(input);
    let Some(kind) = compress::kind(&head) else {
        return payload(&header, whole, out);
    };
    let files = compress::open(kind, &head, whole, out.memory(), &out.meter());
    let Some(files) = files else {
        out.missed("(files)", compress::TOO_MUCH);
        return Ok(());
    };
    out.hold(compress::reservation(kind, &head, out.memory()))?;
    let mut files = files.with_aside();
    payload(&header, &mut files, out)?;
    super::aside(&files.aside(), "", out);
    if let Some(mut rest) = files.rest()? {
        out.file(super::BEHIND, &mut rest);
    }
    Ok(())
}

fn payload(header: &Header, mut files: impl Read, out: &mut dyn Out) -> io::Result<()> {
    let mut mark = Vec::new();
    (&mut files).take(6).read_to_end(&mut mark)?;
    let is_short = mark == b"07070X";
    let mut files = io::Cursor::new(mark).chain(files);
    if is_short {
        short(header, &mut files, out)
    } else {
        out.same(&mut files)
    }
}

fn is_file(mode: u64) -> bool {
    mode & 0o170_000 == 0o100_000
}

/// What the interpreter would call its scripts.
fn ending(program: &[u8]) -> &'static str {
    let name = program.rsplit(|byte| *byte == b'/').next();
    match name.unwrap_or_default() {
        b"<lua>" | b"lua" => "lua",
        b"perl" => "pl",
        name if name.starts_with(b"python") => "py",
        _ => "sh",
    }
}

/// Packages with very large files leave out what is in their header already: each
/// entry of the archive is only the number of a file.
fn short(header: &Header, input: &mut dyn Read, out: &mut dyn Out) -> io::Result<()> {
    let names = header.texts(tag::BASE_NAMES);
    let folders = header.texts(tag::FOLDER_NAMES);
    let folder = header.numbers(tag::FOLDER_INDEXES);
    let modes = header.numbers(tag::FILE_MODES);
    let mut sizes = header.numbers(tag::LONG_FILE_SIZES);
    if sizes.is_empty() {
        sizes = header.numbers(tag::FILE_SIZES);
    }
    // Of files that are the same one only the last has its contents.
    let devices = header.numbers(tag::FILE_DEVICES);
    let inodes = header.numbers(tag::FILE_INODES);
    let mut last = HashMap::new();
    for (index, place) in devices.iter().zip(&inodes).enumerate() {
        let is_file = modes.get(index).is_some_and(|mode| is_file(*mode));
        if is_file {
            last.insert(place, index);
        }
    }
    loop {
        out.pay(64)?;
        let mark = exactly(input, 6)?;
        if mark != b"07070X" {
            // The last entry is an ordinary one.
            let mut rest = io::Cursor::new(mark).chain(input);
            return cpio::read(&mut rest, out);
        }
        let index = exactly(input, 10)?;
        let index = std::str::from_utf8(&index[..8]).ok();
        let index = index.and_then(|index| usize::from_str_radix(index, 16).ok());
        let index = index.ok_or_else(damaged)?;
        let (Some(name), Some(size), Some(mode)) =
            (names.get(index), sizes.get(index), modes.get(index))
        else {
            return Err(damaged());
        };
        let place = devices.get(index).zip(inodes.get(index));
        let last = place.and_then(|place| last.get(&place));
        // Folders have a size of their own, and nothing follows for it.
        let size = match last {
            _ if mode & 0o170_000 == 0o120_000 => *size,
            Some(last) if *last != index => 0,
            _ if is_file(*mode) => *size,
            _ => 0,
        };
        let folder = folder
            .get(index)
            .and_then(|at| folders.get(usize::try_from(*at).ok()?));
        // As the names in the long form are.
        let name = [b".", folder.copied().unwrap_or_default(), name].concat();
        let name = String::from_utf8_lossy(&name);
        let mut content = (&mut *input).take(size);
        cpio::one(&name, *mode, size, &mut content, out)?;
        let left = content.limit();
        skip(input, left, out)?;
        skip(input, (4 - size % 4) % 4, out)?;
    }
}
