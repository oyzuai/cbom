//! RPM packages: a header with a signature, a header with everything about the
//! package, and a compressed cpio archive with its files.

use super::{compress, cpio, damaged, exactly, skip, Out};
use std::{
    collections::HashMap,
    io::{self, Read},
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

/// Signatures in the first header.
const SIGNATURES: [(u32, &str); 5] = [
    (267, "dsa"),
    (268, "rsa"),
    (278, "openpgp"),
    (1002, "pgp"),
    (1005, "gpg"),
];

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
    /// By tag: the kind of the value, where it starts and how many there are.
    tags: HashMap<u32, (u32, usize, usize)>,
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
        let tags = index.as_chunks::<16>().0.iter().map(|entry| {
            let field = |at: usize| big(&entry[at..at + 4]) as u32;
            (field(0), (field(4), field(8) as usize, field(12) as usize))
        });
        let header = Self {
            tags: tags.collect(),
            store,
        };
        Ok((header, 16 + u64::from(count) * 16 + u64::from(size)))
    }

    fn bytes(&self, tag: u32) -> Option<&[u8]> {
        let (kind, at, count) = *self.tags.get(&tag)?;
        (kind == 7).then(|| self.store.get(at..at.checked_add(count)?))?
    }

    fn texts(&self, tag: u32) -> Vec<&[u8]> {
        let Some((6 | 8 | 9, at, count)) = self.tags.get(&tag).copied() else {
            return Vec::new();
        };
        let rest = self.store.get(at..).unwrap_or_default();
        rest.split(|byte| *byte == 0)
            .take(count.min(MAX_FILES))
            .collect()
    }

    fn numbers(&self, tag: u32) -> Vec<u64> {
        let Some((kind @ 2..=5, at, count)) = self.tags.get(&tag).copied() else {
            return Vec::new();
        };
        let size = 1 << (kind - 2);
        let rest = self.store.get(at..).unwrap_or_default();
        let values = rest.chunks_exact(size).take(count.min(MAX_FILES));
        values.map(big).collect()
    }
}

pub fn read(input: &mut dyn Read, out: &mut dyn Out) -> io::Result<()> {
    skip(input, LEAD, out)?;
    let (signature, size) = Header::read(input, out)?;
    skip(input, (8 - size % 8) % 8, out)?;
    for (tag, name) in SIGNATURES {
        let name = format!("(signature)/{name}");
        if let Some(bytes) = signature.bytes(tag) {
            out.file(&name, &mut &*bytes);
        }
        for text in signature.texts(tag) {
            out.file(&name, &mut &*text);
        }
    }
    let (header, _) = Header::read(input, out)?;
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
    let mut files: Box<dyn Read> = match compress::kind(&head) {
        None => Box::new(whole),
        Some(kind) => {
            let Some(files) = compress::open(kind, &head, whole, out.memory(), &out.meter())?
            else {
                out.missed("(files)", compress::TOO_MUCH);
                return Ok(());
            };
            out.hold(compress::needs(kind, &head))?;
            files
        }
    };
    let mut mark = Vec::new();
    (&mut files).take(6).read_to_end(&mut mark)?;
    let is_short = mark == b"07070X";
    let mut files = io::Cursor::new(mark).chain(files);
    if is_short {
        short(&header, &mut files, out)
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
