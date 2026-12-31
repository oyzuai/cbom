//! The formats that packages, installers and disk images are made of. Each reader
//! takes one apart and gives the files in it to an [`Out`], and keeps to what it
//! says: every byte that comes out is counted there, and so is every step that a
//! small file could ask for again and again.
//!
//! Nothing that can't be read is passed over. Links, folders and devices have
//! nothing to read, and are the only entries that are left out.

mod apfs;
mod apple;
mod cab;
pub mod compress;
pub mod cpio;
pub mod disk;
pub mod dmg;
mod ext;
mod fat;
mod flatpak;
mod hfs;
mod iso;
mod layers;
mod lzfse;
mod lzo;
mod lzx;
mod machine;
mod msi;
mod nsis;
mod ole;
mod parts;
pub mod program;
pub mod rpm;
pub mod sevenz;
mod signature;
mod squashfs;
mod tree;
mod used;
mod xar;
pub(crate) mod xml;

use crate::{Budget, SPENT};
use disk::{Disk, Part, Pieces, Runs, Spread};
use std::{
    io::{self, Read},
    rc::Rc,
};

/// What the scan may still do, for those who do something while they are read from.
#[derive(Clone)]
pub struct Meter(Rc<Budget>);

impl Meter {
    pub fn new(budget: &Rc<Budget>) -> Self {
        Self(budget.clone())
    }

    /// It fails once that is too much.
    pub fn pay(&self, work: usize) -> io::Result<()> {
        let left = self.0.unpack(work);
        left.ok_or_else(|| io::Error::other(SPENT))
    }
}

/// Where the files of a package go.
pub trait Out {
    fn encryption(&mut self, format: &'static str, header: &[u8]);
    /// A package or file-system digest, identified by its metadata field.
    fn checksum(&mut self, name: &str, algorithm: &'static str, purpose: &'static str);
    /// A file in it, with its name from the top of the package on.
    fn file(&mut self, name: &str, content: &mut dyn Read);
    /// Unused space in a tree, which may hold entries that were moved or deleted.
    fn remnants(&mut self, name: &str, content: &mut dyn Read);
    /// A file in it that can't be read, and why.
    fn missed(&mut self, name: &str, reason: &'static str);
    /// A folder, or something else that is there and has nothing to read.
    fn empty(&mut self, name: &str);
    /// A link, and the path that it leads to.
    fn link(&mut self, name: &str, to: &str);
    /// The same file goes on as something else, such as an archive behind a header.
    fn same(&mut self, content: &mut dyn Read) -> io::Result<()>;
    /// A disk or a part of one, whatever is on it. Without a name it is what this
    /// file is.
    fn disk(&mut self, name: &str, disk: &dyn Disk);
    /// An archive that a program carries at its own level.
    fn attached(&mut self, name: &str, bytes: &[u8]);
    /// The largest file that can be read whole.
    fn whole_limit(&self) -> u64;
    /// A nested 7z that must be unpacked again to seek backwards.
    fn replay_seven(&mut self, name: &str, disk: &dyn Disk, prefix: u64, rewinds: u64) -> bool;
    fn meter(&self) -> Meter;
    /// Something other than handing out a file was done, this many times.
    fn pay(&mut self, work: usize) -> io::Result<()>;
    /// This much memory is taken until the end of the package. It fails if that is
    /// more than there may be.
    fn hold(&mut self, bytes: u64) -> io::Result<()>;
    /// How much more may be taken.
    fn memory(&self) -> u64;
    /// Something has so many bits that nothing can tell to be right or wrong. `false` once
    /// all of those in the artifact have room for a key.
    fn doubt(&mut self, bits: u64) -> bool;
}

/// Memory for one after the other, of which the largest counts.
#[derive(Default)]
struct Room(u64);

impl Room {
    fn take(&mut self, bytes: u64, out: &mut dyn Out) -> io::Result<()> {
        if bytes > self.0 {
            out.hold(bytes - self.0)?;
            self.0 = bytes;
        }
        Ok(())
    }
}

const ATTRIBUTES: &str = "are extended attributes, which are not read yet";

pub(crate) fn attribute_name(file: &str, name: &str) -> String {
    match (file, name) {
        ("", name) => format!("(attribute {name})"),
        (file, "") => format!("{file} (attributes)"),
        (file, name) => format!("{file} (attribute {name})"),
    }
}

/// Give out what is known of an extended attribute by its value.
pub(crate) fn show_attribute(file: &str, name: &str, value: Vec<u8>, out: &mut dyn Out) {
    let path = attribute_name(file, name);
    match attribute::<()>(name, value) {
        tree::Node::Unread(reason) => out.missed(&path, reason),
        tree::Node::Bytes(bytes) => out.file(&path, &mut &bytes[..]),
        tree::Node::Checksum(algorithm, purpose) => out.checksum(&path, algorithm, purpose),
        _ => {}
    }
}

/// An extended attribute of a file or a folder, by its whole name. Linux keeps the
/// signatures of files in them, and programs whatever they like.
fn attribute<F>(name: &str, value: Vec<u8>) -> tree::Node<F> {
    // How each of the first two begins says whether it is a signature or a sum. The
    // others say who may do what, if they are no longer than for that.
    match (name, &value[..]) {
        ("security.ima", [3 | 6, ..]) | ("security.evm", [3 | 5, ..]) => {
            tree::Node::Unread(SIGNATURE)
        }
        ("security.ima", [1 | 4, ..]) if value.len() <= 2 + 64 => match ima(&value) {
            Some(algorithm) => tree::Node::Checksum(algorithm, "Linux IMA file digest"),
            None => tree::Node::Unread(BAD_SUM),
        },
        ("security.evm", [2, ..]) if value.len() == 1 + 20 => {
            tree::Node::Checksum("HMAC-SHA-1", "Linux EVM metadata authentication")
        }
        (key, bytes) if key.starts_with("APK-TOOLS.checksum.") => {
            let algorithm = match key {
                "APK-TOOLS.checksum.SHA1" => Some(("SHA-1", 40)),
                "APK-TOOLS.checksum.SHA256" => Some(("SHA-256", 64)),
                _ => None,
            };
            match algorithm {
                Some((algorithm, size)) if hex_sum(bytes, size) => {
                    tree::Node::Checksum(algorithm, "Alpine file checksum")
                }
                _ => tree::Node::Unread(BAD_SUM),
            }
        }
        // Of a program that has no place for one in itself.
        ("com.apple.cs.CodeSignature", _) => tree::Node::Unread(SIGNATURE),
        // How the Finder shows it, and where.
        ("com.apple.FinderInfo", _) if value.len() == 32 => tree::Node::Nothing,
        ("security.capability", _) if value.len() <= 24 => tree::Node::Nothing,
        ("system.posix_acl_access" | "system.posix_acl_default", list) if is_access_list(list) => {
            tree::Node::Nothing
        }
        _ => tree::Node::Bytes(value),
    }
}

const BAD_SUM: &str = "has an unknown or malformed checksum";

fn hex_sum(bytes: &[u8], digits: usize) -> bool {
    bytes.len() == digits && bytes.iter().all(u8::is_ascii_hexdigit)
}

/// Linux security/integrity/ima/ima_appraise.c and uapi/linux/hash_info.h.
/// A legacy MD5 value can be padded to the length of a SHA-1 digest.
fn ima(value: &[u8]) -> Option<&'static str> {
    match value {
        [1, hash @ ..] if hash.len() == 16 || hash.len() == 20 && hash.ends_with(&[0; 4]) => {
            Some("MD5")
        }
        [1, hash @ ..] if hash.len() == 20 => Some("SHA-1"),
        [4, id, hash @ ..] => {
            let (name, size) = match id {
                0 => ("MD4", 16),
                1 => ("MD5", 16),
                2 => ("SHA-1", 20),
                3 => ("RIPEMD-160", 20),
                4 => ("SHA-256", 32),
                5 => ("SHA-384", 48),
                6 => ("SHA-512", 64),
                7 => ("SHA-224", 28),
                8 => ("RIPEMD-128", 16),
                9 => ("RIPEMD-256", 32),
                10 => ("RIPEMD-320", 40),
                11 => ("Whirlpool (truncated to 256 bits)", 32),
                12 => ("Whirlpool (truncated to 384 bits)", 48),
                13 => ("Whirlpool", 64),
                14 => ("Tiger (truncated to 128 bits)", 16),
                15 => ("Tiger (truncated to 160 bits)", 20),
                16 => ("Tiger", 24),
                17 => ("SM3", 32),
                18 => ("GOST R 34.11-2012-256", 32),
                19 => ("GOST R 34.11-2012-512", 64),
                20 => ("SHA3-256", 32),
                21 => ("SHA3-384", 48),
                22 => ("SHA3-512", 64),
                _ => return None,
            };
            (hash.len() == size).then_some(name)
        }
        _ => None,
    }
}

/// Its version, and then who (one of six kinds), what they may do, and their number.
fn is_access_list(bytes: &[u8]) -> bool {
    let rows = match disk::u32_at(bytes, 0) {
        1 | 2 => bytes.get(4..).unwrap_or_default(),
        _ => return false,
    };
    let mut at = 0;
    while at < rows.len() {
        let kind = disk::u16_at(rows, at);
        if !matches!(kind, 1 | 2 | 4 | 8 | 16 | 32) || disk::u16_at(rows, at + 2) > 7 {
            return false;
        }
        // On disk those that are about nobody in particular have no number.
        at += match (disk::u32_at(bytes, 0), kind) {
            (1, 1 | 4 | 16 | 32) => 4,
            _ => 8,
        };
    }
    at == rows.len()
}

pub const SIGNATURE: &str = "is a signature, which is not read yet";

/// What stands behind the end of something, which is a file by itself.
pub const BEHIND: &str = "(behind the end)";

pub fn damaged() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "damaged archive")
}

/// What is known by how it begins, and can't be read.
pub fn unknown(head: &[u8]) -> Option<&'static str> {
    const PACKED: &str = "is compressed in a way that is not read yet";
    const KNOWN: [(&[u8], &str); 13] = [
        // compress, pack, lzop and lrzip.
        (b"\x1f\x9d", PACKED),
        (b"\x1f\x1e", PACKED),
        (b"\x89LZO\0\r\n\x1a\n", PACKED),
        (b"LRZI", PACKED),
        // LZFSE, and archives of Apple with it.
        (b"bvx2", PACKED),
        (b"bvxn", PACKED),
        (b"pbze", PACKED),
        (b"AA01", ARCHIVE),
        (b"YAA1", ARCHIVE),
        (b"AEA1", ARCHIVE),
        (b"ADBd", APK),
        (b"ADBc", APK),
        (b"ADB.", APK),
    ];
    const ARCHIVE: &str = "is an archive of Apple in its new form, which is not read yet";
    const APK: &str = "is a package of Alpine in its third form, which is not read yet";
    if is_microcode(head) {
        return Some("is microcode, which only the maker of the processor can read");
    }
    let known = KNOWN.iter().find(|(mark, _)| head.starts_with(mark));
    known.map(|(_, reason)| *reason)
}

type Reader = Box<dyn Fn(&dyn Disk, &mut dyn Out) -> io::Result<()>>;
type Kind = (
    fn(&dyn Disk) -> bool,
    fn(&dyn Disk, &mut dyn Out) -> io::Result<()>,
);

/// How to read this, if it is a file system or a disk with some.
pub fn image(disk: &dyn Disk) -> Option<Reader> {
    if let Some(kind) = machine::kind(disk) {
        return Some(Box::new(move |disk, out| machine::read(kind, disk, out)));
    }
    if iso::is_iso(disk) {
        // It can be written to a stick too, and then has more parts.
        return Some(Box::new(|disk, out| {
            let end = iso::read(disk, out)?;
            match parts::is_divided(disk) {
                true => parts::read(disk, end, out),
                false => behind(disk, end, out),
            }
        }));
    }
    let kinds: [Kind; 12] = [
        (xar::is_xar, xar::read),
        (cab::is_cab, |disk, out| {
            cab::read(disk, &mut Default::default(), out)
        }),
        (ole::is_ole, msi::read),
        (sevenz::is_sevenz, sevenz::read),
        (nsis::is_nsis, |disk, out| {
            let end = nsis::read(disk, out)?;
            behind(disk, end, out)
        }),
        (squashfs::is_squashfs, squashfs::read),
        (flatpak::is_flatpak, flatpak::read),
        (fat::is_fat, fat::read),
        (ext::is_ext, ext::read),
        (hfs::is_hfs, hfs::read),
        (apfs::is_apfs, apfs::read),
        (parts::is_divided, |disk, out| parts::read(disk, 0, out)),
    ];
    if let Some((_, read)) = kinds.into_iter().find(|(is, _)| is(disk)) {
        return Some(Box::new(read));
    }
    if disk::has(disk, 0, b"LUKS\xba\xbe") {
        return Some(Box::new(|disk, out| {
            let size = disk.size().min(1 << 20);
            let first = disk::bytes(disk, 0, size.min(16), &out.meter())?;
            let wanted = match first.get(6..8) {
                Some([0, 1]) => 592,
                Some([0, 2]) if first.len() == 16 => {
                    u64::from_be_bytes(first[8..].try_into().unwrap())
                }
                _ => 0,
            };
            if (16..=size).contains(&wanted) {
                out.hold(wanted)?;
                let header = disk::bytes(disk, 0, wanted, &out.meter())?;
                out.encryption("LUKS", &header);
            } else if wanted > 0 {
                out.encryption("LUKS", &first);
            }
            out.missed("(files)", "is encrypted with LUKS");
            Ok(())
        }));
    }
    let known = UNREAD
        .iter()
        .find(|(at, mark, _)| disk::has(disk, *at, mark));
    known.map(|(_, _, reason)| {
        let missed = |_: &dyn Disk, out: &mut dyn Out| {
            out.missed("(files)", reason);
            Ok(())
        };
        Box::new(missed) as Reader
    })
}

/// File systems that are known by a mark at this place, and nothing more.
const UNREAD: [(u64, &[u8], &str); 12] = [
    (
        0,
        b"Inno Setup Setup Data (",
        "are in an installer of Inno Setup, which is not read yet",
    ),
    (
        0,
        b"MSWIM\0\0\0",
        "is an image of Windows (wim), which is not read yet",
    ),
    (0, b"XFSB", "is an XFS file system, which is not read yet"),
    (
        65_600,
        b"_BHRfS_M",
        "is a Btrfs file system, which is not read yet",
    ),
    (
        1024,
        b"\xe2\xe1\xf5\xe0",
        "is an EROFS file system, which is not read yet",
    ),
    (
        1024,
        b"\x10\x20\xf5\xf2",
        "is an F2FS file system, which is not read yet",
    ),
    (
        3,
        b"NTFS    ",
        "is an NTFS file system, which is not read yet",
    ),
    (
        3,
        b"EXFAT   ",
        "is an exFAT file system, which is not read yet",
    ),
    (3, b"-FVE-FS-", "is encrypted with BitLocker"),
    (
        512,
        b"LABELONE",
        "is a part of a volume group, which is not read yet",
    ),
    (
        0,
        b"sqsh",
        "is a SquashFS file system in an old form, which is not read yet",
    ),
    (
        0,
        b"\x45\x3d\xcd\x28",
        "is a cramfs file system, which is not read yet",
    ),
];

/// What stands behind the end of an image, unless it only fills it up.
fn behind(disk: &dyn Disk, at: u64, out: &mut dyn Out) -> io::Result<()> {
    if has_content(disk, at, &out.meter())? {
        out.file(BEHIND, &mut Pieces::from(disk, at));
    }
    Ok(())
}

/// What stands behind the end of a file, in the last of its blocks or in more of them.
fn slack(
    disk: &dyn Disk,
    places: &Runs,
    size: u64,
    path: &str,
    out: &mut dyn Out,
) -> io::Result<()> {
    let places = places.behind(size);
    let size = places.size();
    let rest = Spread::new(disk, places, size);
    if has_content(&rest, 0, &out.meter())? {
        out.file(&format!("{path} {BEHIND}"), &mut Pieces::whole(&rest));
    }
    Ok(())
}

/// What comes before it, which belongs to nobody. Machines start from there.
fn before(disk: &dyn Disk, end: u64, out: &mut dyn Out) -> io::Result<()> {
    let start = Part::new(disk, 0, end);
    if has_content(&start, 0, &out.meter())? {
        out.file("(start)", &mut Pieces::whole(&start));
    }
    Ok(())
}

/// Whether there is anything but zeros from here on.
fn has_content(disk: &dyn Disk, mut at: u64, meter: &Meter) -> io::Result<bool> {
    let size = disk.size().saturating_sub(at).min(64 << 10);
    let mut buffer = vec![0; size as usize];
    while at < disk.size() {
        let hole = disk.hole(at)?;
        if hole > 0 {
            at += hole;
            continue;
        }
        let count = (disk.size() - at).min(buffer.len() as u64) as usize;
        meter.pay(count)?;
        disk.read_at(at, &mut buffer[..count])?;
        if buffer[..count].iter().any(|byte| *byte != 0) {
            return Ok(true);
        }
        at += count as u64;
    }
    Ok(false)
}

/// One stream of zlib that is all there is, but for zeros behind it. Anything else would
/// be seen by nobody.
fn zlib(packed: &[u8], size: u64) -> io::Result<Vec<u8>> {
    let mut input = flate2::bufread::ZlibDecoder::new(packed);
    let bytes = exactly(&mut input, size)?;
    match input.read(&mut [0])? == 0 && is_empty(input.into_inner()) {
        true => Ok(bytes),
        false => Err(damaged()),
    }
}

/// Parts that are shorter than this are looked at together too.
const SHORT: usize = 1 << 10;

/// What a stream says besides what is packed in it. `file` is what the whole is called.
pub fn aside(aside: &compress::Aside, file: &str, out: &mut dyn Out) {
    if aside.wrong_checksum {
        out.missed("(aside)", "has a wrong checksum");
    }
    if aside.unusual_gzip {
        out.missed("(aside)", "has unusual or varying gzip header fields");
    }
    // The usual name is that of the file before it was packed.
    let file = file.rsplit('/').next().unwrap_or_default();
    let before = file.rsplit_once('.').map_or(file, |(name, _)| name);
    let is_usual = |name: &[u8]| {
        let name = name.strip_prefix(before.as_bytes());
        name.is_some_and(|rest| rest.is_empty() || rest == b".tar")
    };
    for (index, name) in aside
        .names
        .iter()
        .filter(|name| !is_usual(name))
        .enumerate()
    {
        let path = match index {
            0 => "(aside)/name".to_owned(),
            _ => format!("(aside)/name {}", index + 1),
        };
        // The bytes themselves if they aren't one.
        let known = text(name);
        match known.contains(char::is_control) {
            true => out.file(&path, &mut &name[..]),
            false => out.file(&path, &mut known.as_bytes()),
        }
    }
    parts(aside, "(aside)", out);
}

/// Show each of these parts, and those that are short once more in a row, since somebody
/// could have cut something.
fn parts(aside: &compress::Aside, name: &str, out: &mut dyn Out) {
    for (index, part) in aside.parts.iter().enumerate() {
        out.file(&format!("{name}/{}", index + 1), &mut &part[..]);
    }
    let short = aside.parts.iter().filter(|part| part.len() < SHORT);
    let short: Vec<&[u8]> = short.map(|part| &part[..]).collect();
    if short.len() > 1 {
        out.file(&format!("{name}/all"), &mut &short.concat()[..]);
    }
    if aside.is_cut {
        out.missed(name, "has more than is kept of what nothing reads");
    }
}

fn is_empty(bytes: &[u8]) -> bool {
    bytes.iter().all(|byte| *byte == 0)
}

/// Text of Windows, in UTF-8 or in what was usual before, of which only the letters
/// of Western Europe are told apart.
fn text(bytes: &[u8]) -> String {
    match std::str::from_utf8(bytes) {
        Ok(text) => text.to_owned(),
        Err(_) => bytes.iter().map(|byte| char::from(*byte)).collect(),
    }
}

/// Updates for processors of Intel and AMD, which most systems start with.
fn is_microcode(head: &[u8]) -> bool {
    let long = |at: usize| {
        let field = head.get(at..at + 4).and_then(|field| field.first_chunk());
        field.map_or(0, |field| u32::from_le_bytes(*field))
    };
    // Two versions that never changed, and a date between them that begins with the
    // year, in digits of four bits.
    let is_intel = long(0) == 1 && long(20) == 1 && long(8) as u16 >> 8 == 0x20;
    is_intel || head.starts_with(b"DMA\0") && long(4) == 0
}

/// The contents of a link are the path it leads to, and longer than this is none.
pub const MAX_LINK: u64 = 4 << 10;

/// Give out what is called a link, unless its contents are a path. Not everyone who
/// unpacks it knows links, and one who doesn't takes whatever is in it for a file.
pub fn link(name: &str, content: &mut dyn Read, out: &mut dyn Out) -> io::Result<()> {
    let mut leads = Vec::new();
    (&mut *content).take(MAX_LINK).read_to_end(&mut leads)?;
    if !is_path(&leads) || leads.len() as u64 == MAX_LINK {
        out.file(name, &mut io::Cursor::new(leads).chain(content));
    } else {
        let leads = String::from_utf8_lossy(&leads);
        out.link(name, leads.trim_end_matches('\0'));
    }
    Ok(())
}

pub fn is_path(bytes: &[u8]) -> bool {
    std::str::from_utf8(bytes).is_ok_and(|to| !to.trim_end_matches('\0').contains(char::is_control))
}

/// Skip exactly this much, for which has to be paid: it can be compressed zeros.
pub fn skip(input: &mut dyn Read, count: u64, out: &mut dyn Out) -> io::Result<()> {
    let mut buffer = [0; 8 << 10];
    let mut left = count;
    while left > 0 {
        let most = usize::try_from(left).map_or(buffer.len(), |left| left.min(buffer.len()));
        let read = input.read(&mut buffer[..most])?;
        if read == 0 {
            return Err(damaged());
        }
        out.pay(read)?;
        left -= read as u64;
    }
    Ok(())
}

/// Exactly this many bytes, without taking memory for more than are there.
pub fn exactly(input: &mut dyn Read, count: u64) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    (&mut *input).take(count).read_to_end(&mut bytes)?;
    if bytes.len() as u64 == count {
        Ok(bytes)
    } else {
        Err(damaged())
    }
}
