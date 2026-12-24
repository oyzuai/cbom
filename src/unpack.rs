//! The formats that packages, installers and disk images are made of. Each reader
//! takes one apart and gives the files in it to an [`Out`], and keeps to what it
//! says: every byte that comes out is counted there, and so is every step that a
//! small file could ask for again and again.
//!
//! Nothing that can't be read is passed over. Links, folders and devices have
//! nothing to read, and are the only entries that are left out.

pub mod compress;
pub mod cpio;
pub mod rpm;

use crate::{Budget, SPENT};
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
    /// A file in it, with its name from the top of the package on.
    fn file(&mut self, name: &str, content: &mut dyn Read);
    /// A file in it that can't be read, and why.
    fn missed(&mut self, name: &str, reason: &str);
    /// A folder, or something else that is there and has nothing to read.
    fn empty(&mut self, name: &str);
    /// A link, and the path that it leads to.
    fn link(&mut self, name: &str, to: &str);
    /// The same file goes on as something else, such as an archive behind a header.
    fn same(&mut self, content: &mut dyn Read) -> io::Result<()>;
    fn meter(&self) -> Meter;
    /// Something other than handing out a file was done, this many times.
    fn pay(&mut self, work: usize) -> io::Result<()>;
    /// This much memory is taken until the end of the package. It fails if that is
    /// more than there may be.
    fn hold(&mut self, bytes: u64) -> io::Result<()>;
    /// How much more may be taken.
    fn memory(&self) -> u64;
}

/// What stands behind the end of something, which is a file by itself.
pub const BEHIND: &str = "(behind the end)";

pub fn damaged() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "damaged archive")
}

/// What is known by how it begins, and can't be read.
pub fn unknown(head: &[u8]) -> Option<&'static str> {
    const PACKED: &str = "is compressed in a way that is not read yet";
    const KNOWN: [(&[u8], &str); 8] = [
        // compress, pack, lzop, lzip and lrzip.
        (b"\x1f\x9d", PACKED),
        (b"\x1f\x1e", PACKED),
        (b"\x89LZO\0\r\n\x1a\n", PACKED),
        (b"LZIP", PACKED),
        (b"LRZI", PACKED),
        (b"ADBd", APK),
        (b"ADBc", APK),
        (b"ADB.", APK),
    ];
    const APK: &str = "is a package of Alpine in its third form, which is not read yet";
    if is_microcode(head) {
        return Some("is microcode, which only the maker of the processor can read");
    }
    let known = KNOWN.iter().find(|(mark, _)| head.starts_with(mark));
    known.map(|(_, reason)| *reason)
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
