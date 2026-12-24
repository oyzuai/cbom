//! Compressed files, told by how they begin. The decoders are libraries, and what
//! they may take of memory is known from the header before they start.

use super::damaged;
use crate::archive;
use std::io::{self, Read};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Gzip,
    Zstandard,
    Xz,
    Lzma,
    Bzip2,
    Lz4,
    Pbzx,
}

/// Chrome's package for Debian asks for 256 MiB, which is the most seen so far.
const MOST: u64 = 512 << 20;
/// What a decoder takes besides its dictionary.
const BESIDES: u64 = 1 << 20;

pub fn kind(head: &[u8]) -> Option<Kind> {
    Some(match head {
        [0x1f, 0x8b, ..] => Kind::Gzip,
        [0xfd, b'7', b'z', b'X', b'Z', 0, ..] => Kind::Xz,
        // The size of a block, and the mark of the first one or of the end.
        [b'B', b'Z', b'h', b'1'..=b'9', 0x31, 0x41, 0x59, 0x26, 0x53, 0x59, ..]
        | [b'B', b'Z', b'h', b'1'..=b'9', 0x17, 0x72, 0x45, 0x38, 0x50, 0x90, ..] => Kind::Bzip2,
        [0x04, 0x22, 0x4d, 0x18, ..] | [0x02, 0x21, 0x4c, 0x18, ..] => Kind::Lz4,
        [b'p', b'b', b'z', b'x', 0, 0, 0, 0, ..] => Kind::Pbzx,
        _ if archive::is_zstandard(head) => Kind::Zstandard,
        _ if is_lzma(head) => Kind::Lzma,
        _ => return None,
    })
}

/// There is no mark, so all of the header has to be as programs write it: the
/// usual settings, a round size for the dictionary, and a size that can be.
fn is_lzma(head: &[u8]) -> bool {
    let Some(header) = head.first_chunk::<14>() else {
        return false;
    };
    let dictionary = u32::from_le_bytes([header[1], header[2], header[3], header[4]]);
    let round = dictionary.is_power_of_two() || (dictionary / 3).is_power_of_two();
    let size = &header[5..13];
    header[0] == 0x5d
        && dictionary >= 1 << 12
        && (round && dictionary % 2 == 0 || dictionary == u32::MAX)
        && (size == [0xff; 8] || size[5..] == [0; 3])
        && header[13] == 0
}

pub const TOO_MUCH: &str = "takes more memory to unpack than is allowed";

/// How much memory it takes to unpack something that begins like this.
pub fn needs(kind: Kind, head: &[u8]) -> u64 {
    BESIDES
        + match kind {
            Kind::Gzip => 0,
            // Its decoder has a limit of its own.
            Kind::Zstandard => 0,
            Kind::Bzip2 => 8 << 20,
            Kind::Lz4 => 16 << 20,
            Kind::Pbzx => 2 * MAX_CHUNK + CHUNK_DICTIONARY,
            Kind::Lzma => head.get(1..5).map_or(u64::MAX >> 1, |size| {
                u32::from_le_bytes([size[0], size[1], size[2], size[3]]).into()
            }),
            Kind::Xz => xz_dictionary(head).unwrap_or(64 << 20),
        }
}

/// What the first block says of its dictionary. All of a file have the same one,
/// and the decoder stops at a block that asks for more.
fn xz_dictionary(head: &[u8]) -> Option<u64> {
    let block = head.get(12..)?;
    let (flags, mut rest) = (*block.get(1)?, block.get(2..)?);
    let mut number = || {
        let mut value = 0_u64;
        for shift in (0..63).step_by(7) {
            let (byte, after) = rest.split_first()?;
            rest = after;
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return Some((value, rest));
            }
        }
        None
    };
    for _ in 0..(flags >> 6).count_ones() {
        number()?;
    }
    for _ in 0..=flags & 3 {
        let (filter, _) = number()?;
        let (length, properties) = number()?;
        if filter == 0x21 {
            let bits = *properties.first()?;
            return Some(match bits {
                40 => u32::MAX.into(),
                0..40 => (2 | u64::from(bits & 1)) << (bits / 2 + 11),
                _ => return None,
            });
        }
        for _ in 0..length {
            number()?;
        }
    }
    None
}

/// `None` if it takes more memory than this to unpack it.
pub fn open<'a>(
    kind: Kind,
    head: &[u8],
    input: impl Read + 'a,
    memory: u64,
) -> io::Result<Option<Box<dyn Read + 'a>>> {
    let needs = needs(kind, head);
    if needs > memory.min(MOST) {
        return Ok(None);
    }
    let kib = u32::try_from(needs.div_ceil(1 << 10)).unwrap_or(u32::MAX - 1);
    Ok(Some(match kind {
        Kind::Gzip => Box::new(flate2::read::MultiGzDecoder::new(input)),
        Kind::Zstandard => Box::new(archive::Frames::new(input)),
        Kind::Xz => Box::new(lzma_rust2::XzReader::new_mem_limit(input, true, kib)),
        Kind::Lzma => Box::new(
            lzma_rust2::LzmaReader::new_mem_limit(input, kib, None).map_err(|_| damaged())?,
        ),
        Kind::Bzip2 => Box::new(bzip2::read::MultiBzDecoder::new(input)),
        Kind::Lz4 => Box::new(Lz4::new(input)),
        Kind::Pbzx => Box::new(Pbzx::new(input)),
    }))
}

/// Apple's programs make chunks of 16 MiB.
const MAX_CHUNK: u64 = 32 << 20;
const CHUNK_DICTIONARY: u64 = 64 << 20;

/// What macOS packs the files of its installers with: chunks that are xz each, or as
/// they are if that made them no smaller.
struct Pbzx<R> {
    input: R,
    begun: bool,
    chunk: io::Cursor<Vec<u8>>,
}

impl<R: Read> Pbzx<R> {
    fn new(input: R) -> Self {
        Self {
            input,
            begun: false,
            chunk: io::Cursor::default(),
        }
    }

    /// Whether there was another one.
    fn next(&mut self) -> io::Result<bool> {
        if !self.begun {
            super::exactly(&mut self.input, 12)?;
            self.begun = true;
        }
        let mut head = Vec::new();
        (&mut self.input).take(16).read_to_end(&mut head)?;
        if head.is_empty() {
            return Ok(false);
        }
        let (Some(size), Some(packed)) = (head.first_chunk(), head.last_chunk()) else {
            return Err(damaged());
        };
        let (size, packed) = (u64::from_be_bytes(*size), u64::from_be_bytes(*packed));
        if head.len() < 16 || size > MAX_CHUNK || packed > MAX_CHUNK {
            return Err(damaged());
        }
        let bytes = super::exactly(&mut self.input, packed)?;
        let chunk = if packed == size {
            bytes
        } else {
            let kib = (CHUNK_DICTIONARY >> 10) as u32;
            let mut reader = lzma_rust2::XzReader::new_mem_limit(&bytes[..], true, kib);
            super::exactly(&mut reader, size)?
        };
        self.chunk = io::Cursor::new(chunk);
        Ok(true)
    }
}

impl<R: Read> Read for Pbzx<R> {
    fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
        loop {
            let count = self.chunk.read(into)?;
            if count > 0 || into.is_empty() || !self.next()? {
                return Ok(count);
            }
        }
    }
}

/// The frames of LZ4, one after the other, in today's form and in the first one,
/// which Linux still uses for itself. The sums in them are not checked.
struct Lz4<R> {
    input: R,
    frame: Option<Frame>,
    /// What came out last, behind as much of what came before as may be asked for.
    out: Vec<u8>,
    given: usize,
    /// Room for one block, kept because a small file can have very many.
    room: Vec<u8>,
    ended: bool,
}

#[derive(Clone, Copy)]
struct Frame {
    block: usize,
    /// Blocks can go back to those before them.
    linked: bool,
    block_sums: bool,
    sum: bool,
    old: bool,
}

const LZ4: u32 = 0x184d_2204;
const OLD_LZ4: u32 = 0x184c_2102;
const OLD_BLOCK: usize = 8 << 20;
const WINDOW: usize = 64 << 10;

impl<R: Read> Lz4<R> {
    fn new(input: R) -> Self {
        Self {
            input,
            frame: None,
            out: Vec::new(),
            given: 0,
            room: Vec::new(),
            ended: false,
        }
    }

    /// `None` where the input ends, which it may only do between two parts.
    fn number(&mut self) -> io::Result<Option<u32>> {
        let mut bytes = Vec::with_capacity(4);
        (&mut self.input).take(4).read_to_end(&mut bytes)?;
        match bytes.first_chunk() {
            Some(bytes) => Ok(Some(u32::from_le_bytes(*bytes))),
            None if bytes.is_empty() => Ok(None),
            None => Err(damaged()),
        }
    }

    fn begin(&mut self, mark: u32) -> io::Result<Frame> {
        self.out.clear();
        self.given = 0;
        if mark == OLD_LZ4 {
            return Ok(Frame {
                block: OLD_BLOCK,
                linked: false,
                block_sums: false,
                sum: false,
                old: true,
            });
        }
        let mut about = [0; 2];
        self.input.read_exact(&mut about)?;
        let [flags, size] = about;
        // A dictionary would have to come from somewhere else.
        if mark != LZ4 || flags >> 6 != 1 || flags & 1 != 0 {
            return Err(damaged());
        }
        // The size of it all, and a sum of this header.
        let mut rest = [0; 9];
        let more = if flags & 8 != 0 { 9 } else { 1 };
        self.input.read_exact(&mut rest[..more])?;
        Ok(Frame {
            block: match size >> 4 & 7 {
                size @ 4..=7 => 1 << (8 + 2 * size),
                _ => return Err(damaged()),
            },
            linked: flags & 0x20 == 0,
            block_sums: flags & 0x10 != 0,
            sum: flags & 4 != 0,
            old: false,
        })
    }

    fn block(&mut self, frame: Frame, size: u32) -> io::Result<()> {
        let (plain, size) = match frame.old {
            true => (false, size),
            false => (size >> 31 == 1, size & !(1 << 31)),
        };
        let size = size as usize;
        if size > lz4_flex::block::get_maximum_output_size(frame.block) {
            return Err(damaged());
        }
        let packed = super::exactly(&mut self.input, size as u64)?;
        if frame.block_sums {
            self.input.read_exact(&mut [0; 4])?;
        }
        // What nobody can ask for any more is dropped, though not every time.
        if self.out.len() > 4 * WINDOW {
            self.out.drain(..self.out.len() - WINDOW);
        }
        self.given = self.out.len();
        if plain {
            self.out.extend(packed);
            return Ok(());
        }
        self.room.resize(frame.block, 0);
        let before = match frame.linked {
            true => &self.out[self.out.len().saturating_sub(WINDOW)..],
            false => &[],
        };
        let count = lz4_flex::block::decompress_into_with_dict(&packed, &mut self.room, before);
        let count = count.map_err(|_| damaged())?;
        self.out.extend(&self.room[..count]);
        Ok(())
    }

    /// Go on to what comes next. `false` at the end.
    fn next(&mut self) -> io::Result<bool> {
        let Some(frame) = self.frame else {
            let Some(mark) = self.number()? else {
                return Ok(false);
            };
            self.frame = Some(self.begin(mark)?);
            return Ok(true);
        };
        match self.number()? {
            // The old form has no mark for its end.
            None if frame.old => return Ok(false),
            None => return Err(damaged()),
            Some(mark @ (LZ4 | OLD_LZ4)) if frame.old => self.frame = Some(self.begin(mark)?),
            Some(0) if !frame.old => {
                if frame.sum {
                    self.input.read_exact(&mut [0; 4])?;
                }
                self.frame = None;
            }
            Some(size) => self.block(frame, size)?,
        }
        Ok(true)
    }
}

impl<R: Read> Read for Lz4<R> {
    fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
        if into.is_empty() {
            return Ok(0);
        }
        while self.given == self.out.len() {
            if self.ended || !self.next()? {
                self.ended = true;
                return Ok(0);
            }
        }
        let rest = &self.out[self.given..];
        let count = rest.len().min(into.len());
        into[..count].copy_from_slice(&rest[..count]);
        self.given += count;
        Ok(count)
    }
}
