//! Compressed files, told by how they begin. The decoders are libraries, and what
//! they may take of memory is known from the header before they start.

use super::{damaged, Meter};
use bzip2::bufread::BzDecoder;
use ruzstd::decoding::FrameDecoder;
use std::{
    hash::Hasher,
    io::{self, BufRead, Read},
};
use twox_hash::XxHash32;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Gzip,
    Zstandard,
    Xz,
    Lzip,
    Lzma,
    Bzip2,
    Lz4,
    Pbzx,
}

/// Chrome's package for Debian asks for 256 MiB, which is the most seen so far.
const MOST: u64 = 512 << 20;
/// What a decoder takes besides its dictionary.
const BESIDES: u64 = 1 << 20;
/// What a stream says besides what is packed is kept up to here.
const MAX_ASIDE: usize = 512 << 10;
/// What each of those takes besides its bytes.
const PART: usize = 64;

pub fn kind(head: &[u8]) -> Option<Kind> {
    Some(match head {
        [0x1f, 0x8b, ..] => Kind::Gzip,
        [b'L', b'Z', b'I', b'P', ..] => Kind::Lzip,
        [0xfd, b'7', b'z', b'X', b'Z', 0, ..] => Kind::Xz,
        // The size of a block, and the mark of the first one or of the end.
        [b'B', b'Z', b'h', b'1'..=b'9', 0x31, 0x41, 0x59, 0x26, 0x53, 0x59, ..]
        | [b'B', b'Z', b'h', b'1'..=b'9', 0x17, 0x72, 0x45, 0x38, 0x50, 0x90, ..] => Kind::Bzip2,
        [0x04, 0x22, 0x4d, 0x18, ..] | [0x02, 0x21, 0x4c, 0x18, ..] => Kind::Lz4,
        [b'p', b'b', b'z', b'x', 0, 0, 0, 0, ..] => Kind::Pbzx,
        [0x28, 0xb5, 0x2f, 0xfd, ..] => Kind::Zstandard,
        _ if is_skippable(head) => Kind::Zstandard,
        _ if is_lzma(head) => Kind::Lzma,
        _ => return None,
    })
}

/// Something else can stand between the frames of Zstandard and of LZ4.
fn is_skippable(head: &[u8]) -> bool {
    matches!(head, [0x50..=0x5f, 0x2a, 0x4d, 0x18, ..])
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
            // Of LZ4 there can be a block, the same packed, and the one before.
            Kind::Lz4 => 26 << 20,
            Kind::Zstandard if is_skippable(head) => 26 << 20,
            // Its decoder has a limit of its own.
            Kind::Zstandard => 0,
            Kind::Bzip2 => 8 << 20,
            Kind::Pbzx => 2 * MAX_CHUNK + CHUNK_DICTIONARY,
            Kind::Lzma => head.get(1..5).map_or(u64::MAX >> 1, |size| {
                u32::from_le_bytes([size[0], size[1], size[2], size[3]]).into()
            }),
            // The low five bits give a power of two. The high three say how
            // many sixteenths of it to leave out. The decoder checks the range.
            Kind::Lzip => head.get(5).map_or(0, |size| {
                let base = 1_u64 << (size & 31);
                base - (base >> 4) * u64::from(size >> 5)
            }),
            Kind::Xz => xz_dictionary(head).unwrap_or(64 << 20),
        }
}

/// An lzip producer can shrink the first member's dictionary independently
/// of later members. Leave room for the standard presets (up to 64 MiB),
/// but never reserve over half the available space just for possible growth.
/// This is a ceiling, not an allocation. Each decoder still pays for its
/// own header and dictionary before it starts.
pub fn reservation(kind: Kind, head: &[u8], memory: u64) -> u64 {
    let first = needs(kind, head);
    if kind == Kind::Lzip {
        first.max((memory / 2).min(BESIDES + (64 << 20)))
    } else {
        first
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
pub fn open<'a, R: Read + 'a>(
    kind: Kind,
    head: &[u8],
    input: R,
    memory: u64,
    meter: &Meter,
) -> Option<Streams<'a, R>> {
    let needs = reservation(kind, head, memory);
    (needs <= memory.min(MOST)).then(|| Streams {
        kind: (!is_skippable(head)).then_some(kind),
        needs,
        meter: meter.clone(),
        now: None,
        next: Some(Input::new(input)),
        has_failed: false,
        first_gzip: None,
        aside: None,
        given: 0,
        given_before: 0,
        start: 0,
        frames: Vec::new(),
        skipped: Vec::new(),
        is_filled: false,
        last: None,
        ends: None,
    })
}

/// How much of a stream has to be there to tell what it is.
const HEAD: usize = 512;

/// What is unpacked, with a place for what was read too early.
pub struct Input<R> {
    back: Vec<u8>,
    at: usize,
    input: io::BufReader<R>,
    /// How much was taken from it by now.
    taken: u64,
}

impl<R: Read> Input<R> {
    pub fn new(input: R) -> Self {
        Self {
            back: Vec::new(),
            at: 0,
            input: io::BufReader::new(input),
            taken: 0,
        }
    }

    /// Only once all of it was read, since it reads ahead.
    pub fn into_inner(self) -> R {
        self.input.into_inner()
    }

    /// Returns whether anything else follows.
    pub fn skip_zeros(&mut self, meter: &Meter) -> io::Result<bool> {
        loop {
            let next = self.fill_buf()?;
            let zeros = next.iter().take_while(|byte| **byte == 0).count();
            if zeros < next.len() || next.is_empty() {
                let is_there = !next.is_empty();
                self.consume(zeros);
                return Ok(is_there);
            }
            meter.pay(zeros)?;
            self.consume(zeros);
        }
    }

    /// What comes next, as far as it is there, and at most this much.
    fn peek(&mut self, most: usize) -> io::Result<&[u8]> {
        if self.back.len() - self.at < most {
            self.back.drain(..self.at);
            self.at = 0;
            let missing = most - self.back.len();
            let input = &mut self.input;
            input.take(missing as u64).read_to_end(&mut self.back)?;
        }
        let rest = &self.back[self.at..];
        Ok(&rest[..rest.len().min(most)])
    }

    fn give_back(&mut self, mut bytes: Vec<u8>) {
        self.taken -= bytes.len() as u64;
        bytes.extend(&self.back[self.at..]);
        (self.back, self.at) = (bytes, 0);
    }
}

impl<R: Read> Read for Input<R> {
    fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
        let count = if self.at == self.back.len() {
            self.input.read(into)?
        } else {
            let count = (&self.back[self.at..]).read(into)?;
            self.at += count;
            count
        };
        self.taken += count as u64;
        Ok(count)
    }
}

impl<R: Read> BufRead for Input<R> {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        match self.at == self.back.len() {
            true => self.input.fill_buf(),
            false => Ok(&self.back[self.at..]),
        }
    }

    fn consume(&mut self, count: usize) {
        self.taken += count as u64;
        match self.at == self.back.len() {
            true => self.input.consume(count),
            false => self.at += count,
        }
    }
}

/// A decoder that ends where its stream does, and has the rest of the input.
pub trait Stream<R>: Read {
    /// Only asked when the whole frame has been read.
    fn wrong_checksum(&self) -> bool {
        false
    }

    fn rest(self: Box<Self>) -> Input<R>;
}

impl<R: Read> Stream<R> for flate2::bufread::GzDecoder<Input<R>> {
    fn rest(self: Box<Self>) -> Input<R> {
        self.into_inner()
    }
}

impl<R: Read> Stream<R> for ruzstd::decoding::StreamingDecoder<Input<R>, FrameDecoder> {
    fn wrong_checksum(&self) -> bool {
        self.decoder
            .get_checksum_from_data()
            .is_some_and(|sum| self.decoder.get_calculated_checksum() != Some(sum))
    }

    fn rest(self: Box<Self>) -> Input<R> {
        self.into_inner()
    }
}

impl<R: Read> Stream<R> for lzma_rust2::XzReader<Input<R>> {
    fn rest(self: Box<Self>) -> Input<R> {
        self.into_inner()
    }
}

impl<R: Read> Stream<R> for lzma_rust2::LzmaReader<Input<R>> {
    fn rest(self: Box<Self>) -> Input<R> {
        let (mut input, unread) = self.into_parts();
        input.give_back(unread);
        input
    }
}

/// One member at a time, so the next dictionary is checked before it is allocated.
struct Lzip<R> {
    input: Input<R>,
    decoder: lzma_rust2::LzipStream,
}

impl<R: Read> Read for Lzip<R> {
    fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
        use lzma_rust2::Action;
        while !self.decoder.is_finished() && !into.is_empty() {
            let bytes = self.input.fill_buf()?;
            let action = if bytes.is_empty() {
                Action::Finish
            } else {
                Action::Run
            };
            let part = self.decoder.process(bytes, into, action)?;
            self.input.consume(part.bytes_consumed);
            if part.bytes_produced > 0 {
                return Ok(part.bytes_produced);
            }
            if part.bytes_consumed == 0 && !self.decoder.is_finished() {
                return Err(damaged());
            }
        }
        Ok(0)
    }
}

impl<R: Read> Stream<R> for Lzip<R> {
    fn rest(mut self: Box<Self>) -> Input<R> {
        self.input.give_back(self.decoder.unused_input().to_vec());
        self.input
    }
}

impl<R: Read> Stream<R> for BzDecoder<Input<R>> {
    fn rest(self: Box<Self>) -> Input<R> {
        self.into_inner()
    }
}

impl<R: Read> Stream<R> for Pbzx<R> {
    fn rest(self: Box<Self>) -> Input<R> {
        self.input
    }
}

impl<R: Read> Stream<R> for Lz4<R> {
    fn wrong_checksum(&self) -> bool {
        self.wrong_checksum
    }

    fn rest(self: Box<Self>) -> Input<R> {
        self.input
    }
}

/// The streams of a compressed file, one after the other, as long as they are all
/// packed the same way. Whatever else follows is left for [`Streams::rest`]: no
/// decoder decides by itself that what is behind the end doesn't matter.
pub struct Streams<'a, R> {
    /// `None` until something says it, for the frames to skip that LZ4 and
    /// Zstandard have in common.
    kind: Option<Kind>,
    needs: u64,
    meter: Meter,
    now: Option<Box<dyn Stream<R> + 'a>>,
    next: Option<Input<R>>,
    /// Some decoders never answer when they are asked again after that.
    has_failed: bool,
    /// The time, compression flags and system of the first gzip member.
    first_gzip: Option<[u8; 6]>,
    /// `None` if nobody is going to look at it.
    aside: Option<Aside>,
    /// How much came out of all of them, and of those before the last one.
    given: u64,
    given_before: u64,
    /// Where the last one began, and the sizes of each that is Zstandard.
    start: u64,
    frames: Vec<[u32; 2]>,
    /// The last two frames that are skipped, if nothing else came behind them.
    skipped: Vec<(u64, Vec<u8>)>,
    /// Whether one of those had only zeros.
    is_filled: bool,
    /// What only stands at the end of everything, with how much had come out before it. It
    /// is something else if anything follows.
    last: Option<(u64, Vec<u8>)>,
    /// Where the stream that is read now ends, according to what was skipped in front of
    /// it. That is only what it seems to be if this is right.
    ends: Option<(u64, Vec<u8>)>,
}

/// What every unpacker skips: the name, the comment and the extra field in the header of a
/// gzip, and the frames that LZ4 and Zstandard have for anything.
#[derive(Default)]
pub struct Aside {
    pub wrong_checksum: bool,
    pub unusual_gzip: bool,
    pub parts: Vec<Vec<u8>>,
    pub names: Vec<Vec<u8>>,
    kept: usize,
    /// Whether there was more than is kept.
    pub is_cut: bool,
}

impl Aside {
    /// Keep it, unless it is zeros.
    pub fn add(&mut self, part: &[u8]) {
        if !super::is_empty(part) && self.has_room(part) {
            self.parts.push(part.to_vec());
        }
    }

    fn add_name(&mut self, name: &[u8]) {
        // Each part of a file that was packed in parts can have it.
        if self.names.last().is_none_or(|last| last != name) && self.has_room(name) {
            self.names.push(name.to_vec());
        }
    }

    fn has_room(&mut self, part: &[u8]) -> bool {
        let kept = self.kept + part.len() + PART;
        self.is_cut |= kept > MAX_ASIDE;
        if kept <= MAX_ASIDE {
            self.kept = kept;
        }
        kept <= MAX_ASIDE
    }
}

/// Where the list of the files in a gzip starts, which is what the extra field in the last
/// header of an image layer says that can be read in parts (eStargz).
fn stargz(extra: &[u8]) -> Option<u64> {
    let place = extra.strip_prefix(b"SG\x16\0")?.strip_suffix(b"STARGZ")?;
    let is_number = place.len() == 16 && place.iter().all(u8::is_ascii_hexdigit);
    let place = std::str::from_utf8(place).ok().filter(|_| is_number)?;
    u64::from_str_radix(place, 16).ok()
}

/// Whether this is the end of an image layer that can be read in parts (zstd:chunked). It
/// says where one or two lists are, and how large they are when they are unpacked. Those
/// are in the last two frames that every reader skips, given with their places.
fn is_chunked(part: &[u8], skipped: &[(u64, Vec<u8>)], meter: &Meter) -> io::Result<bool> {
    let (numbers, []) = part.as_chunks::<8>() else {
        return Ok(false);
    };
    let [numbers @ .., mark] = numbers else {
        return Ok(false);
    };
    let numbers: Vec<u64> = numbers.iter().map(|n| u64::from_le_bytes(*n)).collect();
    let [first @ .., _, _, _, _] = &numbers[..] else {
        return Ok(false);
    };
    let ([_, _, _], [_, _, _, 1, second @ ..]) = (first, &numbers[..]) else {
        return Ok(false);
    };
    if mark != b"GNUlInUx" || first[..2] == second[..2] {
        return Ok(false);
    }
    for list in [first, second] {
        // Older programs write only the first one.
        if list == second && *list == [0; 3] {
            continue;
        }
        let part = skipped
            .iter()
            .find(|(at, part)| [*at, part.len() as u64] == list[..2]);
        let Some((_, part)) = part else {
            return Ok(false);
        };
        if !has_size(part, list[2], meter)? {
            return Ok(false);
        }
    }
    Ok(true)
}

/// Whether this is Zstandard, and as long as this when it is unpacked.
fn has_size(part: &[u8], size: u64, meter: &Meter) -> io::Result<bool> {
    let opened = match kind(part) {
        Some(kind @ Kind::Zstandard) => open(kind, part, part, MOST, meter),
        _ => None,
    };
    let Some(mut opened) = opened else {
        return Ok(false);
    };
    let mut buffer = [0; 8 << 10];
    let mut left = size;
    loop {
        meter.pay(buffer.len())?;
        match opened.read(&mut buffer) {
            Ok(0) => return Ok(left == 0),
            Ok(count) if count as u64 <= left => left -= count as u64,
            _ => return Ok(false),
        }
    }
}

/// Whether this is the list of all frames before it, by their sizes, with which one can
/// start to read in the middle. One with sums isn't known, since they aren't checked.
fn is_seek_table(part: &[u8], frames: &[[u32; 2]]) -> bool {
    let Some((rows, end)) = part.split_last_chunk::<9>() else {
        return false;
    };
    let (rows, []) = rows.as_chunks::<8>() else {
        return false;
    };
    let count = (frames.len() as u32).to_le_bytes();
    let row = |row: &[u8; 8]| [0, 4].map(|at| super::disk::u32_at(row, at));
    end[..4] == count
        && end[4..] == [0, 0xb1, 0xea, 0x92, 0x8f]
        && rows.iter().map(row).eq(frames.iter().copied())
}

impl<'a, R: Read + 'a> Streams<'a, R> {
    /// Keep what isn't packed for [`Streams::aside`]. For everyone else a stream that has
    /// something like that is damaged.
    pub fn with_aside(mut self) -> Self {
        self.aside = Some(Aside::default());
        self
    }

    pub fn aside(&mut self) -> Aside {
        self.aside.take().unwrap_or_default()
    }

    fn note(&mut self, part: &[u8]) -> io::Result<()> {
        self.meter.pay(part.len() + PART)?;
        if !super::is_empty(part) {
            self.aside.as_mut().ok_or_else(damaged)?.add(part);
        }
        Ok(())
    }

    /// A gzip time is any unsigned count of seconds since 1970, or zero.
    /// A series of different times or settings deserves a look as a whole.
    fn gzip_fields(&mut self, fields: [u8; 6]) -> io::Result<()> {
        let first = *self.first_gzip.get_or_insert(fields);
        let usual = matches!(fields[4], 0 | 2 | 4) && matches!(fields[5], 0..=13 | 255);
        let already = self.aside.as_ref().is_some_and(|aside| aside.unusual_gzip);
        if usual && first == fields && !already {
            return Ok(());
        }
        self.aside.as_mut().ok_or_else(damaged)?.unusual_gzip = true;
        if first != fields && !already {
            self.note(&first)?;
        }
        self.note(&fields)
    }

    /// `start` is where the header does, and `before` where the one before it did.
    fn note_header(
        &mut self,
        header: &flate2::GzHeader,
        start: u64,
        before: u64,
    ) -> io::Result<()> {
        match header.extra() {
            // The size of this part, for whoever starts to read in the middle (BGZF).
            Some(extra @ [b'B', b'C', 2, 0, low, high]) => {
                let size = u64::from(u16::from_le_bytes([*low, *high])) + 1;
                self.ends = Some((start + size, extra.to_vec()));
            }
            // The list is in the stream before, and nothing is in this one.
            Some(extra) if start > 0 && stargz(extra) == Some(before) => {
                self.last = Some((self.given, extra.to_vec()));
            }
            Some(extra) => self.note(extra)?,
            None => {}
        }
        if let Some(comment) = header.comment() {
            self.note(comment)?;
        }
        if let Some(name) = header.filename().filter(|name| !name.is_empty()) {
            self.meter.pay(name.len() + PART)?;
            self.aside.as_mut().ok_or_else(damaged)?.add_name(name);
        }
        Ok(())
    }

    /// A frame that is skipped, which ended here.
    fn note_frame(&mut self, mark: u8, part: &[u8], at: u64) -> io::Result<()> {
        // The size of the frame that comes next, for whoever unpacks many at once (pzstd).
        if let (0x50, [n0, n1, n2, n3]) = (mark, part) {
            let size = u64::from(u32::from_le_bytes([*n0, *n1, *n2, *n3]));
            self.ends = Some((at + size, part.to_vec()));
            return Ok(());
        }
        self.meter.pay(part.len())?;
        let is_known = match mark {
            0x50 => is_chunked(part, &self.skipped, &self.meter)?,
            0x5e => is_seek_table(part, &self.frames),
            _ => false,
        };
        if self.skipped.len() > 1 {
            self.skipped.remove(0);
        }
        self.skipped.push((at - part.len() as u64, part.to_vec()));
        if is_known {
            self.last = Some((self.given, part.to_vec()));
            return Ok(());
        }
        // One that only fills up says no more than its size. There can be one of them.
        if super::is_empty(part) && (mark != 0x50 || std::mem::replace(&mut self.is_filled, true)) {
            let size = (part.len() as u32).to_le_bytes();
            return self.note(&[&[mark], &size[..]].concat());
        }
        self.note(part)
    }

    /// What only stands at the end was followed by something.
    fn go_on(&mut self) -> io::Result<()> {
        match self.last.take() {
            Some((_, part)) => self.note(&part),
            None => Ok(()),
        }
    }

    /// There is no other stream. Returns that.
    fn end(&mut self) -> io::Result<bool> {
        self.check_end()?;
        match self.last.take() {
            Some((given, part)) if given != self.given => self.note(&part)?,
            _ => {}
        }
        Ok(false)
    }

    /// How large the stream was that ends here, for the list that can be behind them all.
    fn note_size(&mut self, at: u64) -> io::Result<()> {
        if self.kind == Some(Kind::Zstandard) && self.frames.len() < MAX_ASIDE / 8 {
            self.meter.pay(PART)?;
            let sizes = [at - self.start, self.given - self.given_before];
            // One that is larger is in no list.
            let sizes = sizes.map(|size| u32::try_from(size).unwrap_or(0));
            self.frames.push(sizes);
        }
        Ok(())
    }

    /// Whether the last stream ended where it was said to.
    fn check_end(&mut self) -> io::Result<()> {
        let at = self.next.as_ref().map_or(0, |input| input.taken);
        match self.ends.take() {
            Some((end, part)) if end != at => self.note(&part),
            _ => Ok(()),
        }
    }

    /// What follows the last stream. `None` if there is nothing, or if not all of the
    /// streams were read, which whoever stopped has a reason for.
    pub fn rest(self) -> io::Result<Option<Input<R>>> {
        let Some(mut rest) = self.into_input() else {
            return Ok(None);
        };
        let is_there = !rest.peek(1)?.is_empty();
        Ok(is_there.then_some(rest))
    }

    /// The input behind the last stream, even if there is nothing.
    pub fn into_input(self) -> Option<Input<R>> {
        self.next
    }

    /// Go on to the next stream. `false` if there is none.
    fn begin(&mut self) -> io::Result<bool> {
        self.check_end()?;
        loop {
            let Some(input) = &mut self.next else {
                return Ok(false);
            };
            // Zeros fill up what is behind the end.
            let zeros = input.fill_buf()?.iter().take_while(|byte| **byte == 0);
            let zeros = zeros.count();
            if zeros > 0 {
                input.consume(zeros);
                continue;
            }
            let head = input.peek(HEAD)?;
            if is_skippable(head) && matches!(self.kind, None | Some(Kind::Lz4 | Kind::Zstandard)) {
                self.meter.pay(HEAD)?;
                let mut about = [0; 8];
                input.read_exact(&mut about)?;
                let size = u32::from_le_bytes([about[4], about[5], about[6], about[7]]);
                let mut part = Vec::new();
                let mut frame = input.take(size.into());
                (&mut frame)
                    .take(MAX_ASIDE as u64 + 1)
                    .read_to_end(&mut part)?;
                let is_whole = io::copy(&mut frame, &mut io::sink())? == 0;
                if frame.limit() > 0 {
                    return Err(damaged());
                }
                // One that is too long counts, whatever it begins with.
                if !is_whole {
                    part.fill(1);
                }
                let at = input.taken;
                self.check_end()?;
                self.go_on()?;
                self.note_frame(about[0], &part, at)?;
                continue;
            }
            let Some(kind) = kind(head) else {
                return self.end();
            };
            let is_same = match self.kind {
                None => matches!(kind, Kind::Lz4 | Kind::Zstandard),
                Some(known) => known == kind,
            };
            let required = needs(kind, head);
            if !is_same || required > self.needs {
                return self.end();
            }
            self.kind = Some(kind);
            self.meter.pay(kind.tables(required))?;
            break;
        }
        let (Some(kind), Some(input)) = (self.kind, self.next.take()) else {
            return Ok(false);
        };
        self.go_on()?;
        self.skipped.clear();
        self.given_before = self.given;
        let start = input.taken;
        let before = std::mem::replace(&mut self.start, start);
        let kib = u32::try_from(self.needs.div_ceil(1 << 10)).unwrap_or(u32::MAX - 1);
        self.now = Some(match kind {
            Kind::Gzip => {
                let mut input = input;
                let header = input.peek(10)?.first_chunk::<10>().ok_or_else(damaged)?;
                self.gzip_fields(header[4..].try_into().map_err(|_| damaged())?)?;
                let decoder = flate2::bufread::GzDecoder::new(input);
                if let Some(header) = decoder.header() {
                    self.note_header(header, start, before)?;
                }
                Box::new(decoder)
            }
            Kind::Zstandard => {
                let decoder = ruzstd::decoding::StreamingDecoder::new(input);
                Box::new(decoder.map_err(|_| damaged())?)
            }
            Kind::Lzip => Box::new(Lzip {
                input,
                decoder: lzma_rust2::LzipStream::new_mem_limit(false, kib),
            }),
            Kind::Xz => Box::new(lzma_rust2::XzReader::new_mem_limit(input, false, kib)),
            Kind::Lzma => {
                let reader = lzma_rust2::LzmaReader::new_mem_limit(input, kib, None);
                let mut reader = reader.map_err(|_| damaged())?;
                // Otherwise the last byte of it can be left, as if it was the next thing.
                reader.set_relaxed_end_condition(false);
                Box::new(reader)
            }
            Kind::Bzip2 => Box::new(BzDecoder::new(input)),
            Kind::Lz4 => Box::new(Lz4::new(input)),
            Kind::Pbzx => Box::new(Pbzx::new(input)),
        });
        Ok(true)
    }
}

impl<'a, R: Read + 'a> Read for Streams<'a, R> {
    fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
        if into.is_empty() {
            return Ok(0);
        }
        if self.has_failed {
            return Err(damaged());
        }
        loop {
            if let Some(stream) = &mut self.now {
                let count = stream.read(into);
                self.has_failed = count.is_err();
                let count = count?;
                if count > 0 {
                    self.given += count as u64;
                    return Ok(count);
                }
            }
            if let Some(stream) = self.now.take() {
                if stream.wrong_checksum() {
                    self.aside.as_mut().ok_or_else(damaged)?.wrong_checksum = true;
                }
                let rest = stream.rest();
                self.note_size(rest.taken)?;
                self.next = Some(rest);
            }
            if !self.begin()? {
                return Ok(0);
            }
        }
    }
}

impl Kind {
    /// What it costs to begin a stream, whatever its size.
    fn tables(self, required: u64) -> usize {
        match self {
            Self::Bzip2 => 256 << 10,
            // Even an empty lzip member starts with a fresh dictionary.
            Self::Lzip => required as usize,
            _ => 32 << 10,
        }
    }
}

/// Apple's programs make chunks of 16 MiB.
const MAX_CHUNK: u64 = 32 << 20;
const CHUNK_DICTIONARY: u64 = 64 << 20;

/// What macOS packs the files of its installers with: chunks that are xz each, or as
/// they are if that made them no smaller.
struct Pbzx<R> {
    input: Input<R>,
    /// Of all chunks but the last one. `None` before the first.
    size: Option<u64>,
    chunk: io::Cursor<Vec<u8>>,
    ended: bool,
}

impl<R: Read> Pbzx<R> {
    fn new(input: Input<R>) -> Self {
        Self {
            input,
            size: None,
            chunk: io::Cursor::default(),
            ended: false,
        }
    }

    fn number(&mut self) -> io::Result<u64> {
        let mut bytes = [0; 8];
        self.input.read_exact(&mut bytes)?;
        Ok(u64::from_be_bytes(bytes))
    }

    /// Whether there was another one.
    fn next(&mut self) -> io::Result<bool> {
        let whole = match self.size {
            Some(size) => size,
            None => {
                self.input.read_exact(&mut [0; 4])?;
                let size = self.number()?;
                *self.size.insert(size)
            }
        };
        // Only the last one is smaller. One that is as large can be the last too.
        if self.ended || self.input.fill_buf()?.is_empty() {
            return Ok(false);
        }
        let (size, packed) = (self.number()?, self.number()?);
        if size > MAX_CHUNK || packed > MAX_CHUNK {
            return Err(damaged());
        }
        self.ended = size < whole;
        let bytes = super::exactly(&mut self.input, packed)?;
        let chunk = if packed == size {
            bytes
        } else {
            let kib = (CHUNK_DICTIONARY >> 10) as u32;
            let mut reader = lzma_rust2::XzReader::new_mem_limit(&bytes[..], false, kib);
            let chunk = super::exactly(&mut reader, size)?;
            // Nothing may be left, neither unpacked nor packed.
            if reader.read(&mut [0])? > 0 || !reader.into_inner().is_empty() {
                return Err(damaged());
            }
            chunk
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

/// A frame of LZ4, in today's form or in the first one, which Linux still uses for
/// itself. The first form has no checksums.
struct Lz4<R> {
    wrong_checksum: bool,
    checksum: XxHash32,
    input: Input<R>,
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
    fn new(input: Input<R>) -> Self {
        Self {
            input,
            frame: None,
            wrong_checksum: false,
            checksum: XxHash32::with_seed(0),
            out: Vec::new(),
            given: 0,
            room: Vec::new(),
            ended: false,
        }
    }

    fn number(&mut self) -> io::Result<u32> {
        let mut bytes = [0; 4];
        self.input.read_exact(&mut bytes)?;
        Ok(u32::from_le_bytes(bytes))
    }

    fn begin(&mut self) -> io::Result<Frame> {
        let mark = self.number()?;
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
        let mut header = XxHash32::with_seed(0);
        header.write(&about);
        header.write(&rest[..more - 1]);
        self.wrong_checksum |= (header.finish_32() >> 8) as u8 != rest[more - 1];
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
            let sum = self.number()?;
            self.wrong_checksum |= XxHash32::oneshot(0, &packed) != sum;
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
        if self.room.len() != frame.block {
            self.room = vec![0; frame.block];
        }
        let before = match frame.linked {
            true => &self.out[self.out.len().saturating_sub(WINDOW)..],
            false => &[],
        };
        let count = lz4_flex::block::decompress_into_with_dict(&packed, &mut self.room, before);
        let count = count.map_err(|_| damaged())?;
        self.out.extend(&self.room[..count]);
        Ok(())
    }

    /// Go on to the next block. `false` at the end.
    fn next(&mut self) -> io::Result<bool> {
        let frame = match self.frame {
            Some(frame) => frame,
            None => {
                let frame = self.begin()?;
                self.frame = Some(frame);
                frame
            }
        };
        // The old form has no mark for its end. It is where no block can begin.
        if frame.old {
            let size = self.input.peek(4)?;
            let is_end = match size.first_chunk() {
                Some(size) => {
                    let size = u32::from_le_bytes(*size) as usize;
                    size == 0 || size > lz4_flex::block::get_maximum_output_size(frame.block)
                }
                None if size.is_empty() => true,
                None => return Err(damaged()),
            };
            // Nobody writes one without a block, so this one was cut.
            if is_end && self.room.is_empty() {
                return Err(damaged());
            }
            if is_end {
                return Ok(false);
            }
        }
        match self.number()? {
            0 => {
                if frame.sum {
                    let sum = self.number()?;
                    self.wrong_checksum |= self.checksum.finish_32() != sum;
                }
                Ok(false)
            }
            size => {
                self.block(frame, size)?;
                if frame.sum {
                    self.checksum.write(&self.out[self.given..]);
                }
                Ok(true)
            }
        }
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
