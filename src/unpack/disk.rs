//! Something that is read here and there, and not from one end to the other: a file
//! in memory or on disk, a part of one, or a disk that an image file describes.

use super::{damaged, Meter};
use std::{
    cell::RefCell,
    fs::File,
    io::{self, Read, Seek, SeekFrom},
};

pub trait Disk {
    fn size(&self) -> u64;
    /// Fill all of this, or fail.
    fn read_at(&self, at: u64, into: &mut [u8]) -> io::Result<()>;
    /// How many bytes from here on are known to be zeros, without reading them.
    fn hole(&self, _at: u64) -> io::Result<u64> {
        Ok(0)
    }
}

impl Disk for &[u8] {
    fn size(&self) -> u64 {
        self.len() as u64
    }

    fn read_at(&self, at: u64, into: &mut [u8]) -> io::Result<()> {
        let from = usize::try_from(at).ok().and_then(|at| self.get(at..));
        let from = from.and_then(|rest| rest.get(..into.len()));
        into.copy_from_slice(from.ok_or_else(damaged)?);
        Ok(())
    }
}

/// A file that needn't fit into memory. A window of it is kept, since most of what
/// is read is small and close together.
pub struct OnDisk {
    file: RefCell<(File, u64, Vec<u8>)>,
    size: u64,
}

const WINDOW: u64 = 256 << 10;

impl OnDisk {
    pub fn new(file: File) -> io::Result<Self> {
        let size = file.metadata()?.len();
        Ok(Self {
            file: RefCell::new((file, 0, Vec::new())),
            size,
        })
    }
}

impl Disk for OnDisk {
    fn size(&self) -> u64 {
        self.size
    }

    fn read_at(&self, at: u64, into: &mut [u8]) -> io::Result<()> {
        let end = at.checked_add(into.len() as u64).ok_or_else(damaged)?;
        if end > self.size {
            return Err(damaged());
        }
        let (file, start, window) = &mut *self.file.borrow_mut();
        if into.len() as u64 > WINDOW / 2 {
            file.seek(SeekFrom::Start(at))?;
            return file.read_exact(into);
        }
        if at < *start || end > *start + window.len() as u64 {
            *start = at - at % (WINDOW / 4);
            window.clear();
            file.seek(SeekFrom::Start(*start))?;
            (&mut *file).take(WINDOW).read_to_end(window)?;
        }
        let from = usize::try_from(at - *start).map_err(|_| damaged())?;
        let from = window.get(from..from + into.len());
        into.copy_from_slice(from.ok_or_else(damaged)?);
        Ok(())
    }
}

/// From somewhere on, and this long, as far as that is there.
pub struct Part<'a> {
    disk: &'a dyn Disk,
    start: u64,
    size: u64,
}

impl<'a> Part<'a> {
    pub fn new(disk: &'a dyn Disk, start: u64, size: u64) -> Self {
        let size = size.min(disk.size().saturating_sub(start));
        Self { disk, start, size }
    }
}

impl Disk for Part<'_> {
    fn size(&self) -> u64 {
        self.size
    }

    fn read_at(&self, at: u64, into: &mut [u8]) -> io::Result<()> {
        let end = at.checked_add(into.len() as u64);
        if end.is_none_or(|end| end > self.size) {
            return Err(damaged());
        }
        self.disk.read_at(self.start + at, into)
    }

    fn hole(&self, at: u64) -> io::Result<u64> {
        self.disk.hole(self.start + at)
    }
}

pub fn array<const N: usize>(disk: &dyn Disk, at: u64) -> io::Result<[u8; N]> {
    let mut bytes = [0; N];
    disk.read_at(at, &mut bytes)?;
    Ok(bytes)
}

/// This many bytes, for which has to be paid. No memory is taken for what isn't there.
pub fn bytes(disk: &dyn Disk, at: u64, size: u64, meter: &Meter) -> io::Result<Vec<u8>> {
    if at.checked_add(size).is_none_or(|end| end > disk.size()) {
        return Err(damaged());
    }
    let size = usize::try_from(size).map_err(|_| damaged())?;
    meter.pay(size)?;
    let mut bytes = vec![0; size];
    disk.read_at(at, &mut bytes)?;
    Ok(bytes)
}

/// Whether these bytes are there.
pub fn has(disk: &dyn Disk, at: u64, mark: &[u8]) -> bool {
    let mut bytes = vec![0; mark.len()];
    disk.read_at(at, &mut bytes).is_ok() && bytes == mark
}

/// Running CRC-32C. The disk format determines the seed and final complement.
pub(super) fn crc32c(mut sum: u32, bytes: &[u8]) -> u32 {
    for byte in bytes {
        sum ^= u32::from(*byte);
        for _ in 0..8 {
            sum = (sum >> 1) ^ if sum & 1 == 1 { 0x82f6_3b78 } else { 0 };
        }
    }
    sum
}

pub fn u16_at(bytes: &[u8], at: usize) -> u16 {
    bytes
        .get(at..at + 2)
        .map_or(0, |b| u16::from_le_bytes([b[0], b[1]]))
}

pub fn u32_at(bytes: &[u8], at: usize) -> u32 {
    let field = bytes.get(at..at + 4).and_then(|b| b.first_chunk());
    field.map_or(0, |b| u32::from_le_bytes(*b))
}

pub fn u64_at(bytes: &[u8], at: usize) -> u64 {
    let field = bytes.get(at..at + 8).and_then(|b| b.first_chunk());
    field.map_or(0, |b| u64::from_le_bytes(*b))
}

/// Where the pieces of a file are, in their order, and how long each is. One without a
/// place is a hole, which reads as zeros.
#[derive(Clone, Default)]
pub struct Runs(Vec<(Option<u64>, u64)>);

impl Runs {
    /// No file that anybody reads is in more pieces than this.
    const MOST: usize = 1 << 20;
    /// What one of these can take. Whoever makes them has to hold that much.
    pub const MEMORY: u64 = 64 << 20;

    pub fn add(&mut self, place: Option<u64>, size: u64) -> io::Result<()> {
        if size == 0 {
            return Ok(());
        }
        let goes_on = |from: Option<u64>, length: u64| match from {
            Some(from) => place.is_some() && from.checked_add(length) == place,
            None => place.is_none(),
        };
        let is_full = self.0.len() >= Self::MOST;
        match self.0.last_mut() {
            Some((from, length)) if goes_on(*from, *length) => {
                *length = length.checked_add(size).ok_or_else(damaged)?;
            }
            _ if is_full => return Err(damaged()),
            _ => self.0.push((place, size)),
        }
        Ok(())
    }

    pub fn count(&self) -> usize {
        self.0.len()
    }

    /// Every piece that has a place.
    pub fn each(&self, each: &mut dyn FnMut(u64, u64) -> io::Result<()>) -> io::Result<()> {
        let mut pieces = self.0.iter();
        pieces.try_for_each(|(at, size)| at.map_or(Ok(()), |at| each(at, *size)))
    }

    /// The pieces from here on that have a place.
    pub fn behind(&self, size: u64) -> Self {
        let mut skip = size;
        let mut rest = Vec::new();
        for (at, length) in &self.0 {
            let skipped = skip.min(*length);
            skip -= skipped;
            if let Some(at) = at.filter(|_| skipped < *length) {
                rest.push((Some(at.saturating_add(skipped)), length - skipped));
            }
        }
        Self(rest)
    }

    pub fn one(at: u64, size: u64) -> Self {
        Self(vec![(Some(at), size)])
    }

    pub fn size(&self) -> u64 {
        self.0
            .iter()
            .fold(0, |sum, (_, size)| u64::saturating_add(sum, *size))
    }
}

/// A file that lies in pieces on a disk.
pub struct Pieces<'a> {
    disk: &'a dyn Disk,
    pieces: Runs,
    next: usize,
    done: u64,
    left: u64,
}

impl<'a> Pieces<'a> {
    pub fn new(disk: &'a dyn Disk, pieces: Runs, size: u64) -> Self {
        Self {
            disk,
            pieces,
            next: 0,
            done: 0,
            left: size,
        }
    }

    pub fn whole(disk: &'a dyn Disk) -> Self {
        Self::new(disk, Runs::one(0, disk.size()), disk.size())
    }

    pub fn from(disk: &'a dyn Disk, at: u64) -> Self {
        let size = disk.size().saturating_sub(at);
        Self::new(disk, Runs::one(at, size), size)
    }
}

impl Read for Pieces<'_> {
    fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
        if self.left == 0 || into.is_empty() {
            return Ok(0);
        }
        // More is stated than there is.
        let (place, size) = loop {
            let piece = *self.pieces.0.get(self.next).ok_or_else(damaged)?;
            if self.done < piece.1 {
                break piece;
            }
            self.next += 1;
            self.done = 0;
        };
        let most = (size - self.done).min(self.left).min(into.len() as u64);
        let into = &mut into[..most as usize];
        match place {
            Some(at) => {
                let at = at.checked_add(self.done).ok_or_else(damaged)?;
                self.disk.read_at(at, into)?;
            }
            None => into.fill(0),
        }
        self.done += most;
        self.left -= most;
        Ok(into.len())
    }
}

/// The same pieces, to be read here and there.
#[derive(Clone)]
pub struct Spread<'a> {
    disk: &'a dyn Disk,
    /// Where each starts in the file, and where it is.
    runs: Vec<(u64, Option<u64>)>,
    size: u64,
}

impl<'a> Spread<'a> {
    pub fn new(disk: &'a dyn Disk, pieces: Runs, size: u64) -> Self {
        let mut at = 0_u64;
        let mut runs = Vec::with_capacity(pieces.0.len());
        for (place, size) in pieces.0 {
            runs.push((at, place));
            at = at.saturating_add(size);
        }
        Self {
            disk,
            runs,
            size: size.min(at),
        }
    }
}

impl Disk for Spread<'_> {
    fn size(&self) -> u64 {
        self.size
    }

    fn read_at(&self, mut at: u64, mut into: &mut [u8]) -> io::Result<()> {
        let end = at.checked_add(into.len() as u64);
        if end.is_none_or(|end| end > self.size) {
            return Err(damaged());
        }
        while !into.is_empty() {
            let run = self.runs.partition_point(|(start, _)| *start <= at) - 1;
            let (start, place) = self.runs[run];
            let next = self.runs.get(run + 1).map_or(self.size, |next| next.0);
            let count = (next.min(self.size) - at).min(into.len() as u64);
            let (now, rest) = into.split_at_mut(count as usize);
            match place {
                Some(place) => {
                    let place = place.checked_add(at - start).ok_or_else(damaged)?;
                    self.disk.read_at(place, now)?;
                }
                None => now.fill(0),
            }
            at += count;
            into = rest;
        }
        Ok(())
    }
}
