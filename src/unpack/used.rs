//! What a file has that nothing in it leads to. Whoever hides something puts it there.

use super::{
    disk::{has, Disk, Part, Pieces, Runs},
    Meter, Out,
};
use std::io;

/// Where a tree has something that nobody understood. Each piece of it has room behind its
/// last entry, in which entries can be left that were deleted.
#[derive(Default)]
pub struct Rest {
    places: Runs,
    is_cut: bool,
    has_other: bool,
}

impl Rest {
    const MOST: usize = 1 << 16;
    pub const MEMORY: u64 = Runs::MEMORY >> 4;

    pub fn add(&mut self, at: u64, bytes: &[u8]) -> io::Result<()> {
        self.keep(at, bytes, false)
    }

    /// Space between entries. Keep the pieces together so a file spanning them is read.
    pub fn free(&mut self, at: u64, bytes: &[u8]) -> io::Result<()> {
        self.keep(at, bytes, true)
    }

    fn keep(&mut self, at: u64, bytes: &[u8], free: bool) -> io::Result<()> {
        if super::is_empty(bytes) {
            return Ok(());
        }
        self.has_other |= !free;
        self.is_cut |= self.places.count() >= Self::MOST;
        match self.is_cut {
            true => Ok(()),
            false => self.places.add(Some(at), bytes.len() as u64),
        }
    }

    pub fn show(self, disk: &dyn Disk, name: &str, out: &mut dyn Out) {
        let size = self.places.size();
        if size > 0 {
            let mut pieces = Pieces::new(disk, self.places, size);
            if self.has_other {
                out.file(name, &mut pieces);
            } else {
                out.remnants(name, &mut pieces);
            }
        }
        if self.is_cut {
            out.missed(name, "is in more pieces than are kept");
        }
    }
}

/// Which parts of the file something in it points to, in sectors.
pub struct Used {
    sectors: Vec<u64>,
    sector: u64,
    size: u64,
}

impl Used {
    pub fn new(size: u64, sector: u64, out: &mut dyn Out) -> io::Result<Self> {
        let words = size.div_ceil(sector).div_ceil(64);
        out.hold(8 * words + Runs::MEMORY)?;
        out.pay(words as usize)?;
        let sectors = vec![0; words as usize];
        Ok(Self {
            sectors,
            sector,
            size,
        })
    }

    pub fn mark(&mut self, at: u64, size: u64, meter: &Meter) -> io::Result<()> {
        let end = at.saturating_add(size).min(self.size);
        let (mut at, end) = (at / self.sector, end.div_ceil(self.sector));
        meter.pay((end.saturating_sub(at) / 64) as usize + 16)?;
        while at < end {
            let count = (64 - at % 64).min(end - at);
            self.sectors[(at / 64) as usize] |= u64::MAX >> (64 - count) << (at % 64);
            at += count;
        }
        Ok(())
    }

    /// Whether this one wasn't marked before.
    pub fn mark_one(&mut self, number: u64) -> bool {
        let is_new = number < self.size.div_ceil(self.sector) && !self.is_marked(number);
        if is_new {
            self.sectors[(number / 64) as usize] |= 1 << (number % 64);
        }
        is_new
    }

    pub fn is_marked(&self, number: u64) -> bool {
        let word = self.sectors.get((number / 64) as usize);
        word.is_some_and(|word| word >> (number % 64) & 1 == 1)
    }

    /// Whether these bits say the same, of which the highest in a byte comes first. There
    /// can be more of them, which are zeros.
    pub fn is_map(&self, bits: &[u8], meter: &Meter) -> io::Result<bool> {
        meter.pay(8 * self.sectors.len() + bits.len())?;
        let marked = self.sectors.iter().flat_map(|word| word.to_le_bytes());
        let mut bits = bits.iter().map(|byte| byte.reverse_bits());
        let is_same = marked
            .into_iter()
            .all(|byte| byte == bits.next().unwrap_or(0));
        Ok(is_same && bits.all(|byte| byte == 0))
    }

    /// The first sector from here on that is marked, or that isn't.
    fn next(&self, at: u64, is_marked: bool) -> u64 {
        let mut at = at;
        while let Some(word) = self.sectors.get((at / 64) as usize) {
            let word = if is_marked { *word } else { !*word };
            let word = word >> (at % 64);
            if word != 0 {
                return at + u64::from(word.trailing_zeros());
            }
            at = (at / 64 + 1) * 64;
        }
        u64::MAX
    }

    /// Show what nothing points to: what stands behind the end, and what is left of
    /// something that was deleted or hidden.
    pub fn rest(&self, disk: &dyn Disk, out: &mut dyn Out) -> io::Result<()> {
        let meter = out.meter();
        meter.pay(self.sectors.len())?;
        let mut between = Runs::default();
        let mut at = self.next(0, false);
        while at.saturating_mul(self.sector) < self.size {
            let mut start = at * self.sector;
            let end = self.next(at, true);
            if end == u64::MAX {
                // This kind says at its end again what it is.
                if has(disk, start, b"conectix") {
                    start += self.sector;
                }
                super::behind(disk, start, out)?;
                break;
            }
            let gap = Part::new(disk, start, (end - at) * self.sector);
            meter.pay(64)?;
            if super::has_content(&gap, 0, &meter)? {
                between.add(Some(start), gap.size())?;
            }
            at = self.next(end, false);
        }
        let size = between.size();
        if size > 0 {
            out.file("(unused)", &mut Pieces::new(disk, between, size));
        }
        Ok(())
    }
}

/// The same for a file of which only few places are known. `name` is what each of the
/// others is called, with a number.
pub fn outside(
    disk: &dyn Disk,
    mut used: Vec<(u64, u64)>,
    name: &str,
    out: &mut dyn Out,
) -> io::Result<()> {
    used.sort_unstable();
    let (mut at, mut count) = (0, 0);
    for (from, to) in used {
        out.pay(64)?;
        let gap = Part::new(disk, at, from.saturating_sub(at));
        if gap.size() > 0 && super::has_content(&gap, 0, &out.meter())? {
            count += 1;
            out.disk(&format!("({name} {count})"), &gap);
        }
        at = at.max(to);
    }
    super::behind(disk, at, out)
}
