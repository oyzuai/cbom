//! LZX, as it is in cabinets: blocks of up to 32 KiB, each packed by itself but with
//! all that came before to go back to. It also says how much of a block was used, so
//! that nothing can be hidden behind the end of what is packed.

use super::damaged;
use std::io;

/// Two trees go on from one block to the next. The first has the bytes and all ways to
/// begin a match, the second the lengths that have no room in there.
const LENGTHS: usize = 249;
/// How many distances there are to tell apart, for windows from 32 KiB to 2 MiB.
const SLOTS: [usize; 7] = [30, 32, 34, 36, 38, 42, 50];
/// Calls in programs are only turned around in the first GiB.
const LAST_CALL: u64 = 1 << 30;

pub struct Lzx {
    window: Vec<u8>,
    done: u64,
    main: Vec<u8>,
    lengths: Vec<u8>,
    /// The last three distances.
    last: [usize; 3],
    block: Block,
    left: usize,
    /// A byte that fills up the block before this one is still to come.
    is_odd: bool,
    /// What a program says its size is, if its calls are turned around.
    calls: Option<i32>,
}

enum Block {
    Plain,
    Packed(Box<Trees>),
}

struct Trees {
    main: Tree,
    lengths: Option<Tree>,
    aligned: Option<Tree>,
}

impl Lzx {
    /// `None` if there is no window of this size, which is a power of two.
    pub fn new(bits: u16) -> Option<Self> {
        let slots = SLOTS.get(usize::from(bits).checked_sub(15)?)?;
        Some(Self {
            window: vec![0; 1 << bits],
            done: 0,
            main: vec![0; 256 + 8 * slots],
            lengths: vec![0; LENGTHS],
            last: [1; 3],
            block: Block::Plain,
            left: 0,
            is_odd: false,
            calls: None,
        })
    }

    /// Fill this with the next block. Returns how many bytes of it were needed.
    pub fn next(&mut self, packed: &[u8], into: &mut [u8]) -> io::Result<usize> {
        let mut bits = Bits::new(packed);
        let start = self.done;
        if start == 0 && bits.take(1)? == 1 {
            let high = bits.take(16)?;
            self.calls = Some((high << 16 | bits.take(16)?) as i32);
        }
        let mut at = 0;
        while at < into.len() {
            if self.left == 0 {
                self.begin(&mut bits)?;
            }
            at += self.unpack(&mut bits, &mut into[at..])?;
        }
        if self.left == 0 && self.is_odd && bits.at < packed.len() {
            bits.raw(1)?;
            self.is_odd = false;
        }
        if let Some(size) = self.calls.filter(|_| start < LAST_CALL) {
            turn_calls(into, start as i32, size);
        }
        Ok(bits.at)
    }

    fn begin(&mut self, bits: &mut Bits) -> io::Result<()> {
        if self.is_odd {
            bits.raw(1)?;
            self.is_odd = false;
        }
        let kind = bits.take(3)?;
        let high = bits.take(16)?;
        self.left = (high << 8 | bits.take(8)?) as usize;
        if self.left == 0 {
            return Err(damaged());
        }
        self.block = match kind {
            1 | 2 => {
                let mut aligned = [0; 8];
                if kind == 2 {
                    for length in &mut aligned {
                        *length = bits.take(3)? as u8;
                    }
                }
                let (bytes, matches) = self.main.split_at_mut(256);
                for lengths in [bytes, matches, &mut self.lengths] {
                    change(lengths, bits)?;
                }
                let aligned = Tree::new(&aligned)?;
                if kind == 2 && aligned.is_none() {
                    return Err(damaged());
                }
                Block::Packed(Box::new(Trees {
                    main: Tree::new(&self.main)?.ok_or_else(damaged)?,
                    lengths: Tree::new(&self.lengths)?,
                    aligned,
                }))
            }
            3 => {
                bits.align()?;
                for last in &mut self.last {
                    let value = bits.raw(4)?;
                    *last = u32::from_le_bytes([value[0], value[1], value[2], value[3]]) as usize;
                }
                self.is_odd = self.left % 2 == 1;
                Block::Plain
            }
            _ => return Err(damaged()),
        };
        Ok(())
    }

    /// As much of this block as there is room for, and at least one byte.
    fn unpack(&mut self, bits: &mut Bits, into: &mut [u8]) -> io::Result<usize> {
        let mask = self.window.len() - 1;
        let most = self.left.min(into.len());
        let Block::Packed(trees) = &self.block else {
            let plain = bits.raw(most)?;
            into[..most].copy_from_slice(plain);
            for byte in plain {
                self.window[self.done as usize & mask] = *byte;
                self.done += 1;
            }
            self.left -= most;
            return Ok(most);
        };
        let mut at = 0;
        while at < most {
            let what = trees.main.next(bits)?;
            let Some(what) = what.checked_sub(256) else {
                into[at] = what as u8;
                self.window[self.done as usize & mask] = what as u8;
                (at, self.done) = (at + 1, self.done + 1);
                continue;
            };
            let length = match what % 8 {
                7 => 9 + trees.lengths.as_ref().ok_or_else(damaged)?.next(bits)?,
                length => 2 + length,
            };
            match what / 8 {
                0 => {}
                slot @ 1..=2 => self.last.swap(0, slot),
                slot => {
                    // Two slots for each power of two, until they are 128 KiB apart.
                    let more = (slot / 2 - 1).min(17);
                    let base = match slot {
                        0..36 => (2 + slot % 2) << more,
                        _ => (slot - 34) << 17,
                    };
                    let distance = match &trees.aligned {
                        Some(aligned) if more >= 3 => {
                            let high = (bits.take(more as u32 - 3)? as usize) << 3;
                            high + aligned.next(bits)?
                        }
                        _ => bits.take(more as u32)? as usize,
                    };
                    self.last = [base + distance - 2, self.last[0], self.last[1]];
                }
            }
            let distance = self.last[0];
            let is_there = distance > 0 && distance <= mask + 1 && distance as u64 <= self.done;
            if !is_there || length > most - at {
                return Err(damaged());
            }
            for to in &mut into[at..at + length] {
                let byte = self.window[(self.done as usize).wrapping_sub(distance) & mask];
                *to = byte;
                self.window[self.done as usize & mask] = byte;
                self.done += 1;
            }
            at += length;
        }
        self.left -= most;
        Ok(most)
    }
}

/// Where a call in a program leads to was written as a place in the file, which is the
/// same each time. This makes it a distance again.
fn turn_calls(bytes: &mut [u8], start: i32, size: i32) {
    let mut at = 0;
    while at + 10 < bytes.len() {
        if bytes[at] != 0xe8 {
            at += 1;
            continue;
        }
        let Some(place) = bytes[at + 1..].first_chunk_mut::<4>() else {
            return;
        };
        let (here, to) = (start.wrapping_add(at as i32), i32::from_le_bytes(*place));
        if to >= -here && to < size {
            let to = match to {
                0.. => to - here,
                _ => to.wrapping_add(size),
            };
            *place = to.to_le_bytes();
        }
        at += 5;
    }
}

/// The lengths of the codes of a tree, as changes to what they were before. They are
/// packed too, with a tree of their own.
fn change(lengths: &mut [u8], bits: &mut Bits) -> io::Result<()> {
    let mut first = [0; 20];
    for length in &mut first {
        *length = bits.take(4)? as u8;
    }
    let tree = Tree::new(&first)?.ok_or_else(damaged)?;
    let mut at = 0;
    while at < lengths.len() {
        let was = lengths[at];
        let changed = |by: usize| match by {
            0..=16 => Ok((17 + was - by as u8) % 17),
            _ => Err(damaged()),
        };
        let (count, length) = match tree.next(bits)? {
            17 => (4 + bits.take(4)?, 0),
            18 => (20 + bits.take(5)?, 0),
            19 => (4 + bits.take(1)?, changed(tree.next(bits)?)?),
            by => (1, changed(by)?),
        };
        let same = lengths.get_mut(at..at + count as usize);
        same.ok_or_else(damaged)?.fill(length);
        at += count as usize;
    }
    Ok(())
}

/// A Huffman tree of codes with up to 16 bits.
struct Tree {
    /// Behind the last code of each length, as if all of them had 16 bits.
    ends: [u32; 17],
    /// Where those of each length start in `symbols`, by their first code.
    starts: [u32; 17],
    symbols: Vec<u16>,
}

impl Tree {
    /// `None` if nothing is in it. All codes there are have to mean something.
    fn new(lengths: &[u8]) -> io::Result<Option<Self>> {
        let (mut ends, mut starts) = ([0; 17], [0; 17]);
        let (mut symbols, mut end) = (Vec::with_capacity(lengths.len()), 0_u32);
        for bits in 1..=16 {
            starts[bits] = (end >> (16 - bits)).wrapping_sub(symbols.len() as u32);
            let same = lengths.iter().enumerate();
            let same = same.filter(|(_, length)| usize::from(**length) == bits);
            let before = symbols.len();
            symbols.extend(same.map(|(symbol, _)| symbol as u16));
            end += ((symbols.len() - before) as u32) << (16 - bits);
            ends[bits] = end;
        }
        match (symbols.is_empty(), end) {
            (true, _) => Ok(None),
            (false, 0x1_0000) => Ok(Some(Self {
                ends,
                starts,
                symbols,
            })),
            _ => Err(damaged()),
        }
    }

    fn next(&self, bits: &mut Bits) -> io::Result<usize> {
        let code = bits.peek();
        let length = (1..16).find(|length| code < self.ends[*length]);
        let length = length.unwrap_or(16);
        bits.take(length as u32)?;
        let index = (code >> (16 - length)).wrapping_sub(self.starts[length]);
        let symbol = self.symbols.get(index as usize);
        symbol.map(|symbol| (*symbol).into()).ok_or_else(damaged)
    }
}

/// Words of two bytes, the lower one first, each from its highest bit on.
struct Bits<'a> {
    bytes: &'a [u8],
    /// Behind the words that were taken.
    at: usize,
    /// What is left of them, from the highest bit on.
    now: u32,
    count: u32,
}

impl<'a> Bits<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            at: 0,
            now: 0,
            count: 0,
        }
    }

    fn word(&self) -> Option<u32> {
        let word = self.bytes.get(self.at..)?.first_chunk()?;
        Some(u16::from_le_bytes(*word).into())
    }

    /// The next 16 bits, with zeros behind the end.
    fn peek(&self) -> u32 {
        (self.now | self.word().unwrap_or(0) << (16 - self.count)) >> 16
    }

    /// At most 17, which the furthest matches need.
    fn take(&mut self, count: u32) -> io::Result<u32> {
        while count > self.count {
            self.now |= self.word().ok_or_else(damaged)? << (16 - self.count);
            self.at += 2;
            self.count += 16;
        }
        let taken = u64::from(self.now) << count >> 32;
        self.now <<= count;
        self.count -= count;
        Ok(taken as u32)
    }

    /// Go to the next word, and to the one after it if all of this one was used.
    fn align(&mut self) -> io::Result<()> {
        if self.count == 0 {
            self.take(16)?;
        }
        (self.now, self.count) = (0, 0);
        Ok(())
    }

    /// Bytes as they are.
    fn raw(&mut self, count: usize) -> io::Result<&'a [u8]> {
        let rest = self.bytes.get(self.at..).unwrap_or_default();
        self.at += count;
        (self.now, self.count) = (0, 0);
        rest.get(..count).ok_or_else(damaged)
    }
}
