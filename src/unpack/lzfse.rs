//! Apple's own compression, in disk images and in the files of its file systems:
//! LZFSE, and LZVN for what is small.

use super::{
    damaged,
    disk::{u16_at, u32_at, u64_at},
    Meter,
};
use std::io;

/// Everything that comes out of this, which can be no more than `most`.
pub fn lzfse(mut packed: &[u8], most: usize, meter: &Meter) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    loop {
        let size = u32_at(packed, 4) as usize;
        if let Some(rest) = packed.strip_prefix(b"bvx$") {
            // Whatever else is there would be seen by nobody.
            return match super::is_empty(rest) {
                true => Ok(out),
                false => Err(damaged()),
            };
        }
        // Its tables, however little they are for.
        meter.pay(16 << 10)?;
        meter.pay(size)?;
        let end = out.len().checked_add(size).filter(|end| *end <= most);
        let end = end.ok_or_else(damaged)?;
        let used = match packed.first_chunk() {
            Some(b"bvx-") => {
                let raw = packed.get(8..).and_then(|rest| rest.get(..size));
                out.extend(raw.ok_or_else(damaged)?);
                8 + size
            }
            Some(b"bvxn") => {
                let length = u32_at(packed, 8) as usize;
                let inner = packed.get(12..).and_then(|rest| rest.get(..length));
                lzvn_to(inner.ok_or_else(damaged)?, &mut out, end)?;
                12 + length
            }
            Some(b"bvx2") => block(packed, &mut out, end)?,
            _ => return Err(damaged()),
        };
        if out.len() != end {
            return Err(damaged());
        }
        packed = &packed[used..];
    }
}

pub fn lzvn(packed: &[u8], most: usize, meter: &Meter) -> io::Result<Vec<u8>> {
    let mut out = Vec::new();
    meter.pay(most)?;
    lzvn_to(packed, &mut out, most)?;
    Ok(out)
}

/// Repeats what stands this far back.
fn again(out: &mut Vec<u8>, distance: usize, count: usize, end: usize) -> io::Result<()> {
    let from = out.len().checked_sub(distance).filter(|_| distance > 0);
    let from = from.ok_or_else(damaged)?;
    if out.len() + count > end {
        return Err(damaged());
    }
    if distance >= count {
        out.extend_from_within(from..from + count);
    } else {
        for at in from..from + count {
            out.push(out[at]);
        }
    }
    Ok(())
}

fn lzvn_to(mut packed: &[u8], out: &mut Vec<u8>, end: usize) -> io::Result<()> {
    let mut distance = 0;
    while let Some(first) = packed.first() {
        let code = usize::from(*first);
        let next = usize::from(u16_at(packed, 1));
        let short = (code >> 6, (code >> 3 & 7) + 3);
        // How long the code is, how many bytes come after it as they are, and how
        // many are repeated.
        let (length, plain, count) = match code {
            0x06 if super::is_empty(&packed[1..]) => return Ok(()),
            0x06 => return Err(damaged()),
            0x0e | 0x16 => (1, 0, 0),
            0x1e | 0x26 | 0x2e | 0x36 | 0x3e | 0x70..=0x7f | 0xd0..=0xdf => return Err(damaged()),
            0xa0..=0xbf => {
                distance = next >> 2;
                (3, code >> 3 & 3, ((code & 7) << 2 | next & 3) + 3)
            }
            0xe0 => (2, (next & 0xff) + 16, 0),
            0xe1..=0xef => (1, code & 15, 0),
            0xf0 => (2, 0, (next & 0xff) + 16),
            0xf1..=0xff => (1, 0, code & 15),
            _ if code & 7 == 6 => (1, short.0, short.1),
            _ if code & 7 == 7 => {
                distance = next;
                (3, short.0, short.1)
            }
            _ => {
                distance = (code & 7) << 8 | next & 0xff;
                (2, short.0, short.1)
            }
        };
        let (_, rest) = packed.split_at_checked(length).ok_or_else(damaged)?;
        let (bytes, rest) = rest.split_at_checked(plain).ok_or_else(damaged)?;
        if out.len() + plain > end {
            return Err(damaged());
        }
        out.extend(bytes);
        if count > 0 {
            again(out, distance, count, end)?;
        }
        packed = rest;
    }
    // It has to say that it ends.
    Err(damaged())
}

/// Bits that are read from the end to the start.
struct Bits<'a> {
    bytes: &'a [u8],
    left: usize,
}

impl<'a> Bits<'a> {
    /// The last byte can have up to seven that don't count.
    fn new(bytes: &'a [u8], unused: usize) -> io::Result<Self> {
        let left = (8 * bytes.len()).checked_sub(unused);
        Ok(Self {
            bytes,
            left: left.ok_or_else(damaged)?,
        })
    }

    fn take(&mut self, count: u32) -> io::Result<usize> {
        self.left = self.left.checked_sub(count as usize).ok_or_else(damaged)?;
        let mut window = [0; 8];
        let from = &self.bytes[self.left / 8..];
        let there = from.len().min(8);
        window[..there].copy_from_slice(&from[..there]);
        let window = u64::from_le_bytes(window) >> (self.left % 8);
        Ok((window & ((1 << count) - 1)) as usize)
    }

    /// Nothing else stands where no bit was taken from.
    fn end(&self) -> io::Result<()> {
        let mut rest = Self { ..*self };
        while rest.left > 0 {
            if rest.take(rest.left.min(32) as u32)? != 0 {
                return Err(damaged());
            }
        }
        Ok(())
    }
}

/// What a state stands for: a symbol, and how to get to the next state.
#[derive(Clone, Copy)]
struct State {
    symbol: u8,
    bits: u32,
    delta: i32,
    /// Symbols of numbers stand for a range of them: where it starts, and how many
    /// bits say which it is.
    start: u32,
    extra: u32,
}

struct Machine {
    states: Vec<State>,
    now: usize,
}

impl Machine {
    fn new(counts: &[u16], extras: &[u8], size: usize, now: usize) -> io::Result<Self> {
        let mut states = Vec::with_capacity(size);
        for (symbol, count) in counts.iter().enumerate().filter(|(_, count)| **count > 0) {
            let count = usize::from(*count);
            let extra = extras.get(symbol).copied().unwrap_or(0).into();
            let start = extras.iter().take(symbol).map(|bits| 1 << bits).sum();
            if states.len() + count > size {
                return Err(damaged());
            }
            let bits = size.ilog2() - count.ilog2();
            let first = ((2 * size) >> bits) - count;
            for index in 0..count {
                let (bits, delta) = match index < first {
                    true => (bits, ((count + index) << bits) as i32 - size as i32),
                    false => (bits - 1, ((index - first) << (bits - 1)) as i32),
                };
                states.push(State {
                    symbol: symbol as u8,
                    bits,
                    delta,
                    start,
                    extra,
                });
            }
        }
        Ok(Self { states, now })
    }

    fn next(&mut self, bits: &mut Bits) -> io::Result<usize> {
        let state = *self.states.get(self.now).ok_or_else(damaged)?;
        self.now = (state.delta + bits.take(state.bits)? as i32) as usize;
        Ok(state.symbol.into())
    }

    fn number(&mut self, bits: &mut Bits) -> io::Result<usize> {
        let state = *self.states.get(self.now).ok_or_else(damaged)?;
        let all = bits.take(state.bits + state.extra)?;
        self.now = (state.delta + (all >> state.extra) as i32) as usize;
        Ok(state.start as usize + (all & ((1 << state.extra) - 1)))
    }
}

const LENGTHS: [u8; 20] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 3, 5, 8];
const COUNTS: [u8; 20] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3, 5, 8, 11];

/// How often each symbol comes, of all four kinds behind each other.
fn counts(mut packed: &[u8]) -> io::Result<[u16; 360]> {
    let mut counts = [0; 360];
    if packed.is_empty() {
        return Ok(counts);
    }
    let (mut window, mut there) = (0_u32, 0);
    for count in &mut counts {
        while there <= 24 {
            let Some((byte, rest)) = packed.split_first() else {
                break;
            };
            window |= u32::from(*byte) << there;
            there += 8;
            packed = rest;
        }
        let (bits, value) = match window & 31 {
            low if low & 3 == 0 => (2, 0),
            low if low & 3 == 2 => (2, 1),
            low if low & 7 == 1 => (3, 2),
            low if low & 7 == 5 => (3, 3),
            low if low & 7 == 3 => (5, 4 + (low >> 3)),
            low if low & 15 == 7 => (8, 8 + (window >> 4 & 15)),
            _ => (14, 24 + (window >> 4 & 0x3ff)),
        };
        if bits > there {
            return Err(damaged());
        }
        window >>= bits;
        there -= bits;
        *count = value as u16;
    }
    if window != 0 || !super::is_empty(packed) {
        return Err(damaged());
    }
    Ok(counts)
}

/// It returns how long the block is.
fn block(packed: &[u8], out: &mut Vec<u8>, end: usize) -> io::Result<usize> {
    let field = |word: usize, at: u32, bits: u32| {
        (u64_at(packed, 8 + 8 * word) >> at & ((1 << bits) - 1)) as usize
    };
    let head = field(2, 0, 32);
    let unused = |word: usize| 7_usize.checked_sub(field(word, 60, 3)).ok_or_else(damaged);
    let counts = counts(packed.get(32..head).ok_or_else(damaged)?)?;
    let (plain, matches) = (field(0, 0, 20), field(0, 40, 20));
    let middle = head + field(0, 20, 20);
    let last = middle + field(1, 40, 20);
    let mut bits = Bits::new(packed.get(head..middle).ok_or_else(damaged)?, unused(0)?)?;
    let mut machines = Vec::new();
    for at in [0, 10, 20, 30] {
        machines.push(Machine::new(&counts[104..], &[], 1024, field(1, at, 10))?);
    }
    if plain % 4 != 0 {
        return Err(damaged());
    }
    let mut bytes = Vec::with_capacity(plain);
    for _ in 0..plain / 4 {
        for machine in &mut machines {
            bytes.push(machine.next(&mut bits)? as u8);
        }
    }
    bits.end()?;
    let mut bits = Bits::new(packed.get(middle..last).ok_or_else(damaged)?, unused(1)?)?;
    let far: [u8; 64] = std::array::from_fn(|index| index as u8 / 4);
    let mut lengths = Machine::new(&counts[..20], &LENGTHS, 64, field(2, 32, 10))?;
    let mut repeats = Machine::new(&counts[20..40], &COUNTS, 64, field(2, 42, 10))?;
    let mut distances = Machine::new(&counts[40..104], &far, 256, field(2, 52, 10))?;
    let (mut bytes, mut distance) = (&bytes[..], 0);
    for _ in 0..matches {
        let length = lengths.number(&mut bits)?;
        let count = repeats.number(&mut bits)?;
        // Zero is the same distance as before.
        distance = match distances.number(&mut bits)? {
            0 => distance,
            new => new,
        };
        let (now, rest) = bytes.split_at_checked(length).ok_or_else(damaged)?;
        if out.len() + length > end {
            return Err(damaged());
        }
        out.extend(now);
        bytes = rest;
        if count > 0 {
            again(out, distance, count, end)?;
        }
    }
    bits.end()?;
    // Their number is one that can be divided by four, so a few can be left.
    if bytes.len() > 3 {
        return Err(damaged());
    }
    Ok(last)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Budget;
    use std::rc::Rc;

    #[test]
    fn lzvn_repeats_what_came_before() {
        let meter = Meter::new(&Rc::new(Budget::new(1 << 20)));
        // Three bytes as they are, then nine from three back, then the end.
        let packed = [0xe3, b'a', b'b', b'c', 0x30, 3, 6, 0, 0, 0, 0, 0, 0, 0];
        let out = lzvn(&packed, 100, &meter).unwrap();
        assert_eq!(out, b"abcabcabcabc");
        assert!(lzvn(&packed, 11, &meter).is_err());
        assert!(lzvn(&packed[..6], 100, &meter).is_err());
    }
}
