//! LZO1X, which Snap packages and the firmware of small devices use. Only one block
//! of known size is ever unpacked.

/// `None` if it is broken, or is more than this.
pub fn unpack(packed: &[u8], most: usize) -> Option<Vec<u8>> {
    let mut input = Input(packed);
    let mut out = Vec::new();
    // How many bytes were just taken as they are. 4 stands for all that are more.
    let mut before = 0;
    if *packed.first()? > 17 {
        let count = usize::from(input.byte()?) - 17;
        input.copy(count, &mut out, most)?;
        before = count.min(4);
    }
    loop {
        let code = usize::from(input.byte()?);
        let (length, distance, then) = match code {
            0..16 if before == 0 => {
                let count = 3 + input.length(code, 15)?;
                input.copy(count, &mut out, most)?;
                before = 4;
                continue;
            }
            0..16 => {
                let distance = (code >> 2) + (usize::from(input.byte()?) << 2);
                match before {
                    4 => (3, distance + 0x801, code & 3),
                    _ => (2, distance + 1, code & 3),
                }
            }
            16..32 => {
                let length = 2 + input.length(code & 7, 7)?;
                let rest = input.short()?;
                let distance = ((code & 8) << 11) + (rest >> 2);
                if distance == 0 {
                    // The end, and it has to be the end of the block as well.
                    return input.0.is_empty().then_some(out);
                }
                (length, distance + 0x4000, rest & 3)
            }
            32..64 => {
                let length = 2 + input.length(code & 31, 31)?;
                let rest = input.short()?;
                (length, (rest >> 2) + 1, rest & 3)
            }
            _ => {
                let distance = (code >> 2 & 7) + (usize::from(input.byte()?) << 3);
                ((code >> 5) + 1, distance + 1, code & 3)
            }
        };
        let from = out.len().checked_sub(distance)?;
        if out.len() + length > most {
            return None;
        }
        // It may go on into what it writes itself.
        for at in from..from + length {
            out.push(out[at]);
        }
        input.copy(then, &mut out, most)?;
        before = then;
    }
}

struct Input<'a>(&'a [u8]);

impl Input<'_> {
    fn byte(&mut self) -> Option<u8> {
        let (first, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(*first)
    }

    fn short(&mut self) -> Option<usize> {
        Some(usize::from(self.byte()?) | usize::from(self.byte()?) << 8)
    }

    /// A length that didn't fit goes on in the next bytes.
    fn length(&mut self, given: usize, full: usize) -> Option<usize> {
        if given != 0 {
            return Some(given);
        }
        let mut length = full;
        loop {
            match self.byte()? {
                0 => length += 255,
                last => return Some(length + usize::from(last)),
            }
        }
    }

    fn copy(&mut self, count: usize, out: &mut Vec<u8>, most: usize) -> Option<()> {
        let (taken, rest) = self.0.split_at_checked(count)?;
        if out.len() + count > most {
            return None;
        }
        out.extend(taken);
        self.0 = rest;
        Some(())
    }
}
