//! Whole disks, divided into parts by a table of either kind: that of old PCs (MBR)
//! or that of new ones (GPT).

use super::{
    damaged,
    disk::{array, bytes, has, u32_at, u64_at, Disk, Part},
    iso, Meter, Out,
};
use std::io;

const MAX_PARTS: u32 = 1024;

pub fn is_divided(disk: &dyn Disk) -> bool {
    has(disk, 512, b"EFI PART")
        || has(disk, 4096, b"EFI PART")
        || is_apple(disk)
        || !old(disk).is_empty()
}

/// That of old Macs, which many disk images still have.
fn is_apple(disk: &dyn Disk) -> bool {
    has(disk, 0, b"ER") && has(disk, 512, b"PM\0\0")
}

/// Kind, start and size of each part, in sectors, if this is a table.
fn old(disk: &dyn Disk) -> Vec<(u8, u64, u64)> {
    let Ok(head) = array::<512>(disk, 0) else {
        return Vec::new();
    };
    let sectors = disk.size() / 512;
    let mut parts = Vec::new();
    for entry in head[446..510].as_chunks::<16>().0 {
        let (start, size) = (u32_at(entry, 8).into(), u32_at(entry, 12).into());
        // Anything can end with the same two bytes, so all four have to be right.
        if !matches!(entry[0], 0 | 0x80) || start > sectors {
            return Vec::new();
        }
        if entry[4] != 0 && size != 0 {
            parts.push((entry[4], start, size));
        }
    }
    if head[510..] != [0x55, 0xaa] {
        parts.clear();
    }
    parts
}

/// Start and size of each part.
type Places = Vec<(u64, u64)>;

fn find(disk: &dyn Disk, meter: &Meter, parts: &mut Places) -> io::Result<u64> {
    let mut end = 0;
    if let Some(sector) = [512, 4096]
        .into_iter()
        .find(|at| has(disk, *at, b"EFI PART"))
    {
        let head: [u8; 92] = array(disk, sector)?;
        let (count, each) = (u32_at(&head, 80), u32_at(&head, 84));
        if !(128..=4096).contains(&each) || count > MAX_PARTS {
            return Err(damaged());
        }
        let table = u64_at(&head, 72).checked_mul(sector).ok_or_else(damaged)?;
        let table = bytes(disk, table, u64::from(count) * u64::from(each), meter)?;
        end = u64_at(&head, 32).saturating_add(1).saturating_mul(sector);
        for entry in table.chunks_exact(each as usize) {
            let (first, last) = (u64_at(entry, 32), u64_at(entry, 40));
            if entry[..16] == [0; 16] {
                continue;
            }
            let size = last.checked_sub(first).and_then(|size| size.checked_add(1));
            let place = first
                .checked_mul(sector)
                .zip(size.and_then(|s| s.checked_mul(sector)));
            // One that can't be is told apart by not being there.
            parts.push(place.unwrap_or((u64::MAX, 0)));
        }
    } else if is_apple(disk) {
        let big = |entry: &[u8], at| u64::from(u32_at(entry, at).swap_bytes());
        let first: [u8; 512] = array(disk, 512)?;
        let count = big(&first, 4);
        if count > MAX_PARTS.into() {
            return Err(damaged());
        }
        for index in 0..count {
            let entry: [u8; 512] = array(disk, 512 * (index + 1))?;
            if !entry.starts_with(b"PM") {
                return Err(damaged());
            }
            let kind = entry[48..80].split(|byte| *byte == 0).next();
            // The table itself, and what is free.
            if !matches!(kind, Some(b"Apple_partition_map" | b"Apple_Free")) {
                parts.push((512 * big(&entry, 8), 512 * big(&entry, 12)));
            }
            end = end.max(512 * (big(&entry, 8) + big(&entry, 12)));
        }
    } else {
        for (kind, start, size) in old(disk) {
            match kind {
                // One that is divided again, as a chain.
                0x05 | 0x0f | 0x85 => {
                    let mut next = 0;
                    loop {
                        meter.pay(512)?;
                        if parts.len() >= MAX_PARTS as usize {
                            return Err(damaged());
                        }
                        let at = start + next;
                        let head: [u8; 512] = array(disk, at * 512)?;
                        let (one, more) = (&head[446..462], &head[462..478]);
                        if u32_at(one, 12) != 0 {
                            let first = at + u64::from(u32_at(one, 8));
                            parts.push((first * 512, u64::from(u32_at(one, 12)) * 512));
                        }
                        next = u32_at(more, 8).into();
                        if more[4] == 0 || next == 0 {
                            break;
                        }
                    }
                }
                // Only says that there is a table of the new kind.
                0xee => {}
                _ => parts.push((start * 512, size * 512)),
            }
        }
    }
    Ok(end)
}

/// It returns where the last part ends, or the copy of the table behind it.
pub fn read(disk: &dyn Disk, out: &mut dyn Out) -> io::Result<u64> {
    let mut parts = Vec::new();
    let mut end = find(disk, &out.meter(), &mut parts);
    for (index, (start, size)) in parts.into_iter().enumerate() {
        let name = format!("(partition {})", index + 1);
        if start >= disk.size() || size > disk.size() - start {
            out.missed(&name, "is not all there");
        }
        let part = Part::new(disk, start, size);
        end = end.map(|end| end.max(start.saturating_add(size)));
        // On a CD that can also be started from a stick, one is the CD itself.
        if start == 0 && iso::is_iso(disk) {
            continue;
        }
        out.disk(&name, &part);
    }
    end
}
