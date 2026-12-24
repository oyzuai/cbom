//! Whole disks, divided into parts by a table of either kind: that of old PCs (MBR)
//! or that of new ones (GPT).

use super::{
    damaged,
    disk::{array, bytes, has, u32_at, u64_at, Disk, Part},
    iso,
    used::outside,
    Meter, Out,
};
use std::io;

const MAX_PARTS: usize = 1024;
/// Where the older table is in its sector, behind the code that starts the machine.
const TABLE: (u64, u64) = (446, 512);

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
    // The first file of an archive can have anything in it, and no machine starts
    // from one.
    if head[510..] != [0x55, 0xaa] || head.starts_with(b"PK\x03\x04") {
        parts.clear();
    }
    parts
}

/// Start and size of each part, and from where to where the tables are.
#[derive(Default)]
struct Places {
    parts: Vec<(u64, u64)>,
    tables: Vec<(u64, u64)>,
}

fn find(disk: &dyn Disk, meter: &Meter, places: &mut Places) -> io::Result<()> {
    if has(disk, TABLE.1 - 2, &[0x55, 0xaa]) {
        places.tables.push(TABLE);
    }
    if let Some(sector) = [512, 4096]
        .into_iter()
        .find(|at| has(disk, *at, b"EFI PART"))
    {
        let copy = new(disk, sector, sector, meter, places)?;
        // It says the same, so only its place is of interest.
        let copy = copy.saturating_mul(sector);
        if copy != sector && has(disk, copy, b"EFI PART") {
            let mut same = Places::default();
            if new(disk, copy, sector, meter, &mut same).is_ok() {
                places.tables.extend(same.tables);
            }
        }
        return Ok(());
    }
    if is_apple(disk) {
        return apple(disk, places);
    }
    for (kind, start, size) in old(disk) {
        match kind {
            // One that is divided again, as a chain.
            0x05 | 0x0f | 0x85 => chain(disk, start, meter, places)?,
            // Only says that there is a table of the new kind.
            0xee => {}
            _ => places.parts.push((start * 512, size * 512)),
        }
    }
    Ok(())
}

fn apple(disk: &dyn Disk, places: &mut Places) -> io::Result<()> {
    /// What is said in the sector of each part. The rest is filled up.
    const ENTRY: u64 = 136;
    let big = |entry: &[u8], at| u64::from(u32_at(entry, at).swap_bytes());
    let first: [u8; 512] = array(disk, 512)?;
    let count = big(&first, 4);
    if count > MAX_PARTS as u64 {
        return Err(damaged());
    }
    // Up to how many drivers there are, which are in parts of their own.
    places.tables.push((0, 18));
    for index in 0..count {
        let at = 512 * (index + 1);
        let entry: [u8; ENTRY as usize] = array(disk, at)?;
        if !entry.starts_with(b"PM") {
            return Err(damaged());
        }
        places.tables.push((at, at + ENTRY));
        let kind = entry[48..80].split(|byte| *byte == 0).next();
        // The table itself, and what is free.
        if !matches!(kind, Some(b"Apple_partition_map" | b"Apple_Free")) {
            let place = (512 * big(&entry, 8), 512 * big(&entry, 12));
            places.parts.push(place);
        }
    }
    Ok(())
}

fn chain(disk: &dyn Disk, start: u64, meter: &Meter, places: &mut Places) -> io::Result<()> {
    let mut next = 0;
    for _ in 0..MAX_PARTS {
        meter.pay(512)?;
        let at = start + next;
        let head: [u8; 512] = array(disk, at * 512)?;
        let (one, more) = (&head[446..462], &head[462..478]);
        places.tables.push((at * 512 + TABLE.0, at * 512 + TABLE.1));
        if u32_at(one, 12) != 0 {
            let first = at + u64::from(u32_at(one, 8));
            let size = u64::from(u32_at(one, 12)) * 512;
            places.parts.push((first * 512, size));
        }
        next = u32_at(more, 8).into();
        if more[4] == 0 || next == 0 {
            return Ok(());
        }
    }
    Err(damaged())
}

/// It returns the sector of the copy.
fn new(
    disk: &dyn Disk,
    at: u64,
    sector: u64,
    meter: &Meter,
    places: &mut Places,
) -> io::Result<u64> {
    const HEAD: u64 = 92;
    let head: [u8; HEAD as usize] = array(disk, at)?;
    let (count, each) = (u32_at(&head, 80), u32_at(&head, 84));
    if !(128..=4096).contains(&each) || count > MAX_PARTS as u32 {
        return Err(damaged());
    }
    let from = u64_at(&head, 72).checked_mul(sector).ok_or_else(damaged)?;
    let size = u64::from(count) * u64::from(each);
    let table = bytes(disk, from, size, meter)?;
    places.tables.extend([(at, at + HEAD), (from, from + size)]);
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
        places.parts.push(place.unwrap_or((u64::MAX, 0)));
    }
    Ok(u64_at(&head, 32))
}

/// Everything on the disk from `known` on, which is where something else ends that
/// starts the disk too.
pub fn read(disk: &dyn Disk, known: u64, out: &mut dyn Out) -> io::Result<()> {
    let mut places = Places::default();
    let found = find(disk, &out.meter(), &mut places);
    let mut used = places.tables;
    used.push((0, known));
    for (index, (start, size)) in places.parts.into_iter().enumerate() {
        let name = format!("(partition {})", index + 1);
        // On a CD that can also be started from a stick, one is the CD itself.
        if start == 0 && iso::is_iso(disk) {
            continue;
        }
        // The table can't be in a part. What else is there is shown below.
        if start == 0 {
            out.missed(&name, "begins where the whole disk does");
            continue;
        }
        if start >= disk.size() || size > disk.size() - start {
            out.missed(&name, "is not all there");
        }
        used.push((start, start.saturating_add(size)));
        out.disk(&name, &Part::new(disk, start, size));
    }
    found?;
    // What stands between them belongs to nobody. The code that starts old machines
    // is there, and anything else can be.
    outside(disk, used, "outside the partitions", out)
}
