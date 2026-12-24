//! Programs with something attached behind their end.

use super::disk::{u16_at, u32_at, u64_at};

/// Where the program ends and a file system starts, if this is such a program. That
/// is how an AppImage is made: Linux starts the program, which mounts the rest.
pub fn with_image(bytes: &[u8]) -> Option<usize> {
    let end = end_of_elf(bytes)?;
    let rest = bytes.get(end..)?;
    super::image(&rest).is_some().then_some(end)
}

/// Behind the last of the tables and sections that the head of the program names.
fn end_of_elf(bytes: &[u8]) -> Option<usize> {
    if !bytes.starts_with(b"\x7fELF") || bytes.get(5) != Some(&1) {
        return None;
    }
    let wide = bytes.get(4) == Some(&2);
    let (table, each, count) = match wide {
        true => (u64_at(bytes, 40), u16_at(bytes, 58), u16_at(bytes, 60)),
        false => (
            u32_at(bytes, 32).into(),
            u16_at(bytes, 46),
            u16_at(bytes, 48),
        ),
    };
    let table = usize::try_from(table).ok()?;
    let mut end = table.checked_add(usize::from(each) * usize::from(count))?;
    for index in 0..usize::from(count) {
        let section = bytes.get(table + index * usize::from(each)..)?;
        let (kind, at, size) = match wide {
            true => (u32_at(section, 4), u64_at(section, 24), u64_at(section, 32)),
            false => (
                u32_at(section, 4),
                u32_at(section, 16).into(),
                u32_at(section, 20).into(),
            ),
        };
        // One that is only zeros takes no place in the file.
        if kind != 8 {
            end = end.max(usize::try_from(at.checked_add(size)?).ok()?);
        }
    }
    (end <= bytes.len()).then_some(end)
}
