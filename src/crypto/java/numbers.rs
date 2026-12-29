//! The numbers that a class writes in its code, for `marks`. A class that does AES
//! itself has its tables, whatever it is called.

use super::{
    class::{Class, Constant, Reader},
    flow::{instruction, Call, Source, Value},
};
use crate::{crypto::marks::Table, mark, turned, Budget};
use std::collections::BTreeMap;

/// An actual Integer.rotateLeft(int, int) call with a fixed distance.
pub(super) fn rotation(call: &Call<'_>) -> Option<u8> {
    let [_, Value::One(Source::Number(distance))] = call.arguments.as_slice() else {
        return None;
    };
    if call.kind != "(II)I"
        || call.owner.as_bytes() != mark(const { &turned(b"java/lang/Integer") })
        || call.name.as_bytes() != mark(const { &turned(b"rotateLeft") })
    {
        return None;
    }
    u8::try_from(*distance)
        .ok()
        .filter(|distance| *distance < 32)
}

/// What is said of an algorithm that is found by its numbers.
pub(super) fn symbol(name: &str) -> String {
    format!("the constants of {name}")
}

pub(super) fn of_class(class: &Class, budget: &Budget) -> Option<Table> {
    let mut table = Table::default();
    for code in class
        .methods
        .iter()
        .filter_map(|method| method.code.as_ref())
    {
        budget.spend(code.bytes.len())?;
        of_code(class, code.bytes, &mut table);
    }
    for text in class.texts() {
        budget.spend(text.len())?;
        table.text(text.as_bytes(), 0);
    }
    Some(table)
}

/// A small number counts if it is put into an array. Others are mostly the places in
/// that array.
fn of_code(class: &Class, code: &[u8], table: &mut Table) -> Option<()> {
    let mut reader = Reader::new(code);
    let mut small = None;
    let mut last = None;
    while reader.at < code.len() {
        let at = reader.at;
        let (opcode, _) = instruction(&mut reader, at)?;
        let bytes = &code[at + 1..reader.at];
        let constant = match (opcode, bytes) {
            (0x02..=0x08, _) => Constant::Int(i32::from(opcode) - 3),
            (0x09 | 0x0a, _) => Constant::Int(i32::from(opcode) - 9),
            (0x10, [byte]) => Constant::Int(byte.cast_signed().into()),
            (0x11, [high, low]) => Constant::Int(i16::from_be_bytes([*high, *low]).into()),
            (0x12, [index]) => class.get((*index).into()),
            (0x13 | 0x14, [high, low]) => class.get(u16::from_be_bytes([*high, *low])),
            // Numbers of each type are put into arrays.
            (0x4f | 0x50 | 0x54..=0x56, _) => {
                if let Some(number) = small.take() {
                    table.number(number, 0);
                }
                continue;
            }
            // `isub` and `lsub`
            (0x64 | 0x65, _) => {
                if let Some(number) = last.take() {
                    table.taken(number, 0);
                }
                Constant::Other
            }
            _ => Constant::Other,
        };
        small = None;
        last = match constant {
            Constant::Int(number) => Some(number.into()),
            Constant::Long(number) => Some(number),
            _ => None,
        };
        match constant {
            Constant::Int(number) if (-0x8000..0x8000).contains(&number) => {
                small = Some(number.into());
            }
            Constant::Int(number) => table.number(number.into(), 0),
            Constant::Long(number) => table.number(number, 0),
            _ => {}
        }
    }
    Some(())
}

/// The same for a class of Android, where numbers and arrays lie in the code as they
/// are, and texts elsewhere.
pub(super) fn of_dex<'a>(
    class: &Class,
    texts: impl Iterator<Item = &'a str>,
    budget: &Budget,
) -> Option<Table> {
    let mut table = Table::default();
    let codes = class.methods.iter();
    let codes = codes.filter_map(|method| method.code.as_ref());
    // Many methods can have the same code. Each has all that is behind it in the file,
    // so its length says where it starts.
    let codes: BTreeMap<_, _> = codes.map(|code| (code.bytes.len(), code)).collect();
    for code in codes.into_values().rev() {
        // The length is behind other numbers, and counts in twos.
        let size = code.bytes.get(12..16).and_then(|size| size.try_into().ok());
        let size = u32::from_le_bytes(size?) as usize;
        let code = code.bytes.get(16..)?.get(..size.checked_mul(2)?)?;
        budget.spend(code.len())?;
        of_dex_code(code, &mut table);
    }
    for text in texts {
        budget.spend(text.len())?;
        table.text(text.as_bytes(), 0);
    }
    Some(table)
}

fn of_dex_code(code: &[u8], table: &mut Table) {
    table.raw(code, 0);
    // `const` and `const-wide`, of which any may be subtracted.
    for (at, start) in code.as_chunks::<2>().0.iter().enumerate() {
        let bytes = &code[at * 2 + 2..];
        if let (0x14, Some(number)) = (start[0], bytes.first_chunk()) {
            table.taken(i32::from_le_bytes(*number).into(), 0);
        }
        if let (0x18, Some(number)) = (start[0], bytes.first_chunk()) {
            table.taken(i64::from_le_bytes(*number), 0);
        }
    }
    // Small numbers can have four or eight bytes each there.
    let mut at = 0;
    while let Some(start) = code.get(at..at + 8) {
        let size = u32::from_le_bytes([start[4], start[5], start[6], start[7]]) as usize;
        let width: usize = match start[..4] {
            [0x00, 0x03, 0x04, 0x00] => 4,
            [0x00, 0x03, 0x08, 0x00] => 8,
            _ => {
                at += 2;
                continue;
            }
        };
        let end = size
            .checked_mul(width)
            .and_then(|size| size.checked_add(at + 8));
        let Some(numbers) = end.and_then(|end| code.get(at + 8..end)) else {
            at += 2;
            continue;
        };
        for number in numbers.chunks_exact(width) {
            let (first, rest) = number.split_at(4);
            let word = u32::from_le_bytes([first[0], first[1], first[2], first[3]]);
            if word < 0x100 && rest.iter().all(|byte| *byte == 0) {
                table.number(word.into(), 0);
            }
        }
        at += 8 + numbers.len().next_multiple_of(2);
    }
}
