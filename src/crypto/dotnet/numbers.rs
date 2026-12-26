//! The numbers that a type of an assembly writes in its code, for `marks`. A type
//! that does AES itself has its tables, whatever it is called.

use super::{step_at, u32_at, Assembly, Kind};
use crate::{crypto::marks::Table, Budget};
use std::{collections::HashSet, rc::Rc};

/// What is said of an algorithm that is found by its numbers.
pub(super) fn symbol(name: &str) -> String {
    format!("the constants of {name}")
}

/// The types that have the numbers of an algorithm, and its name.
pub(super) fn of_assembly(
    assembly: &Assembly,
    budget: &Budget,
) -> Option<Vec<(Rc<Kind>, &'static str)>> {
    let mut found = Vec::new();
    let of_kinds = assembly
        .methods
        .chunk_by(|one, other| Rc::ptr_eq(&one.kind, &other.kind));
    for methods in of_kinds {
        let mut table = Table::default();
        // Methods can have the same code, and use the same table each.
        let mut seen = HashSet::new();
        for method in methods {
            budget.spend(1)?;
            if seen.insert(method.code.as_ptr().addr()) {
                budget.spend(method.code.len())?;
                of_code(assembly, method.code, &mut table, &mut seen, budget)?;
            }
        }
        let names: HashSet<_> = table.marks().into_iter().map(|(name, _)| name).collect();
        found.extend(
            names
                .into_iter()
                .map(|name| (methods[0].kind.clone(), name)),
        );
    }
    Some(found)
}

/// A small number counts if it is put into an array. Others are mostly the places in
/// that array. `None` if it is too much.
fn of_code(
    assembly: &Assembly,
    code: &[u8],
    table: &mut Table,
    seen: &mut HashSet<usize>,
    budget: &Budget,
) -> Option<()> {
    let mut small = None;
    let mut last = None;
    let mut at = 0;
    while let Some(next) = step_at(code, at).filter(|next| *next <= code.len()) {
        let operand = &code[at + 1..next];
        let number = match (code[at], operand) {
            (opcode @ 0x15..=0x1e, _) => Some(i64::from(opcode) - 0x16),
            (0x1f, [byte]) => Some(byte.cast_signed().into()),
            (0x20, _) => u32_at(operand, 0).map(|number| (number as u32).cast_signed().into()),
            (0x21, _) => operand
                .first_chunk()
                .map(|bytes| i64::from_le_bytes(*bytes)),
            // It is made wider or shorter before it is put there.
            (0x67..=0x6e | 0xd1..=0xd3, _) => {
                at = next;
                continue;
            }
            // Numbers of each type are put into arrays.
            (0x9b..=0x9f | 0xa4, _) => {
                if let Some(number) = small {
                    table.number(number, 0);
                }
                None
            }
            // A table that lies in the file as it is.
            (0x7f | 0xd0, _) => {
                let data = u32_at(operand, 0).and_then(|at| assembly.data.get(&(at as u32)));
                if let Some(data) = data.filter(|data| seen.insert(data.as_ptr().addr())) {
                    budget.spend(data.len())?;
                    table.raw(data, 0);
                }
                None
            }
            (0x72, _) => {
                let text = assembly.whole(u32_at(operand, 0)? as u32);
                if seen.insert(text.as_ptr().addr()) {
                    budget.spend(text.len())?;
                    let units = text.as_chunks::<2>().0.iter();
                    // Digits and names have no other letters.
                    let text: Vec<u8> = units
                        .map(|unit| if unit[1] == 0 { unit[0] } else { b'?' })
                        .collect();
                    table.text(&text, 0);
                }
                None
            }
            // `sub`
            (0x59, _) => {
                if let Some(number) = last {
                    table.taken(number, 0);
                }
                None
            }
            _ => None,
        };
        last = number;
        small = number.filter(|number| (-0x8000..0x8000).contains(number));
        if let (Some(number), None) = (number, small) {
            table.number(number, 0);
        }
        at = next;
    }
    Some(())
}
