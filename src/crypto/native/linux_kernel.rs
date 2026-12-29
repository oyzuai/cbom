//! Linux Crypto API addresses and socket calls in ELF files.

use super::{calls::Call, Argument, Names};
use crate::{
    crypto::{linux_kernel as kernel, Cryptography, Evidence, File},
    mark, turned, SPENT,
};
use kernel::{Class, Selection};
use object::{BinaryFormat, Object, ObjectSection, SectionKind};
use std::collections::{BTreeMap, HashMap};

const TYPE_LEN: usize = 14;
const NAME_LEN: usize = 64;
const NAME_OFFSET: usize = 24;
const MAX_NAMES: usize = 256;
const STRUCTURE: &str = "AF_ALG sockaddr_alg data";
const STRINGS: &str = "AF_ALG socket call and algorithm strings";
static SOCKET: [u8; 6] = turned(b"socket");
static LIBC_SOCKET: [u8; 8] = turned(b"__socket");

pub(super) fn socket_index(
    object: &object::File,
    names: &Names,
    index: &mut HashMap<String, usize>,
    position: usize,
) -> Option<usize> {
    if object.format() != BinaryFormat::Elf {
        return None;
    }
    let socket = mark(&SOCKET);
    let alias = mark(&LIBC_SOCKET);
    let mut any = false;
    for name in [&socket[..], &alias] {
        let name = std::str::from_utf8(name).expect("socket names are ASCII");
        if names.calls.contains(name) || names.has.contains_key(name) {
            index.insert(name.to_owned(), position);
            any = true;
        }
    }
    any.then_some(position)
}

pub(super) fn read(
    into: &mut Cryptography,
    file: &File,
    object: &object::File,
    calls: &[Call],
) -> Result<(), &'static str> {
    let family = if object.is_little_endian() {
        kernel::FAMILY.to_le_bytes()
    } else {
        kernel::FAMILY.to_be_bytes()
    };
    let known_socket = calls.iter().any(|call| {
        matches!(call.arguments[0], Some(Argument::Number(family)) if family == i64::from(kernel::FAMILY))
    });
    let possible_socket = known_socket || calls.iter().any(|call| call.arguments[0].is_none());
    let mut kinds = [false; 5];
    let mut candidates = BTreeMap::new();
    let mut named = false;
    let mut checksum = false;
    for section in object.sections().filter(|section| {
        matches!(
            section.kind(),
            SectionKind::ReadOnlyData | SectionKind::ReadOnlyString | SectionKind::Data
        )
    }) {
        file.budget.spend(32).ok_or(SPENT)?;
        let bytes = section
            .data()
            .map_err(|_| "has Linux socket data that could not be read")?;
        file.budget.spend(bytes.len()).ok_or(SPENT)?;
        for (at, _) in bytes
            .windows(2)
            .enumerate()
            .filter(|(_, window)| *window == family)
        {
            file.budget.spend(64).ok_or(SPENT)?;
            let Some((kind, text)) = address(&bytes[at..]) else {
                continue;
            };
            if kind == Class::Hash && text.is_some_and(kernel::checksum) {
                named = true;
                continue;
            }
            let Some((text, selection)) = text.and_then(|text| {
                kernel::parse(text)
                    .filter(|found| found.class == kind)
                    .map(|found| (text, found))
            }) else {
                into.missed(file.path, text.map_or(kernel::UNREAD, kernel::name_reason));
                continue;
            };
            kernel::found(
                into,
                file,
                selection,
                Evidence::LibraryName,
                None,
                STRUCTURE,
                text,
            );
            named = true;
            if possible_socket {
                keep(&mut candidates, text, selection, true)?;
            }
        }
        if !possible_socket {
            continue;
        }
        file.budget.spend(bytes.len()).ok_or(SPENT)?;
        for text in bytes.split_inclusive(|byte| *byte == 0) {
            let Some(text) = text.strip_suffix(&[0]) else {
                continue;
            };
            if !(3..=kernel::MAX_TEXT).contains(&text.len()) {
                continue;
            }
            file.budget.spend(32 + text.len()).ok_or(SPENT)?;
            if let Some(kind) = kernel::class(text) {
                kinds[kind as usize] = true;
                continue;
            }
            let Ok(text) = std::str::from_utf8(text) else {
                continue;
            };
            checksum |= known_socket && kernel::checksum(text);
            if let Some(selection) = text_candidate(text, known_socket) {
                keep(&mut candidates, text, selection, false)?;
            }
        }
    }
    for (text, (selection, structured)) in candidates {
        if !structured && kinds[selection.class as usize] {
            kernel::found(
                into,
                file,
                selection,
                Evidence::LibraryName,
                None,
                STRINGS,
                text,
            );
            named = true;
        }
    }
    named |= checksum && kinds[Class::Hash as usize];
    if known_socket && !named {
        into.missed(file.path, kernel::CHOSEN);
    }
    Ok(())
}

fn text_candidate(text: &str, known_socket: bool) -> Option<Selection> {
    if !known_socket && !text.contains('(') {
        return None;
    }
    kernel::parse(text).filter(|found| found.class != Class::Block)
}

fn keep<'a>(
    candidates: &mut BTreeMap<&'a str, (Selection, bool)>,
    text: &'a str,
    selection: Selection,
    structured: bool,
) -> Result<(), &'static str> {
    candidates.entry(text).or_insert((selection, false)).1 |= structured;
    if candidates.len() > MAX_NAMES {
        return Err("names more Linux kernel algorithms than could be looked at");
    }
    Ok(())
}

/// The fixed sockaddr_alg layout from include/uapi/linux/if_alg.h.
fn address(bytes: &[u8]) -> Option<(Class, Option<&str>)> {
    let field = bytes.get(2..2 + TYPE_LEN)?;
    let end = field.iter().position(|byte| *byte == 0)?;
    let kind = kernel::class(&field[..end])?;
    if field[end..].iter().any(|byte| *byte != 0) {
        return None;
    }
    let text = bytes
        .get(NAME_OFFSET..NAME_OFFSET + NAME_LEN)
        .and_then(|field| {
            let end = field.iter().position(|byte| *byte == 0)?;
            std::str::from_utf8(&field[..end]).ok()
        });
    Some((kind, text))
}

/// In an ELF module addresses have not been assigned yet. Pair the literal
/// relocation into the first argument with the very next direct call or tail
/// jump. Other instruction sequences and architectures stay unread.
pub(super) fn module(
    into: &mut Cryptography,
    file: &File,
    object: &object::File,
    evidence: Evidence,
    wanted: &mut std::collections::BTreeSet<&str>,
) -> Result<(), &'static str> {
    use object::{elf, ObjectSymbol, RelocationFlags, RelocationTarget};
    if object.architecture() != object::Architecture::X86_64 || !object.is_little_endian() {
        return Err(kernel::UNREAD);
    }
    let mut room = 65_536usize;
    for section in object.sections() {
        file.budget.spend(64).ok_or(SPENT)?;
        if section.kind() != SectionKind::Text {
            continue;
        }
        let code = section.data().map_err(|_| kernel::UNREAD)?;
        // ELF relocation records need not be sorted. GCC can emit tail
        // jumps after all the other relocations in the section.
        let mut relocations = BTreeMap::new();
        for (offset, change) in section.relocations() {
            file.budget.spend(128).ok_or(SPENT)?;
            room = room.checked_sub(1).ok_or(SPENT)?;
            if relocations.insert(offset, change).is_some() {
                return Err(kernel::UNREAD);
            }
        }
        let mut previous = None;
        for (offset, change) in relocations {
            let prior = previous.take();
            let at = usize::try_from(offset).map_err(|_| kernel::UNREAD)?;
            if code.get(at..).is_none_or(|rest| rest.len() < 4) {
                return Err(kernel::UNREAD);
            }
            let RelocationTarget::Symbol(index) = change.target() else {
                continue;
            };
            let RelocationFlags::Elf { r_type } = change.flags() else {
                continue;
            };
            let prefix = &code[..at];
            // mov $literal,%rdi or lea literal(%rip),%rdi
            let adjust = match r_type {
                elf::R_X86_64_32S if prefix.ends_with(&[0x48, 0xc7, 0xc7]) => Some(0),
                // Only unprefixed mov $literal,%edi. A REX or operand-size
                // prefix can change the register or the immediate width.
                elf::R_X86_64_32
                    if prefix.ends_with(&[0xbf])
                        && !matches!(prefix.iter().rev().nth(1), Some(0x40..=0x4f | 0x66)) =>
                {
                    Some(0)
                }
                elf::R_X86_64_PC32 if prefix.ends_with(&[0x48, 0x8d, 0x3d]) => Some(4),
                _ => None,
            };
            if let Some(adjust) = adjust {
                previous = Some((at + 4, index, change.addend().checked_add(adjust)));
                continue;
            }
            if !matches!(r_type, elf::R_X86_64_PLT32 | elf::R_X86_64_PC32)
                || !matches!(prefix.last(), Some(0xe8 | 0xe9))
                || change.addend() != -4
            {
                continue;
            }
            let callee = object.symbol_by_index(index).map_err(|_| kernel::UNREAD)?;
            if !callee.is_undefined() {
                continue;
            }
            let name = super::calls::name(&callee, file.bytes.len(), file.budget).ok_or(SPENT)?;
            if !name.starts_with("crypto_alloc_") || super::function(name).is_none() {
                continue;
            }
            let text = prior.and_then(|(end, target, addend)| {
                if end != at - 1 {
                    return None;
                }
                let symbol = object.symbol_by_index(target).ok()?;
                let data = object.section_by_index(symbol.section_index()?).ok()?;
                if !matches!(
                    data.kind(),
                    SectionKind::ReadOnlyData | SectionKind::ReadOnlyString
                ) {
                    return None;
                }
                let start = usize::try_from(symbol.address().checked_add_signed(addend?)?).ok()?;
                let bytes = data.data().ok()?.get(start..)?;
                let len = bytes
                    .iter()
                    .take(kernel::MAX_TEXT + 1)
                    .position(|b| *b == 0)?;
                std::str::from_utf8(&bytes[..len]).ok()
            });
            wanted.remove(name);
            if let Some(text) = text {
                if let Some(selection) = kernel::literal(text, None, file.budget)? {
                    kernel::found(into, file, selection, evidence, None, name, text);
                    continue;
                }
                if kernel::checksum(text) {
                    continue;
                }
            }
            into.missed(file.path, kernel::UNREAD);
        }
    }
    if wanted.is_empty() {
        Ok(())
    } else {
        Err(kernel::UNREAD)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socket_family_controls_literal_evidence() {
        assert!(text_candidate("sha256", true).is_some());
        assert!(text_candidate("sha256", false).is_none());
        assert!(text_candidate("cbc-aes-aesni", false).is_none());
        assert!(text_candidate("cbc(aes)", false).is_some());
        assert!(text_candidate("hmac(sha1)", false).is_some());
    }

    #[test]
    fn sockaddr_alg_has_separate_type_and_name_fields() {
        let mut bytes = [0; NAME_OFFSET + NAME_LEN];
        bytes[..2].copy_from_slice(&kernel::FAMILY.to_le_bytes());
        bytes[2..10].copy_from_slice(b"skcipher");
        bytes[NAME_OFFSET..NAME_OFFSET + 8].copy_from_slice(b"cbc(aes)");
        assert!(matches!(
            address(&bytes),
            Some((Class::Skcipher, Some("cbc(aes)")))
        ));
    }
}
