//! The list of everything a program was built from, which `cargo auditable`
//! writes into it. Some distributions do that for all they ship.

use crate::Budget;
use flate2::read::ZlibDecoder;
use object::ObjectSection;
use serde_json::Value;
use std::io::Read;

/// The lists of the largest projects have a few hundred kilobytes.
const MAX_LIST: u64 = 8 << 20;

pub(super) struct Package {
    pub name: String,
    pub version: String,
    /// Not from a registry: part of the project, or beside it.
    pub local: bool,
}

/// `None` if there is no list, or one that can't be read.
pub(super) fn listed(bytes: &[u8], budget: &Budget) -> Option<Vec<Package>> {
    let object = object::File::parse(bytes).ok()?;
    let section = super::program::section(&object, &[b".dep-v0"], bytes, budget)?;
    let mut text = Vec::new();
    let mut list = ZlibDecoder::new(section.data().ok()?).take(MAX_LIST + 1);
    list.read_to_end(&mut text).ok()?;
    budget.spend(text.len())?;
    if text.len() as u64 > MAX_LIST {
        return None;
    }
    let list: Value = serde_json::from_slice(&text).ok()?;
    let packages = list["packages"].as_array()?.iter();
    packages
        // Those that only ran during the build are not in the program.
        .filter(|package| package["kind"] != "build")
        .map(|package| {
            Some(Package {
                name: crate::printable(&crate::crypto::name(package["name"].as_str()?)),
                version: if package["source"] == "crates.io" {
                    crate::crypto::name(package["version"].as_str().unwrap_or_default())
                } else {
                    String::new()
                },
                local: package["source"] == "local",
            })
        })
        .collect()
}
