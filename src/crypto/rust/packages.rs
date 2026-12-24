//! The list of everything a program was built from, which `cargo auditable`
//! writes into it. Some distributions do that for all they ship.

use flate2::read::ZlibDecoder;
use object::{Object, ObjectSection};
use serde_json::Value;
use std::io::Read;

/// The lists of the largest projects have a few hundred kilobytes.
const MAX_LIST: u64 = 8 << 20;

pub(super) struct Package {
    pub name: String,
    /// Not from a registry: part of the project, or beside it.
    pub local: bool,
}

/// `None` if there is no list, or one that can't be read.
pub(super) fn listed(bytes: &[u8]) -> Option<Vec<Package>> {
    let object = object::File::parse(bytes).ok()?;
    let mut sections = object.sections().take(1 << 16);
    let section = sections.find(|section| section.name() == Ok(".dep-v0"))?;
    let mut text = Vec::new();
    let mut list = ZlibDecoder::new(section.data().ok()?).take(MAX_LIST);
    list.read_to_end(&mut text).ok()?;
    let list: Value = serde_json::from_slice(&text).ok()?;
    let packages = list["packages"].as_array()?.iter();
    packages
        // Those that only ran during the build are not in the program.
        .filter(|package| package["kind"] != "build")
        .map(|package| {
            Some(Package {
                name: crate::crypto::name(&crate::printable(package["name"].as_str()?)),
                local: package["source"] == "local",
            })
        })
        .collect()
}
