//! A checksum identifies a packaged file. It doesn't configure the program.
use super::Tree;
use std::ops::Range;

#[derive(Clone, Copy)]
pub(super) enum Bill {
    CycloneDx,
    Spdx,
}

impl Tree {
    pub(super) fn checksums(&mut self, doc: usize, range: Range<usize>, bill: Bill) {
        // Only a complete two-field object, in either order. A child level
        // means the object also contains other settings; leave those alone.
        let (key, value) = match bill {
            Bill::CycloneDx => ("alg", "content"),
            Bill::Spdx => ("algorithm", "checksumValue"),
        };
        for group in self.leaves[range].chunk_by(|a, b| a.level == b.level) {
            let [a, b] = group else { continue };
            let (alg, hex) = if *a.name == *key { (a, b) } else { (b, a) };
            if *alg.name != *key
                || *hex.name != *value
                || !digest(bill, &alg.value, &hex.value)
                || self
                    .levels
                    .get(a.level + 1)
                    .is_some_and(|next| next.up == a.level)
            {
                continue;
            }
            let entry = &self.levels[a.level];
            let list = &self.levels[entry.up];
            let checksum = match (bill, &*entry.name, entry.is_item) {
                (Bill::CycloneDx, "hashes", true) => self.cyclonedx_owner(list.up, doc),
                (Bill::Spdx, "checksums", true) => {
                    let owner = &self.levels[list.up];
                    owner.is_item
                        && matches!(&*owner.name, "packages" | "files")
                        && self.levels[owner.up].up == doc
                }
                (Bill::Spdx, "checksum", false) => {
                    list.is_item
                        && &*list.name == "externalDocumentRefs"
                        && self.levels[list.up].up == doc
                }
                _ => false,
            };
            if checksum {
                self.levels[a.level].is_label = true;
            }
        }
    }

    fn cyclonedx_owner(&self, mut at: usize, doc: usize) -> bool {
        let owner = &self.levels[at];
        if owner.is_item && &*owner.name == "externalReferences" {
            at = self.levels[owner.up].up;
            if at == doc {
                return true;
            }
        }
        // Components may themselves contain components.
        let component = at;
        while self.levels[at].is_item && &*self.levels[at].name == "components" {
            at = self.levels[self.levels[at].up].up;
            if at == doc {
                return true;
            }
        }
        let level = &self.levels[at];
        let parent = &self.levels[level.up];
        match (&*level.name, level.is_item) {
            ("component", false) => &*parent.name == "metadata" && parent.up == doc,
            ("tools", false) if component != at => &*parent.name == "metadata" && parent.up == doc,
            ("tools", true) => {
                let metadata = &self.levels[parent.up];
                &*metadata.name == "metadata" && metadata.up == doc
            }
            _ => false,
        }
    }
}

fn digest(bill: Bill, name: &str, value: &str) -> bool {
    let width = match (bill, name) {
        (Bill::Spdx, "ADLER32") => 8,
        (Bill::Spdx, "MD2" | "MD4") | (_, "MD5") => 32,
        (Bill::Spdx, "SHA1") | (Bill::CycloneDx, "SHA-1") => 40,
        (Bill::Spdx, "SHA224") => 56,
        (Bill::Spdx, "SHA256")
        | (Bill::CycloneDx, "SHA-256")
        | (_, "SHA3-256" | "BLAKE2b-256" | "BLAKE3") => 64,
        (Bill::Spdx, "SHA384") | (Bill::CycloneDx, "SHA-384") | (_, "SHA3-384" | "BLAKE2b-384") => {
            96
        }
        (Bill::Spdx, "SHA512") | (Bill::CycloneDx, "SHA-512") | (_, "SHA3-512" | "BLAKE2b-512") => {
            128
        }
        _ => return false,
    };
    value.len() == width && value.bytes().all(|b| b.is_ascii_hexdigit())
}
