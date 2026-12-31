//! A checksum identifies a packaged file. It doesn't configure the program.
use super::{Level, Tree};
use std::ops::Range;

#[derive(Clone, Copy)]
pub(super) enum Bill {
    CycloneDx,
    Spdx,
}

impl Tree {
    pub(super) fn checksums(&mut self, doc: usize, range: Range<usize>, bill: Bill) {
        if self.levels[doc].is_item {
            return;
        }
        // Only a complete two-field object, in either order. A child level
        // means the object also contains other settings; leave those alone.
        let (key, value) = match bill {
            Bill::CycloneDx => ("alg", "content"),
            Bill::Spdx => ("algorithm", "checksumValue"),
        };
        let slots = slots(&self.levels[doc..], doc, bill);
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
            if matches!(slots.get(a.level - doc), Some(Slot::Checksum)) {
                self.levels[a.level].is_label = true;
            }
        }
    }
}

// Follow the checksum-bearing branches of the inventory once, even when
// many entries share a deeply nested component. A named list and an item
// in that list are separate levels. An extra anonymous array is neither.
fn slots(levels: &[Level], doc: usize, bill: Bill) -> Vec<Slot> {
    let mut slots = vec![match bill {
        Bill::CycloneDx => Slot::CycloneDx,
        Bill::Spdx => Slot::Spdx,
    }];
    for level in &levels[1..] {
        if level.up < doc {
            break;
        }
        let parent = level.up - doc;
        let owner = if level.is_item {
            let list = &levels[parent];
            if list.is_item || list.up < doc {
                slots.push(Slot::Other);
                continue;
            }
            list.up - doc
        } else {
            parent
        };
        slots.push(slots[owner].child(&level.name, level.is_item));
    }
    slots
}

#[derive(Clone, Copy)]
enum Slot {
    Other,
    Checksum,
    Spdx,
    PackageOrFile,
    ExternalDocument,
    CycloneDx,
    Metadata,
    Tools,
    Tool,
    Component,
    Service,
    Pedigree,
    Reference,
    Vulnerability,
    Annotation,
    Annotator,
    Declarations,
    Targets,
    Affirmation,
    Signatory,
    Definitions,
    Standard,
    WithReferences,
    ModelCard,
    Considerations,
    Environment,
    Consumption,
    Formula,
    Workflow,
    Task,
    Trigger,
    Event,
    InputOrOutput,
    Workspace,
    Resource,
}

impl Slot {
    fn child(self, key: &str, item: bool) -> Self {
        use Slot::*;
        match (self, key, item) {
            (Spdx, "files" | "packages", true) => PackageOrFile,
            (PackageOrFile, "checksums", true) => Checksum,
            (Spdx, "externalDocumentRefs", true) => ExternalDocument,
            (ExternalDocument, "checksum", false) => Checksum,

            (CycloneDx, "metadata", false) => Metadata,
            (CycloneDx, "vulnerabilities", true) => Vulnerability,
            (Metadata | Vulnerability, "tools", true) => Tool,
            (Metadata | Vulnerability, "tools", false) => Tools,
            (CycloneDx, "annotations", true) => Annotation,
            (Annotation, "annotator", false) => Annotator,
            (Metadata | Annotator, "component", false) => Component,
            (Annotator, "service", false) => Service,
            (CycloneDx | Tools | Formula | Targets | Component, "components", true) => Component,
            (CycloneDx | Tools | Formula | Targets | Service, "services", true) => Service,
            (Component, "pedigree", false) => Pedigree,
            (Pedigree, "ancestors" | "descendants" | "variants", true) => Component,
            (Component | Tool | Reference, "hashes", true) => Checksum,

            (CycloneDx, "declarations", false) => Declarations,
            (Declarations, "targets", false) => Targets,
            (Declarations, "claims", true) => WithReferences,
            (Declarations, "affirmation", false) => Affirmation,
            (Affirmation, "signatories", true) => Signatory,
            (CycloneDx, "definitions", false) => Definitions,
            (Definitions, "standards", true) => Standard,
            (Definitions, "patents", true) | (Standard, "requirements", true) => WithReferences,
            (Component, "modelCard", false) => ModelCard,
            (ModelCard, "considerations", false) => Considerations,
            (Considerations, "environmentalConsiderations", false) => Environment,
            (Environment, "energyConsumptions", true) => Consumption,
            (Consumption, "energyProviders", true) => WithReferences,
            (
                CycloneDx | Component | Service | Tool | Standard | WithReferences,
                "externalReferences",
                true,
            ) => Reference,

            (CycloneDx, "formulation", true) => Formula,
            (Formula, "workflows", true) => Workflow,
            (Workflow, "tasks", true) => Task,
            (Workflow | Task, "trigger", false) => Trigger,
            (Trigger, "event", false) => Event,
            (Workflow | Task, "workspaces", true) => Workspace,
            (Workflow | Task | Trigger, "inputs" | "outputs", true) => InputOrOutput,
            (Workflow | Task | Trigger | Workspace, "resourceReferences", true)
            | (InputOrOutput, "resource", false)
            | (InputOrOutput | Event, "source" | "target", false) => Resource,
            (Resource | Signatory, "externalReference", false) => Reference,
            _ => Other,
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
        | (Bill::CycloneDx, "SHA-256" | "Streebog-256")
        | (_, "SHA3-256" | "BLAKE2b-256" | "BLAKE3") => 64,
        (Bill::Spdx, "SHA384") | (Bill::CycloneDx, "SHA-384") | (_, "SHA3-384" | "BLAKE2b-384") => {
            96
        }
        (Bill::Spdx, "SHA512")
        | (Bill::CycloneDx, "SHA-512" | "Streebog-512")
        | (_, "SHA3-512" | "BLAKE2b-512") => 128,
        _ => return false,
    };
    value.len() == width && value.bytes().all(|b| b.is_ascii_hexdigit())
}
