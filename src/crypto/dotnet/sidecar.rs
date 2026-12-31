//! Retain only offsets for reported calls. Resolve them after the last file,
//! so an archive may present a Portable PDB before or after its assembly.
use super::{portable, Algorithm, Budget, Cryptography, File, Occurrence};
use crate::crypto::{CallParameters, PlaceKey, Places, MORE_PLACES};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

type Id = [u8; 20];
type Site = (Id, u32, usize);
const MAX_BYTES: usize = 16 << 20;
const MAX_FILES: usize = 256;
const LIMIT: &str = "has too much Portable PDB data to associate with calls";

/// Bounded Portable PDB line tables supplied by the caller. Never opens a path.
#[derive(Clone, Default)]
pub struct Symbols {
    tables: BTreeMap<Id, Option<Arc<portable::Lines>>>,
    used: usize,
    full: bool,
}

impl Symbols {
    fn insert(&mut self, id: Id, table: Option<Arc<portable::Lines>>) {
        if let Some(prior) = self.tables.get_mut(&id) {
            // An ambiguous identity cannot decide a source location.
            *prior = None;
            return;
        }
        let size = table.as_ref().map_or(0, |lines| lines.retained_bytes());
        if self.tables.len() >= MAX_FILES || size > MAX_BYTES - self.used {
            self.full = true;
            return;
        }
        self.tables.insert(id, table);
        self.used += size;
    }
}

#[derive(Default)]
pub(in crate::crypto) struct Pending {
    supplied: Symbols,
    local: Symbols,
    pub(super) site: Option<Site>,
    calls: BTreeMap<(Algorithm, PlaceKey), Vec<Site>>,
    used: usize,
    full: bool,
}

impl Cryptography {
    /// Match calls against Portable PDBs collected from explicit inputs.
    pub fn with_symbols(mut self, symbols: &Symbols) -> Self {
        self.sidecars.supplied = symbols.clone();
        self
    }

    /// Offer only this artifact's own symbols to later scans.
    pub fn collect_symbols(&self, into: &mut Symbols) {
        for (&id, table) in &self.sidecars.local.tables {
            into.insert(id, table.clone());
        }
        into.full |= self.sidecars.local.full;
    }
}

impl Pending {
    pub(in crate::crypto) fn reset(&mut self) -> Self {
        Self {
            supplied: std::mem::take(&mut self.supplied),
            ..Self::default()
        }
    }

    pub(in crate::crypto) fn empty(&self) -> bool {
        self.calls.is_empty()
            && self.local.tables.is_empty()
            && self.supplied.tables.is_empty()
            && !self.local.full
            && !self.supplied.full
            && !self.full
    }

    pub(in crate::crypto) fn read(&mut self, file: &File) -> Result<(), &'static str> {
        if self.local.full {
            return Err(LIMIT);
        }
        let id =
            portable::external_id(file.bytes).ok_or("has an unreadable Portable PDB identifier")?;
        let lines = portable::external(file.bytes, &id, file.budget)
            .ok_or("has unreadable Portable PDB line tables")?;
        self.local.insert(id, Some(Arc::new(lines)));
        if self.local.full {
            return Err(LIMIT);
        }
        Ok(())
    }

    pub(in crate::crypto) fn record(
        &mut self,
        algorithm: Algorithm,
        place: &Occurrence,
        work: &CallParameters,
    ) {
        let Some(site) = self.site else { return };
        if self.full {
            return;
        }
        self.used += Places::size(place, work.work()) + 256;
        if self.used > MAX_BYTES {
            self.full = true;
            self.calls.clear();
            return;
        }
        let mut copy = place.clone();
        copy.limit_text();
        self.calls
            .entry((algorithm, (copy, work.clone())))
            .or_default()
            .push(site);
    }

    pub(in crate::crypto) fn finish(into: &mut Cryptography) {
        let pending = &mut into.sidecars;
        let calls = std::mem::take(&mut pending.calls);
        if pending.local.tables.is_empty()
            && pending.supplied.tables.is_empty()
            && !pending.local.full
            && !pending.supplied.full
        {
            return;
        }
        if pending.full || pending.supplied.full || pending.local.full {
            into.missed("", LIMIT);
            return;
        }
        let mut lost = None;
        let budget = Budget::of(MAX_BYTES * 2);
        for ((algorithm, key), sites) in calls {
            let Some(finding) = into.findings.get_mut(&algorithm) else {
                continue;
            };
            let places = &mut finding.places;
            let Some(&facts) = places.all.get(&key) else {
                continue;
            };
            let mut locations = BTreeSet::new();
            for (id, token, offset) in sites {
                let table = match (
                    pending.local.tables.get(&id),
                    pending.supplied.tables.get(&id),
                ) {
                    (Some(Some(table)), None) | (None, Some(Some(table))) => Some(table),
                    _ => None,
                };
                locations.insert(table.and_then(|lines| lines.at(token, offset, &budget)));
            }
            if !locations.iter().any(Option::is_some) {
                continue;
            }
            places.all.remove(&key);
            into.kept = into.kept.saturating_sub(Places::size(&key.0, key.1.work()));
            for source in locations {
                let mut place = key.0.clone();
                place.source = source;
                if !places.add_with_work(place, key.1.clone(), facts, &mut into.kept, None) {
                    lost = Some(key.0.location.clone());
                    break;
                }
            }
        }
        if let Some(path) = lost {
            into.missed(&path, MORE_PLACES);
        }
        if budget.is_spent() {
            into.missed("", LIMIT);
        }
    }
}
