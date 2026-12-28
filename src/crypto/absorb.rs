//! Put together detector states before running any artifact-wide analysis.

use super::{
    material::{Key, KeyId, MAX_KEYS},
    Cryptography, Finding, Places, Reason, Reasons, MAX_CERTIFICATES, MAX_KEPT, MAX_NAME,
    MAX_REASONS, MAX_SEEN, OTHER_REASONS,
};
use crate::wire::{Label, Path, Relative};
use serde::{de::Error, Deserialize, Deserializer, Serializer};
use std::{borrow::Cow, collections::BTreeMap};

type Keys = BTreeMap<(&'static str, KeyId), Key>;
type Needed = BTreeMap<(String, &'static str), String>;
type SavedKeys = Vec<((Label, KeyId), Key)>;
type SavedNeeded = Vec<((String, Label), Path)>;
type SavedReasons = Vec<(crate::wire::Reason, (usize, Path))>;

pub(super) fn keys<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Keys, D::Error> {
    Ok(SavedKeys::deserialize(deserializer)?
        .into_iter()
        .map(|((kind, id), key)| ((kind.0, id), key))
        .collect())
}

pub(super) fn needed<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Needed, D::Error> {
    Ok(SavedNeeded::deserialize(deserializer)?
        .into_iter()
        .map(|((name, reason), path)| ((name, reason.0), path.0))
        .collect())
}

pub(super) mod path_reasons {
    use super::*;

    pub(in crate::crypto) fn serialize<S: Serializer>(
        reasons: &Reasons,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(reasons.entries.iter().map(|(text, reason)| {
            let wire = (reason.fixed.is_some(), reason.fixed.unwrap_or(text));
            (wire, (reason.count, Relative(&reason.first)))
        }))
    }

    pub(in crate::crypto) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Reasons, D::Error> {
        let mut reasons = Reasons::default();
        for (crate::wire::Reason(reason), (count, path)) in SavedReasons::deserialize(deserializer)?
        {
            let (text, fixed) = match reason {
                Cow::Borrowed(label) => {
                    (crate::shortened(label, MAX_NAME).into_owned(), Some(label))
                }
                Cow::Owned(text) if text.len() <= MAX_NAME => (text, None),
                Cow::Owned(_) => return Err(D::Error::custom("invalid reason text")),
            };
            if count == 0 || reasons.entries.contains_key(&text) {
                return Err(D::Error::custom("invalid reason entry"));
            }
            reasons.add(text, fixed, count, || path.0);
            if reasons.free > MAX_REASONS {
                return Err(D::Error::custom("too many reasons"));
            }
        }
        Ok(reasons)
    }
}

impl Cryptography {
    pub(crate) fn for_layer(&self) -> Option<Self> {
        (!self.is_source).then(|| Self {
            packages: self.packages.clone(),
            names_all: self.names_all,
            unread_paths: self
                .unread_paths
                .as_ref()
                .map(|_| super::UnreadPaths::new()),
            ..Self::default()
        })
    }

    pub(crate) fn prepare_cache(&mut self) {
        self.node.save_paths();
    }

    pub(crate) fn restore_cache(&mut self) -> Option<()> {
        if self.is_source || self.kept > MAX_KEPT {
            return None;
        }
        self.node.restore_paths()?;
        self.python.restore_folders()?;
        Some(())
    }

    pub(crate) fn cacheable(&self) -> bool {
        !self.is_source && !self.is_full && self.dotnet.cacheable() && self.java.cacheable()
    }

    /// The caller discards the attempt if the artifact would need its serial walk.
    pub(crate) fn absorb(&mut self, other: Self) -> Option<()> {
        let Self {
            findings,
            libraries,
            // Made at the end, of what all layers have.
            library_report: _,
            certificates,
            keys,
            packages,
            java,
            runtimes,
            nodes,
            native,
            node,
            python,
            rust,
            launchers,
            needed,
            texts,
            assemblies,
            read,
            is_source,
            names_all,
            short_coverage_paths: _,
            unread_paths,
            go,
            dotnet,
            shared,
            unread,
            notes,
            kept,
            is_full,
        } = other;
        if is_source
            || self.is_full
            || is_full
            || self.is_source
            || self.names_all != names_all
            || self.packages != packages
            || self.unread_paths.is_some() != unread_paths.is_some()
            || self.kept.checked_add(kept)? > MAX_KEPT
            || self.certificates.len() + certificates.len() > MAX_CERTIFICATES
            || self.keys.len() + keys.len() > MAX_KEYS
            || self.unread.free + unread.free >= MAX_REASONS
            || self.unread.entries.contains_key(OTHER_REASONS)
            || unread.entries.contains_key(OTHER_REASONS)
            || self.notes.free + notes.free >= MAX_REASONS
            || self.runtimes.len() + runtimes.len() >= super::java::runtime::MOST
            || self.nodes.len() + nodes.len() >= super::node::runtime::MOST
        {
            return None;
        }
        if let Some((into, paths)) = self.unread_paths.as_mut().zip(unread_paths) {
            into.absorb(paths);
        }
        let mut duplicate = self.java.absorb(java)?;
        duplicate += self.native.absorb(native);
        self.node.absorb(node)?;
        self.python.absorb(python)?;
        self.rust.absorb(rust);
        duplicate += self.go.absorb(go);
        self.dotnet.absorb(dotnet)?;
        self.shared.absorb(shared);
        self.libraries.absorb(libraries)?;
        for (algorithm, found) in findings {
            duplicate += self.findings.entry(algorithm).or_default().absorb(found)?;
        }
        for (key, (certificate, places)) in certificates {
            let known = self
                .certificates
                .entry(key)
                .or_insert_with(|| (certificate, Places::default()));
            duplicate += known.1.absorb(places)?;
        }
        for (id, key) in keys {
            match self.keys.entry(id) {
                std::collections::btree_map::Entry::Occupied(mut known) => {
                    duplicate += known.key().1.kept() + known.get_mut().absorb(key)?;
                }
                std::collections::btree_map::Entry::Vacant(entry) => {
                    entry.insert(key);
                }
            }
        }
        first(&mut self.runtimes, runtimes);
        first(&mut self.nodes, nodes);
        for (key, place) in needed {
            match self.needed.entry(key) {
                std::collections::btree_map::Entry::Occupied(known) => {
                    duplicate += known.key().0.len() + place.len() + size_of::<String>();
                }
                std::collections::btree_map::Entry::Vacant(entry) => {
                    entry.insert(place);
                }
            }
        }
        self.launchers.extend(launchers);
        for text in texts {
            if self.texts.contains(&text) {
                duplicate += text.len() + size_of::<String>();
            } else {
                self.texts.insert(text);
            }
        }
        self.assemblies.extend(assemblies);
        reasons(&mut self.unread, unread);
        reasons(&mut self.notes, notes);
        self.read += read;
        self.kept += kept.checked_sub(duplicate)?;
        Some(())
    }
}

fn first<K: Ord, V>(into: &mut BTreeMap<K, V>, other: BTreeMap<K, V>) {
    for (key, value) in other {
        into.entry(key).or_insert(value);
    }
}

fn reasons(into: &mut Reasons, other: Reasons) {
    for (
        text,
        Reason {
            count,
            first,
            fixed,
        },
    ) in other.entries
    {
        into.add(text, fixed, count, || first);
    }
}

impl Places {
    pub(super) fn absorb(&mut self, other: Self) -> Option<usize> {
        let Self { all, checks } = other;
        if self.all.len() + all.len() >= MAX_SEEN {
            return None;
        }
        self.checks = self.checks.max(checks);
        let mut duplicate = 0;
        for (place, checks) in all {
            if let Some(known) = self.all.get_mut(&place) {
                duplicate += Self::size(&place.0, &place.1);
                *known = (*known).max(checks);
            } else {
                self.all.insert(place, checks);
            }
        }
        Some(duplicate)
    }
}

impl Finding {
    fn absorb(&mut self, other: Self) -> Option<usize> {
        let Self {
            functions,
            paddings,
            groups,
            set_groups,
            suites,
            versions,
            protocols,
            is_used_elsewhere,
            places,
        } = other;
        let duplicate = self.places.absorb(places)?;
        self.functions.extend(functions);
        self.paddings.extend(paddings);
        self.groups.extend(groups);
        self.set_groups.extend(set_groups);
        self.suites.extend(suites);
        self.versions.extend(versions);
        self.protocols.extend(protocols);
        self.is_used_elsewhere |= is_used_elsewhere;
        Some(duplicate)
    }
}
