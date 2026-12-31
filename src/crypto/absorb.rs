//! Put together detector states before running any artifact-wide analysis.

use super::{
    material::{Key, KeyId, MAX_KEYS},
    Cryptography, Finding, Places, Reason, Reasons, MAX_AOT_KEPT, MAX_CERTIFICATES, MAX_CNG_KEPT,
    MAX_KEPT, MAX_NAME, MAX_REASONS, MAX_SEEN, MORE_AOT_PLACES, MORE_CNG_PLACES, OTHER_REASONS,
};
use crate::wire::{Label, Path, Relative};
use serde::{de::Error, Deserialize, Deserializer, Serializer};
use std::{borrow::Cow, collections::BTreeMap};

type Keys = BTreeMap<(&'static str, KeyId), Key>;
type Needed = BTreeMap<(String, &'static str), String>;
type SavedKeys = Vec<((Label, KeyId), Key)>;
type SavedNeeded = Vec<((String, Label), Path)>;
type SavedReasons = Vec<(crate::wire::Reason, bool, (usize, Path))>;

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
        serializer.collect_seq(reasons.entries.iter().map(|((text, at), reason)| {
            let wire = (reason.fixed.is_some(), reason.fixed.unwrap_or(text));
            (wire, at.is_some(), (reason.count, Relative(&reason.first)))
        }))
    }

    pub(in crate::crypto) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Reasons, D::Error> {
        let mut reasons = Reasons::default();
        for (crate::wire::Reason(reason), distinct, (count, path)) in
            SavedReasons::deserialize(deserializer)?
        {
            let (text, fixed) = match reason {
                Cow::Borrowed(label) => {
                    (crate::shortened(label, MAX_NAME).into_owned(), Some(label))
                }
                Cow::Owned(text) if text.len() <= MAX_NAME => (text, None),
                Cow::Owned(_) => return Err(D::Error::custom("invalid reason text")),
            };
            let key = (text, distinct.then(|| path.0.clone()));
            if count == 0 || (distinct && fixed.is_some()) || reasons.entries.contains_key(&key) {
                return Err(D::Error::custom("invalid reason entry"));
            }
            reasons.add(key, fixed, count, || path.0);
            if reasons.free > MAX_REASONS {
                return Err(D::Error::custom("too many reasons"));
            }
        }
        Ok(reasons)
    }
}

/// What libraries offer by default. A file that is read by itself has its own
/// version, so the only path in there is the one it is kept under.
pub(super) mod defaults {
    use super::*;
    use serde::ser::Error as _;
    use serde_json::{Map, Value};

    type Defaults = BTreeMap<(String, &'static str), Value>;

    const PATHS: [&str; 2] = ["location", "version-from"];

    pub(in crate::crypto) fn serialize<S: Serializer>(
        defaults: &Defaults,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let mut saved = Vec::new();
        for ((path, library), entry) in defaults {
            let mut entry = entry.clone();
            for field in PATHS {
                if let Some(value) = entry.get_mut(field) {
                    if *value != crate::crypto::shown(path) {
                        return Err(S::Error::custom("a version from another file"));
                    }
                    *value = Value::Null;
                }
            }
            saved.push((Relative(path), library, entry));
        }
        serializer.collect_seq(saved)
    }

    pub(in crate::crypto) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Defaults, D::Error> {
        let saved = Vec::<(Path, Label, Map<String, Value>)>::deserialize(deserializer)?;
        if saved.len() > crate::crypto::knowledge::key_exchange::MOST {
            return Err(D::Error::custom("too many defaults"));
        }
        let entries = saved.into_iter().map(|(path, library, mut entry)| {
            for field in PATHS {
                if let Some(value) = entry.get_mut(field) {
                    *value = crate::crypto::shown(&path.0).into();
                }
            }
            ((path.0, library.0), Value::Object(entry))
        });
        Ok(entries.collect())
    }
}

impl Cryptography {
    pub(crate) fn for_layer(&self) -> Option<Self> {
        (!self.is_source && self.sidecars.empty()).then(|| Self {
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
        if self.is_source
            || self.kept > MAX_KEPT
            || self.aot_kept > MAX_AOT_KEPT
            || self.cng_kept > MAX_CNG_KEPT
        {
            return None;
        }
        self.node.restore_paths()?;
        self.python.restore_folders()?;
        Some(())
    }

    pub(crate) fn cacheable(&self) -> bool {
        !self.is_source
            && self.policies.is_empty()
            && self.sidecars.empty()
            && !self.is_full
            && !self.unread.has(MORE_AOT_PLACES)
            && !self.unread.has(MORE_CNG_PLACES)
            && self.dotnet.cacheable()
            && self.java.cacheable()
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
            caddy_files: _,
            policies,
            packages,
            java,
            runtimes,
            java_sets_groups,
            java_options_set_groups,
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
            // These are only read in a checkout.
            dart: _,
            swift: _,
            dotnet,
            sidecars,
            shared,
            kernel_sources,
            unread,
            notes,
            kept,
            aot_kept,
            cng_kept,
            is_full,
        } = other;
        if is_source
            || !policies.is_empty()
            || !sidecars.empty()
            || !self.sidecars.empty()
            || self.is_full
            || is_full
            || self.is_source
            || self.names_all != names_all
            || self.packages != packages
            || self.unread_paths.is_some() != unread_paths.is_some()
            || self.kept.checked_add(kept)? > MAX_KEPT
            || self.aot_kept.checked_add(aot_kept)? > MAX_AOT_KEPT
            || self.cng_kept.checked_add(cng_kept)? > MAX_CNG_KEPT
            || self.unread.has(MORE_AOT_PLACES)
            || unread.has(MORE_AOT_PLACES)
            || self.unread.has(MORE_CNG_PLACES)
            || unread.has(MORE_CNG_PLACES)
            || self.certificates.len() + certificates.len() > MAX_CERTIFICATES
            || self.keys.len() + keys.len() > MAX_KEYS
            || self.unread.free + unread.free >= MAX_REASONS
            || self.unread.has(OTHER_REASONS)
            || unread.has(OTHER_REASONS)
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
        duplicate += self.native.absorb(native)?;
        self.node.absorb(node)?;
        self.python.absorb(python)?;
        self.rust.absorb(rust);
        duplicate += self.go.absorb(go)?;
        self.dotnet.absorb(dotnet)?;
        self.shared.absorb(shared);
        self.libraries.absorb(libraries)?;
        let mut aot_duplicate = 0;
        let mut cng_duplicate = 0;
        for (algorithm, found) in findings {
            let (same, aot_same, cng_same) =
                self.findings.entry(algorithm).or_default().absorb(found)?;
            duplicate += same;
            aot_duplicate += aot_same;
            cng_duplicate += cng_same;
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
        self.java_sets_groups |= java_sets_groups;
        self.java_options_set_groups |= java_options_set_groups;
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
        for path in kernel_sources {
            if self.kernel_sources.contains(&path) {
                duplicate += path.len() + size_of::<String>();
            } else {
                self.kernel_sources.insert(path);
            }
        }
        self.assemblies.extend(assemblies);
        reasons(&mut self.unread, unread);
        reasons(&mut self.notes, notes);
        self.read += read;
        self.kept += kept.checked_sub(duplicate)?;
        self.aot_kept += aot_kept.checked_sub(aot_duplicate)?;
        self.cng_kept += cng_kept.checked_sub(cng_duplicate)?;
        Some(())
    }
}

pub(super) fn first<K: Ord, V>(into: &mut BTreeMap<K, V>, other: BTreeMap<K, V>) {
    for (key, value) in other {
        into.entry(key).or_insert(value);
    }
}

fn reasons(into: &mut Reasons, other: Reasons) {
    for (
        key,
        Reason {
            count,
            first,
            fixed,
        },
    ) in other.entries
    {
        into.add(key, fixed, count, || first);
    }
}

impl Places {
    pub(super) fn absorb(&mut self, other: Self) -> Option<usize> {
        if self.all.len() + other.all.len() >= MAX_SEEN {
            return None;
        }
        Some(self.join(other))
    }

    pub(super) fn join(&mut self, other: Self) -> usize {
        let Self { all, checks } = other;
        self.checks = self.checks.max(checks);
        let mut duplicate = 0;
        for (place, facts) in all {
            if let Some(known) = self.all.get_mut(&place) {
                duplicate += Self::size(&place.0, place.1.work());
                known.merge(facts);
            } else {
                self.all.insert(place, facts);
            }
        }
        duplicate
    }
}

impl Finding {
    fn absorb(&mut self, other: Self) -> Option<(usize, usize, usize)> {
        let Self {
            functions,
            paddings,
            groups,
            key_exchange_defaults,
            set_groups,
            suites,
            versions,
            protocols,
            is_used_elsewhere,
            places,
            aot_places,
            cng_places,
        } = other;
        if self.key_exchange_defaults.len() + key_exchange_defaults.len()
            >= super::knowledge::key_exchange::MOST
        {
            return None;
        }
        first(&mut self.key_exchange_defaults, key_exchange_defaults);
        let duplicate = self.places.absorb(places)?;
        let aot_duplicate = self.aot_places.absorb(aot_places)?;
        let cng_duplicate = self.cng_places.absorb(cng_places)?;
        self.functions.extend(functions);
        self.paddings.extend(paddings);
        self.groups.extend(groups);
        self.set_groups.extend(set_groups);
        self.suites.extend(suites);
        self.versions.extend(versions);
        self.protocols.extend(protocols);
        self.is_used_elsewhere |= is_used_elsewhere;
        Some((duplicate, aot_duplicate, cng_duplicate))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{algorithms::named, Evidence, Occurrence};
    use serde_json::json;

    #[test]
    fn layer_use_survives_roundtrip_and_legacy_place_has_no_use() {
        let mut artifact = Cryptography::new([]);
        let mut layer = artifact.for_layer().unwrap();
        let sha1 = named("SHA-1").unwrap();
        layer.found(
            sha1,
            Some("sign"),
            Occurrence {
                evidence: Evidence::OwnCall,
                location: "layer!/Signature.class".to_owned(),
                line: Some(2),
                symbol: "Signature.getInstance".to_owned(),
                caller: None,
                source: None,
            },
        );
        let mut kept = crate::wire::within("layer", || serde_json::to_value(&layer)).unwrap();
        let decode = |value| {
            crate::wire::within("image.tar!/layer", || {
                serde_json::from_value::<Cryptography>(value).unwrap()
            })
        };
        artifact.absorb(decode(kept.clone())).unwrap();
        let finding = artifact.findings[&sha1].render(sha1, 20);
        assert_eq!(
            finding["occurrences"][0]["uses"],
            json!(["signature", "sign"])
        );
        assert_eq!(
            finding["occurrences"][0]["location"],
            "image.tar!/layer!/Signature.class"
        );

        // Old layer entries saved only Checks as the value for an occurrence.
        kept["findings"][0][1]["places"]["all"][0][1] = json!("Unseen");
        let mut old = Cryptography::new([]);
        old.absorb(decode(kept)).unwrap();
        let finding = old.findings[&sha1].render(sha1, 20);
        assert_eq!(finding["functions"], json!(["sign"]));
        assert!(finding["occurrences"][0]["uses"].is_null());
    }
}
