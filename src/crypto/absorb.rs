//! Put together detector states before running any artifact-wide analysis.

use super::{
    material::{Key, KeyId, MAX_KEYS},
    Cryptography, Finding, Places, Reasons, MAX_CERTIFICATES, MAX_KEPT, MAX_REASONS, MAX_SEEN,
};
use crate::wire::{Label, Path, Relative};
use serde::{Deserialize, Deserializer, Serializer};
use std::collections::BTreeMap;

type Keys = BTreeMap<(&'static str, KeyId), Key>;
type Needed = BTreeMap<(String, &'static str), String>;
type SavedKeys = Vec<((Label, KeyId), Key)>;
type SavedNeeded = Vec<((String, Label), Path)>;
type SavedReasons = Vec<(String, (usize, Path))>;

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
        serializer.collect_seq(
            reasons
                .iter()
                .map(|(reason, (count, path))| (reason, (*count, Relative(path)))),
        )
    }

    pub(in crate::crypto) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Reasons, D::Error> {
        Ok(SavedReasons::deserialize(deserializer)?
            .into_iter()
            .map(|(reason, (count, path))| (reason, (count, path.0)))
            .collect())
    }
}

impl Cryptography {
    pub(crate) fn for_layer(&self) -> Option<Self> {
        (!self.is_source).then(|| Self {
            packages: self.packages.clone(),
            names_all: self.names_all,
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
        !self.is_source && self.dotnet.cacheable() && self.java.cacheable()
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
            go,
            dotnet,
            shared,
            unread,
            notes,
            kept,
        } = other;
        if is_source
            || self.is_source
            || self.names_all != names_all
            || self.packages != packages
            || self.kept.checked_add(kept)? > MAX_KEPT
            || self.certificates.len() + certificates.len() > MAX_CERTIFICATES
            || self.keys.len() + keys.len() > MAX_KEYS
            || self.unread.len() + unread.len() >= MAX_REASONS
            || self.notes.len() + notes.len() >= MAX_REASONS
            || self.runtimes.len() + runtimes.len() >= super::java::runtime::MOST
            || self.nodes.len() + nodes.len() >= super::node::runtime::MOST
        {
            return None;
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
    for (reason, (count, first)) in other {
        into.entry(reason).or_insert((0, first)).0 += count;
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
        for (place, facts) in all {
            if let Some(known) = self.all.get_mut(&place) {
                duplicate += Self::size(&place.0, &place.1);
                known.merge(facts);
            } else {
                self.all.insert(place, facts);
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
