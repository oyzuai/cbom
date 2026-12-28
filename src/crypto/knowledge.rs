//! Reads what is known about a library from the files in `knowledge/`.

use serde_json::Value;
use std::sync::LazyLock;

pub(super) mod key_exchange;

/// The key exchanges that TLS offers when nobody chooses, and each with the releases
/// that do: from which one, up to which other one that doesn't.
pub(super) struct Offers<V>(Vec<Offer<V>>);

struct Offer<V> {
    group: &'static str,
    within: Vec<(V, Option<V>)>,
}

impl<V: PartialOrd> Offers<V> {
    pub fn of(knowledge: &'static Value, version: fn(&str) -> Option<V>) -> Self {
        let version = |value| version(text(value)).expect("this is a version");
        let offers = list(&knowledge["offers"]).map(|offer| Offer {
            group: text(&offer["group"]),
            within: list(&offer["in"])
                .map(|span| {
                    let end = &span[1];
                    (version(&span[0]), (!end.is_null()).then(|| version(end)))
                })
                .collect(),
        });
        Self(offers.collect())
    }

    /// None for a release that nobody measured.
    pub fn groups(&self, version: &V) -> Vec<&'static str> {
        let is_in = |(from, until): &(V, Option<V>)| {
            version >= from && until.as_ref().is_none_or(|until| version < until)
        };
        let offers = self.0.iter();
        offers
            .filter(|offer| offer.within.iter().any(is_in))
            .map(|offer| offer.group)
            .collect()
    }
}

/// The newest release of each line that the watch checked, by library.
static CHECKED: LazyLock<Value> =
    LazyLock::new(|| parsed(include_str!("../../knowledge/checked.json")));

pub(super) fn parsed(text: &str) -> Value {
    serde_json::from_str(text).expect("the tests read it")
}

/// None for a library of which every release has something open.
pub(super) fn checked(library: &str) -> impl Iterator<Item = &'static str> {
    let known = CHECKED[library].as_array();
    known.into_iter().flatten().map(text)
}

pub(super) fn list(value: &'static Value) -> impl Iterator<Item = &'static Value> {
    value.as_array().expect("this is a list").iter()
}

pub(super) fn text(value: &'static Value) -> &'static str {
    value.as_str().expect("this is text")
}
