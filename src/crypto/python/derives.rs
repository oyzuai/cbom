//! Key derivations that a program does itself, with a hash of a library. What its
//! functions and classes are called says which, as in Java. Each is told once, by the
//! outermost that has its name.

use super::{module::Module, Names};
use crate::{
    crypto::{algorithms::Algorithm, derivations},
    Budget,
};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// A function, class or file: its module, and its place in there.
type Place = (u32, u32);

/// How many calls from one function to another are kept.
const MAX_CALLS: usize = 1 << 20;
/// How much is looked at to follow them.
const MAX_WORK: usize = 64 << 20;
/// A helper of a helper is followed, and not what a whole program does.
const MAX_HELPERS: u32 = 3;

#[derive(Default)]
struct Uses {
    has_hash: bool,
    has_mac: bool,
    /// The derivations that it leaves to a library.
    given: BTreeSet<&'static str>,
}

#[derive(Default)]
pub(super) struct Derives {
    uses: HashMap<Place, Uses>,
    calls: Vec<(Place, Place)>,
    /// Modules with calls that were not kept.
    cut: BTreeSet<u32>,
}

/// What a function, class or file is found to do, with all it is made of.
struct Reached {
    uses: Uses,
    is_whole: bool,
}

struct Search<'a> {
    derives: &'a Derives,
    /// What is within each.
    within: BTreeMap<Place, Vec<Place>>,
    /// What each is named after, with what is around it.
    named: HashMap<Place, BTreeSet<&'static str>>,
    budget: Budget,
}

impl Derives {
    /// It asks a library for this.
    pub(super) fn uses(&mut self, place: Place, algorithm: &Algorithm) {
        let is_mac = algorithm.primitive == Some("mac");
        let is_hash = is_mac || algorithm.primitive == Some("hash");
        let is_given = algorithm.primitive == Some("kdf");
        if !is_hash && !is_given {
            return;
        }
        let uses = self.uses.entry(place).or_default();
        uses.has_mac |= is_mac;
        uses.has_hash |= is_hash;
        if is_given {
            uses.given.insert(algorithm.name);
        }
    }

    pub(super) fn calls(&mut self, from: Place, to: Place) {
        if from == to || self.calls.last() == Some(&(from, to)) {
            return;
        }
        match self.calls.len() < MAX_CALLS {
            true => self.calls.push((from, to)),
            false => _ = self.cut.insert(from.0),
        }
    }

    /// Those that derive a key and how, and the modules where not everything was
    /// looked at.
    pub(super) fn found(
        mut self,
        modules: &[Module],
        names: &Names,
    ) -> (Vec<(Place, &'static str)>, BTreeSet<u32>) {
        self.calls.sort_unstable();
        self.calls.dedup();
        let mut cut = std::mem::take(&mut self.cut);
        let mut search = Search {
            derives: &self,
            within: BTreeMap::new(),
            named: HashMap::new(),
            budget: Budget::of(MAX_WORK),
        };
        let mut starts = Vec::new();
        for (number, module) in modules.iter().enumerate() {
            let number = number as u32;
            for (scope, one) in module.scopes.iter().enumerate().skip(1) {
                let (place, around) = ((number, scope as u32), (number, one.around));
                search.within.entry(around).or_default().push(place);
                let outer = search.named.get(&around).cloned().unwrap_or_default();
                let mut all = outer.clone();
                all.extend(derivations::named(names.text(one.name)));
                for name in all.difference(&outer) {
                    starts.push((place, *name));
                }
                if !all.is_empty() {
                    search.named.insert(place, all);
                }
            }
        }
        // `extract` and `expand` beside each other.
        for (around, inner) in &search.within {
            let name =
                |place: &Place| names.text(modules[place.0 as usize].scopes[place.1 as usize].name);
            let Some(steps) = derivations::of_steps(inner.iter().map(name)) else {
                continue;
            };
            if search
                .named
                .get(around)
                .is_some_and(|all| all.contains(steps))
            {
                continue;
            }
            let expand = inner
                .iter()
                .find(|place| name(place).eq_ignore_ascii_case("expand"));
            let place = match around.1 {
                0 => expand.unwrap_or(around),
                _ => around,
            };
            let reached = search.reached(*place, steps);
            if reached.uses.has_mac && !reached.uses.given.contains(steps) {
                starts.push((*place, steps));
            } else if !reached.is_whole {
                cut.insert(place.0);
            }
        }
        starts.sort_unstable();
        starts.dedup();
        starts.retain(|(place, name)| {
            let Reached { uses, is_whole } = search.reached(*place, name);
            if !is_whole {
                cut.insert(place.0);
            }
            // The hash of scrypt is in the PBKDF2 that it starts and ends with.
            let has_hash = uses.has_hash || *name == "scrypt" && uses.given.contains("PBKDF2");
            has_hash && !uses.given.contains(name)
        });
        (starts, cut)
    }
}

impl Search<'_> {
    /// What this does to derive a key so, by itself and with its helpers. Where one of
    /// those is named after it too, that one does it.
    fn reached(&self, start: Place, name: &'static str) -> Reached {
        let mut out = Reached {
            uses: Uses::default(),
            is_whole: true,
        };
        let mut seen = HashSet::from([start]);
        let mut all = vec![start];
        for step in 0..=MAX_HELPERS {
            let mut at = 0;
            while let Some(place) = all.get(at).copied() {
                at += 1;
                let within = self.within.get(&place).map_or(&[][..], |within| within);
                if self.budget.spend(1 + within.len()).is_none() {
                    out.is_whole = false;
                    return out;
                }
                all.extend(within.iter().filter(|inner| seen.insert(**inner)));
                if let Some(uses) = self.derives.uses.get(&place) {
                    out.uses.has_hash |= uses.has_hash;
                    out.uses.has_mac |= uses.has_mac;
                    out.uses.given.extend(&uses.given);
                }
            }
            if step == MAX_HELPERS {
                break;
            }
            let mut next = Vec::new();
            for place in all {
                let calls = &self.derives.calls;
                let first = calls.partition_point(|(from, _)| *from < place);
                for (_, to) in calls[first..].iter().take_while(|(from, _)| *from == place) {
                    if self.budget.spend(1).is_none() {
                        out.is_whole = false;
                        return out;
                    }
                    if !seen.insert(*to) {
                        continue;
                    }
                    match self.named.get(to).is_some_and(|named| named.contains(name)) {
                        true => _ = out.uses.given.insert(name),
                        false => next.push(*to),
                    }
                }
            }
            all = next;
        }
        out
    }
}
