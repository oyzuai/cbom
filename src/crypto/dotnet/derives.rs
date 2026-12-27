//! Key derivations that a type does itself, with a hash of .NET. What it and its methods
//! are called says which, as in Java.

use super::{steps, Assembly, Kind, Step, CRYPTOGRAPHY};
use crate::{crypto::derivations, Budget};
use std::{collections::BTreeSet, rc::Rc};

/// A method or type as people wrote it. The compiler calls what it makes of one
/// `<Derive>d__3`, and a function within a method `<Derive>g__Expand|3_0`.
fn written(name: &str) -> &str {
    let Some((outer, rest)) = name.strip_prefix('<').and_then(|name| name.split_once('>')) else {
        return name;
    };
    let inner = rest.strip_prefix("g__");
    inner.map_or(outer, |inner| inner.split('|').next().unwrap_or(inner))
}

/// What a type calls of .NET's cryptography, as far as it matters here.
#[derive(Default)]
pub(super) struct Uses {
    has_hash: bool,
    has_mac: bool,
    /// The derivations that it leaves to .NET.
    given: BTreeSet<&'static str>,
}

impl Uses {
    /// A method of a type of `System.Security.Cryptography` is called.
    pub(super) fn member(&mut self, kind: &str, name: &str) {
        let is_mac = kind.starts_with("HMAC")
            || matches!(
                (kind, name),
                ("KeyedHashAlgorithm", _) | ("IncrementalHash", "CreateHMAC")
            );
        let is_hash = ["SHA", "MD5", "RIPEMD160"]
            .iter()
            .any(|start| kind.starts_with(start))
            || matches!(kind, "HashAlgorithm" | "IncrementalHash");
        self.has_mac |= is_mac;
        self.has_hash |= is_hash || is_mac;
        self.given.extend(match kind {
            "HKDF" => Some("HKDF"),
            "Rfc2898DeriveBytes" => Some("PBKDF2"),
            "PasswordDeriveBytes" => Some("PBKDF1"),
            "SP800108HmacCounterKdf" => Some("SP800-108"),
            _ => None,
        });
    }

    pub(super) fn has_hash(&self) -> bool {
        self.has_hash
    }

    /// The derivations that a type with these names does.
    pub(super) fn derives<'a>(
        &self,
        symbol: &'a str,
        methods: impl Iterator<Item = &'a str> + Clone,
    ) -> BTreeSet<&'static str> {
        let mut out = BTreeSet::new();
        if self.has_hash {
            let methods = methods.map(written);
            let steps = derivations::of_steps(methods.clone());
            out.extend(steps.filter(|_| self.has_mac));
            // `Hkdf+Step` is a part of `Hkdf`, and `Crypto.Hkdf.Tool` isn't.
            let mut types = symbol.split('+');
            let first = types.next().map(|first| first.rsplit('.').next());
            let types = first.flatten().into_iter().chain(types).map(written);
            out.extend(types.chain(methods).flat_map(derivations::named));
        }
        out.retain(|name| !self.given.contains(name));
        out
    }
}

/// The types that derive a key, and how. `None` if it is too much.
pub(super) fn of_assembly(
    assembly: &Assembly,
    budget: &Budget,
) -> Option<Vec<(Rc<Kind>, &'static str)>> {
    let mut found = Vec::new();
    let of_kinds = assembly
        .methods
        .chunk_by(|one, other| Rc::ptr_eq(&one.kind, &other.kind));
    for methods in of_kinds {
        let mut uses = Uses::default();
        for method in methods {
            budget.spend(8 + 4 * method.code.len())?;
            for step in steps(method.code) {
                let Step::Member(token) = step else { continue };
                let member = assembly.members.get(&token);
                if let Some(member) = member.filter(|member| member.namespace == CRYPTOGRAPHY) {
                    uses.member(&member.kind, &member.name);
                }
            }
        }
        if !uses.has_hash() {
            continue;
        }
        let kind = &methods[0].kind;
        budget.spend(kind.symbol.len())?;
        let names = methods.iter().filter(|method| !method.code.is_empty());
        let names = names.map(|method| &*method.name);
        for name in uses.derives(&kind.symbol, names) {
            found.push((kind.clone(), name));
        }
    }
    Some(found)
}
