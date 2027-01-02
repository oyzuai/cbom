//! The cryptography in built files: which algorithms their code asks for, which
//! certificates and keys lie among them, and which settings name any. It never
//! judges them.
//!
//! A finding of the kind `algorithm` or `protocol` is `{kind, name, primitive,
//! family, parameter, mode, paddings, functions, groups, groups_from, suites,
//! versions, part_of, seen,
//! occurrences: [{evidence, location, line, symbol, caller, source, password_stretching}]}`. A `certificate` has
//! `{kind, name, subject, issuer, serial, not_before, not_after, fingerprint,
//! algorithms, seen, occurrences}` and a `key` has `{kind, name, type,
//! algorithm, encrypted, public_fingerprint, key_place, seen, occurrences}`.
//! Key fingerprints identify the public SubjectPublicKeyInfo.

mod absorb;
mod address;
mod algorithms;
pub(crate) use algorithms::security_levels;
pub(crate) use algorithms::{rule_catalog, rule_curve, Algorithm as RuleAlgorithm};
mod android;
mod beam;
mod checks;
mod checksums;
mod containers;
mod dart;
mod derivations;
mod dns;
mod dotnet;
pub use dotnet::sidecar::Symbols;
pub(crate) use dotnet::{TLS_PROTOCOL_CALL, TLS_PROTOCOL_VALUE};
mod go;
mod java;
mod knowledge;
mod libraries;
mod library_meanings;
mod licence;
mod marks;
mod material;
mod mobile;
pub(crate) use material::base64;
mod julia;
mod linux_kernel;
mod native;
mod node;
mod plist;
mod python;
mod release;
mod rust;
mod scripts;
mod settings;
mod solidity;
mod zig;

use crate::{bundle, shortened, walk::LEADS_OUT, Detector, File, Look, Outcome, State, SPENT};
pub(crate) use address::ADDRESS;
use algorithms::Algorithm;
use checks::Checks;
pub(crate) use material::chrome as chrome_p256;
use serde_json::{json, Value};
use std::borrow::Cow;
use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};

/// How many places of one finding are named. `seen` counts them all.
pub(crate) const MAX_OCCURRENCES: usize = 20;
/// How many places are told apart, so that a hostile file can't fill memory.
const MAX_SEEN: usize = 100_000;
const MAX_CERTIFICATES: usize = 5_000;
/// How many reasons for not reading something are told apart. They can have
/// texts of the artifact in them.
const MAX_REASONS: usize = 1_000;
/// All texts of the artifact that are kept, in bytes.
const MAX_KEPT: usize = 256 << 20;
const MAX_AOT_KEPT: usize = 8 << 20;
const MAX_CNG_KEPT: usize = 8 << 20;

#[derive(Clone, Copy)]
enum NativeExtra {
    Aot,
    Cng,
}
/// The longest name of a function, class or certificate that is kept whole.
const MAX_NAME: usize = 1 << 10;

/// The name of a function, class or file, to be kept with a place. Shortened
/// before it is copied, since a program can use one long name everywhere.
pub(crate) fn name(text: &str) -> String {
    shortened(text, MAX_NAME).into_owned()
}

/// A text with `\n` for each `\r` that stands alone, which ends a line too in some
/// languages. What is behind it isn't a part of a comment any more. Nothing moves.
fn ended(bytes: &[u8]) -> std::borrow::Cow<'_, [u8]> {
    let is_alone = |at: usize| bytes[at] == b'\r' && bytes.get(at + 1) != Some(&b'\n');
    if !(0..bytes.len()).any(is_alone) {
        return bytes.into();
    }
    let ended = |(at, byte): (usize, &u8)| if is_alone(at) { b'\n' } else { *byte };
    bytes.iter().enumerate().map(ended).collect()
}

/// The same for an answer that is read in a terminal.
fn shown(text: &str) -> String {
    let text = name(text);
    // Nearly all of them are, and this is asked for each use.
    match text.bytes().all(|byte| matches!(byte, b' '..=b'~')) {
        true => text,
        false => name(&crate::printable(&text)),
    }
}

/// A reader decides which declaration a candidate reaches before looking up
/// its choice. Only a relevant call with missing proof costs coverage.
#[must_use]
enum SourceCall<T> {
    /// The reader supplies the selected value and retains the use site.
    Resolved(T),
    Unrelated,
    Unresolved(&'static str),
}

/// How sure a finding is that the program uses the algorithm.
#[derive(
    Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, serde::Serialize, serde::Deserialize,
)]
enum Evidence {
    /// The project's own code asks for it.
    OwnCall,
    /// Code of a dependency inside the artifact asks for it.
    DependencyCall,
    /// The source has it, whether or not it is in what ships.
    Source,
    /// A setting asks for it, whatever program reads that.
    Config,
    /// The linker kept it, which it does only for code that can be reached.
    Linked,
    /// A certificate or key uses it.
    Certificate,
    /// It is there, and nothing shows that it is used.
    LibraryName,
}

impl Evidence {
    fn word(self) -> &'static str {
        match self {
            Self::OwnCall => "own-call",
            Self::DependencyCall => "dependency-call",
            Self::Source => "source",
            Self::Config => "config",
            Self::Linked => "linked",
            Self::Certificate => "certificate",
            Self::LibraryName => "library-name",
        }
    }
}

/// One place an algorithm was seen.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug, serde::Serialize, serde::Deserialize)]
struct Occurrence {
    evidence: Evidence,
    #[serde(with = "crate::wire::path")]
    location: String,
    /// In the source, where the artifact says it.
    line: Option<u32>,
    /// The function, class or certificate that was named.
    symbol: String,
    /// The code that asks for it, where that can be told.
    caller: Option<String>,
    /// The file and line of the source, where the location is a whole program.
    source: Option<String>,
}

impl Occurrence {
    fn limit_text(&mut self) {
        self.symbol = shown(&self.symbol);
        self.caller = self.caller.as_deref().map(shown);
        self.source = self.source.as_deref().map(shown);
    }

    /// What it takes in memory.
    fn size(&self) -> usize {
        let more = [&self.caller, &self.source].into_iter().flatten();
        let texts = self.symbol.len() + more.map(String::len).sum::<usize>();
        size_of::<Self>() + self.location.len() + texts
    }
}

/// Work parameters have fixed names and carry only numbers or their provenance.
#[derive(
    Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, serde::Serialize, serde::Deserialize,
)]
enum WorkValue {
    Number(u64),
    AtRuntime,
    Default,
    DocumentedDefault(
        u64,
        #[serde(deserialize_with = "crate::wire::static_label")] crate::wire::Static,
    ),
    Scheme(#[serde(deserialize_with = "crate::wire::static_label")] crate::wire::Static),
}

impl WorkValue {
    fn number(value: Option<i64>) -> Self {
        value
            .and_then(|value| u64::try_from(value).ok())
            .map_or(Self::AtRuntime, Self::Number)
    }

    fn render(self) -> Value {
        match self {
            Self::Number(number) => json!(number),
            Self::AtRuntime => json!("chosen when it runs"),
            Self::Default => json!("default applies"),
            Self::Scheme(scheme) => json!(scheme),
            Self::DocumentedDefault(number, manual) => json!({"default": number, "source": manual}),
        }
    }
}

type WorkParameters = Box<[(&'static str, WorkValue)]>;
// Keep declarations in the key so that two calls on the same line can disagree.
// The untagged work array remains readable from earlier saved layers.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug, serde::Serialize, serde::Deserialize)]
#[serde(untagged)]
enum CallParameters {
    Work(#[serde(deserialize_with = "work")] WorkParameters),
    Hash { usedforsecurity: bool },
}

impl CallParameters {
    fn work(&self) -> &[(&'static str, WorkValue)] {
        match self {
            Self::Work(values) => values,
            Self::Hash { .. } => &[],
        }
    }

    fn declared_non_security(&self) -> bool {
        matches!(
            self,
            Self::Hash {
                usedforsecurity: false
            }
        )
    }
}

type PlaceKey = (Occurrence, CallParameters);

/// The use of an algorithm at this place. A digest with no known destination
/// does not tell whether those bytes are later used as a signature.
pub(crate) const USES: &[&str] = &[
    "signature",
    "key-exchange",
    "hash",
    "cipher",
    "password",
    "sign",
    "verify",
    "encrypt",
    "decrypt",
    "hybrid-component",
    "standalone-key-exchange",
    "tls-classical-groups",
    "tls-other-groups",
    "tls-groups-complete",
    "ssh-kex-shadowed",
    "ssh-kex-unresolved",
    "tls-offer",
];

pub(crate) fn use_bit(word: &str) -> u32 {
    match word {
        "signature" => 1,
        "key-exchange" | "keyagree" | "encapsulate" | "decapsulate" => 2,
        "hash" | "digest" => 4,
        "cipher" | "wrap" | "unwrap" => 8,
        "password" => 16,
        "sign" => 1 << 5,
        "verify" => 1 << 6,
        "encrypt" => 1 << 7,
        "decrypt" => 1 << 8,
        "hybrid-component" => 1 << 9,
        "standalone-key-exchange" => 1 << 10,
        "tls-classical-groups" => 1 << 11,
        "tls-other-groups" => 1 << 12,
        "tls-offer" => 1 << 13,
        "tls-groups-complete" => 1 << 14,
        "ssh-kex-shadowed" => 1 << 15,
        "ssh-kex-unresolved" => 1 << 16,
        _ => 0,
    }
}

pub(crate) fn use_bits(word: &str) -> u32 {
    use_bit(word)
        | use_bit(match word {
            "sign" | "verify" => "signature",
            "encrypt" | "decrypt" => "cipher",
            "hybrid-component" | "standalone-key-exchange" | "tls-offer" => "key-exchange",
            _ => word,
        })
}

pub(crate) const TLS_VERSIONS: &[&str] = &[
    "SSL 2.0", "SSL 3.0", "TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3", "DTLS 1.0", "DTLS 1.2",
    "DTLS 1.3",
];

pub(crate) fn tls_version(word: &str) -> Option<u8> {
    let word = match word {
        "1.0" => "TLS 1.0",
        "1.1" => "TLS 1.1",
        "1.2" => "TLS 1.2",
        "1.3" => "TLS 1.3",
        _ => word,
    };
    TLS_VERSIONS
        .iter()
        .position(|known| *known == word)
        .map(|index| index as u8)
}

/// The versions stated by one call or setting, before runtime defaults apply.
#[derive(
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Debug,
    serde::Serialize,
    serde::Deserialize,
)]
pub(crate) enum TlsVersions {
    #[default]
    Unseen,
    List(u16),
    Named(u16),
    Open(u16),
    Restricted {
        named: u16,
        #[serde(default)]
        inferred: u16,
        excluded: u16,
    },
    Bounds {
        min: Option<u8>,
        max: Option<u8>,
        #[serde(default)]
        named: u16,
    },
    Conflict,
}

impl TlsVersions {
    fn open(self) -> Self {
        Self::Open(self.explicit())
    }

    fn explicit(self) -> u16 {
        match self {
            Self::List(bits) | Self::Named(bits) | Self::Open(bits) => bits,
            Self::Restricted { named, .. } => named,
            Self::Bounds { min, max, named } => min
                .into_iter()
                .chain(max)
                .filter(|version| usize::from(*version) < TLS_VERSIONS.len())
                .fold(named, |bits, version| bits | (1 << version)),
            _ => 0,
        }
    }

    fn allowed(self) -> u16 {
        (0..TLS_VERSIONS.len() as u8)
            .filter(|&version| self.answer(version) == Some(true))
            .fold(0, |bits, version| bits | (1 << version))
    }

    pub(crate) fn adds_allowance(self, seen: &mut u16) -> bool {
        let allowed = self.allowed();
        let adds = allowed & !*seen != 0;
        *seen |= allowed;
        adds
    }

    fn named(versions: impl IntoIterator<Item = &'static str>) -> Self {
        let bits = versions
            .into_iter()
            .filter_map(tls_version)
            .fold(0, |bits, version| bits | (1 << version));
        if bits == 0 {
            Self::Unseen
        } else {
            Self::Named(bits)
        }
    }

    fn list(versions: impl IntoIterator<Item = &'static str>) -> Self {
        let mut bits = 0;
        for word in versions {
            let Some(version) = tls_version(word) else {
                return Self::Unseen;
            };
            bits |= 1 << version;
        }
        if bits == 0 {
            Self::Unseen
        } else {
            Self::List(bits)
        }
    }

    fn bound(version: &'static str, minimum: bool) -> Self {
        let version = tls_version(version);
        if minimum {
            Self::bounds(version, None)
        } else {
            Self::bounds(None, version)
        }
    }

    pub(crate) fn bounds(min: Option<u8>, max: Option<u8>) -> Self {
        let bounds = Self::Bounds { min, max, named: 0 };
        if matches!((min, max), (Some(min), Some(max)) if min > max || (min < 6) != (max < 6)) {
            bounds.open()
        } else {
            bounds
        }
    }

    fn with_exclusions(self, excluded: u16) -> Self {
        if excluded == 0 {
            self
        } else {
            self.restrict(0, excluded)
        }
    }

    fn exclusions(self) -> u16 {
        (0..TLS_VERSIONS.len() as u8)
            .filter(|&version| self.answer(version) == Some(false))
            .fold(0, |bits, version| bits | (1 << version))
    }

    fn restrict(self, enabled: u16, excluded: u16) -> Self {
        let excluded = self.exclusions() | excluded;
        let named = (self.explicit() | enabled) & !excluded;
        // A merged setting keeps only explicit allowances.
        let inferred = self.allowed() & !(excluded | named);
        if excluded | inferred == 0 {
            Self::Open(named)
        } else {
            Self::Restricted {
                named,
                inferred,
                excluded,
            }
        }
    }

    pub(crate) fn merge(self, other: Self) -> Self {
        // Different settings at one occurrence retain their explicit allowances.
        match (self, other) {
            (Self::Unseen, facts) | (facts, Self::Unseen) => facts,
            (first, second) if first == second => first,
            (Self::Named(a), Self::Named(b)) => Self::Named(a | b),
            (first, second) => Self::Open(first.explicit() | second.explicit()),
        }
    }

    pub(crate) fn answer(self, wanted: u8) -> Option<bool> {
        let same_protocol = |other: u8| (wanted < 6) == (other < 6);
        match self {
            Self::List(bits) if bits < (1 << TLS_VERSIONS.len()) => Some(bits & (1 << wanted) != 0),
            Self::Named(bits) | Self::Open(bits) if bits & (1 << wanted) != 0 => Some(true),
            Self::Restricted { excluded, .. } if excluded & (1 << wanted) != 0 => Some(false),
            Self::Restricted {
                named, inferred, ..
            } if (named | inferred) & (1 << wanted) != 0 => Some(true),
            Self::Bounds { named, .. } if named & (1 << wanted) != 0 => Some(true),
            Self::Bounds { min, max, .. }
                if min
                    .into_iter()
                    .chain(max)
                    .all(|v| usize::from(v) < TLS_VERSIONS.len() && same_protocol(v))
                    && !matches!((min, max), (Some(min), Some(max)) if min > max) =>
            {
                if min.is_some_and(|min| wanted < min) || max.is_some_and(|max| wanted > max) {
                    Some(false)
                } else if min == Some(wanted)
                    || max == Some(wanted)
                    || min.is_some() && max.is_some()
                {
                    Some(true)
                } else {
                    None
                }
            }
            _ => None,
        }
    }

    fn render(self) -> Option<Value> {
        let word = |version: u8| TLS_VERSIONS.get(usize::from(version)).copied();
        let names = |bits| {
            TLS_VERSIONS
                .iter()
                .enumerate()
                .filter_map(|(index, name)| (bits & (1_u16 << index) != 0).then_some(name))
                .collect::<Vec<_>>()
        };
        match self {
            Self::List(bits) if bits < (1 << TLS_VERSIONS.len()) => {
                Some(json!({"list": names(bits)}))
            }
            Self::Named(bits) => Some(json!({"named": names(bits)})),
            Self::Open(0) => Some(json!({"open": true})),
            Self::Open(bits) => Some(json!({"open": true, "named": names(bits)})),
            Self::Restricted {
                named,
                inferred,
                excluded,
            } => {
                let mut out = json!({"named": names(named), "excluded": names(excluded)});
                if inferred != 0 {
                    out["allowed"] = json!(names(inferred));
                }
                Some(out)
            }
            Self::Bounds { min, max, named } => {
                let mut out = serde_json::Map::new();
                for (key, version) in [("min", min), ("max", max)] {
                    if let Some(version) = version.and_then(word) {
                        out.insert(key.to_owned(), json!(version));
                    }
                }
                if named != 0 {
                    out.insert("named".to_owned(), json!(names(named)));
                }
                (!out.is_empty()).then_some(Value::Object(out))
            }
            Self::Conflict => Some(json!({"conflict": true})),
            _ => None,
        }
    }
}

/// Bounds for one protocol family.
#[derive(Default)]
struct TlsRange {
    min: Option<TlsVersions>,
    max: Option<TlsVersions>,
    place: Option<Occurrence>,
}

impl TlsRange {
    fn bound(&mut self, minimum: bool) -> &mut Option<TlsVersions> {
        if minimum {
            &mut self.min
        } else {
            &mut self.max
        }
    }

    fn versions(&self) -> TlsVersions {
        match (self.min, self.max) {
            (Some(TlsVersions::Bounds { min, .. }), Some(TlsVersions::Bounds { max, .. })) => {
                TlsVersions::bounds(min, max)
            }
            (Some(min), Some(max)) => {
                TlsVersions::Open(0).with_exclusions(min.exclusions() | max.exclusions())
            }
            (Some(one), None) | (None, Some(one)) => one,
            (None, None) => TlsVersions::Open(0),
        }
    }
}

/// Protocol settings belonging to one configuration section.
#[derive(Default)]
struct TlsBounds {
    ranges: [TlsRange; 2],
    place: Option<Occurrence>,
    group: Option<u32>,
    names: BTreeSet<&'static str>,
    excluded: u16,
    enabled: u16,
    unread: bool,
    included: bool,
}

impl TlsBounds {
    fn add(&mut self, minimum: bool, version: Option<&'static str>, place: Occurrence) {
        let fact = version.map_or(TlsVersions::Open(0), |word| {
            TlsVersions::bound(word, minimum)
        });
        let family = version.map(|word| usize::from(word.starts_with("DTLS ")));
        for (index, range) in self.ranges.iter_mut().enumerate() {
            if family.is_some_and(|family| family != index) {
                continue;
            }
            if family.is_some() {
                range.place.get_or_insert_with(|| place.clone());
            }
            *range.bound(minimum) = Some(fact);
        }
        self.place.get_or_insert(place);
    }

    fn clear(&mut self, minimum: bool, place: Occurrence) {
        for range in &mut self.ranges {
            *range.bound(minimum) = None;
        }
        self.place.get_or_insert(place);
    }

    fn versions(&self, range: &TlsRange, mask: u16, incomplete: bool) -> TlsVersions {
        let fact = range.versions();
        let enabled = self.enabled & mask;
        let excluded = self.excluded & mask;
        if self.included {
            TlsVersions::Open(0)
        } else if self.unread {
            let excluded = if incomplete { 0 } else { fact.exclusions() };
            TlsVersions::Open(0).with_exclusions(excluded)
        } else if incomplete {
            TlsVersions::Open(fact.explicit() | enabled)
        } else if enabled == 0 {
            fact.with_exclusions(excluded)
        } else {
            fact.restrict(enabled, excluded)
        }
    }

    fn tell(self, into: &mut Cryptography, incomplete: bool) {
        let Some(place) = &self.place else { return };
        if let [Some(tls), Some(dtls)] = self.ranges.each_ref().map(|range| range.place.as_ref()) {
            let tls_mask = (1 << 6) - 1;
            for (index, (place, mask)) in
                [(tls, tls_mask), (dtls, !tls_mask)].into_iter().enumerate()
            {
                let facts = self.versions(&self.ranges[index], mask, incomplete);
                into.found_versions(place.clone(), facts)
                    .versions
                    .extend(self.names.iter().copied());
            }
        } else {
            let index = usize::from(self.ranges[1].place.is_some());
            let facts = self.versions(&self.ranges[index], u16::MAX, incomplete);
            into.found_versions(place.clone(), facts)
                .versions
                .extend(self.names);
        }
    }
}

#[derive(Clone, Copy, Default, Debug, serde::Serialize, serde::Deserialize)]
struct PlaceFacts {
    checks: Checks,
    uses: u32,
    #[serde(default, skip_serializing_if = "tls_unseen")]
    versions: TlsVersions,
}

fn tls_unseen(versions: &TlsVersions) -> bool {
    *versions == TlsVersions::Unseen
}

impl PlaceFacts {
    fn merge(&mut self, other: Self) {
        self.checks = self.checks.max(other.checks);
        self.uses |= other.uses;
        self.versions = self.versions.merge(other.versions);
    }

    fn for_algorithm(
        mut self,
        algorithm: Algorithm,
        function: Option<&'static str>,
    ) -> (Algorithm, Option<&'static str>, Self) {
        if algorithm.in_signature {
            self.uses |= use_bit("signature");
        }
        let algorithm = algorithm.without_use();
        let function = function.or(algorithm.only_function());
        if !(self.uses & use_bit("signature") != 0 && function == Some("digest")) {
            self.uses |= function.map_or(0, use_bits);
        }
        if algorithm.primitive == Some("key-agree") && function == Some("keyderive") {
            self.uses |= use_bit("key-exchange");
        }
        (algorithm, function, self)
    }
}

#[derive(serde::Deserialize)]
#[serde(untagged)]
enum SavedFacts {
    Current(PlaceFacts),
    Old(Checks),
}

fn places<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<BTreeMap<PlaceKey, PlaceFacts>, D::Error> {
    let saved: Vec<(PlaceKey, SavedFacts)> = serde::Deserialize::deserialize(deserializer)?;
    Ok(saved
        .into_iter()
        .map(|((place, work), facts)| {
            let facts = match facts {
                SavedFacts::Current(facts) => facts,
                SavedFacts::Old(checks) => PlaceFacts {
                    checks,
                    ..PlaceFacts::default()
                },
            };
            ((place, work), facts)
        })
        .collect())
}

/// Work parameters as they are saved, with names that this program knows.
#[derive(serde::Deserialize)]
#[serde(transparent)]
struct SavedWork(#[serde(deserialize_with = "work")] WorkParameters);

fn work<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<WorkParameters, D::Error> {
    let saved: Vec<(crate::wire::Label, WorkValue)> =
        serde::Deserialize::deserialize(deserializer)?;
    Ok(saved
        .into_iter()
        .map(|(name, value)| (name.0, value))
        .collect())
}

#[derive(Default, Debug, serde::Serialize, serde::Deserialize)]
struct Places {
    #[serde(
        serialize_with = "crate::wire::pairs::serialize",
        deserialize_with = "places"
    )]
    all: BTreeMap<PlaceKey, PlaceFacts>,
    /// The worst of all, also of places that there was no room for.
    checks: Checks,
}

impl Places {
    /// `kept` counts what all places take. `false` if this one is too much.
    fn add(
        &mut self,
        place: Occurrence,
        checks: Checks,
        kept: &mut usize,
        dotnet: &mut dotnet::Files,
    ) -> bool {
        self.add_with_work(
            place,
            CallParameters::Work(Box::default()),
            PlaceFacts {
                checks,
                ..PlaceFacts::default()
            },
            kept,
            Some(dotnet),
        )
    }

    fn size(place: &Occurrence, work: &[(&'static str, WorkValue)]) -> usize {
        place.size() + size_of::<CallParameters>() + size_of::<PlaceFacts>() + size_of_val(work)
    }

    fn add_with_work(
        &mut self,
        mut place: Occurrence,
        work: CallParameters,
        facts: PlaceFacts,
        kept: &mut usize,
        dotnet: Option<&mut dotnet::Files>,
    ) -> bool {
        self.checks = self.checks.max(facts.checks);
        place.limit_text();
        let size = Self::size(&place, work.work());
        let key = (place, work);
        // The first few are what a reader needs most.
        if let Some(known) = self.all.get_mut(&key) {
            known.merge(facts);
            return true;
        }
        let can_add = self.all.len() < MAX_SEEN;
        // Only the general budget includes deferred C# bodies. Native AOT
        // evidence has a separate allowance and cannot reclaim those bytes.
        if let Some(dotnet) = dotnet.filter(|_| can_add) {
            dotnet.make_room(kept, size);
        }
        let fits = can_add && *kept + size <= MAX_KEPT || self.all.len() < 2;
        if fits {
            self.all.insert(key, facts);
            *kept += size;
        }
        fits
    }

    /// The first few, and among them those that show most of the checks.
    fn named(&self, count: usize) -> Vec<(&PlaceKey, PlaceFacts)> {
        let mut named: Vec<_> = self.all.iter().map(|(place, how)| (place, *how)).collect();
        if named.len() > count {
            named.sort_by_key(|(_, facts)| {
                std::cmp::Reverse((facts.checks, facts.uses & use_bit("signature") != 0))
            });
            let mut seen = 0;
            let mut firsts = Vec::new();
            named.retain(|entry| {
                if entry.1.versions.adds_allowance(&mut seen) {
                    firsts.push(*entry);
                    false
                } else {
                    true
                }
            });
            firsts.extend(named.into_iter().take(count.saturating_sub(firsts.len())));
            firsts.truncate(count);
            named = firsts;
            named.sort_by_key(|(place, _)| *place);
        }
        named
    }

    fn render(&self, out: &mut Value, named: usize) {
        self.render_with(out, named, None);
    }

    fn render_with(&self, out: &mut Value, named: usize, extra: Option<&Self>) {
        let additional = extra
            .into_iter()
            .flat_map(|places| places.all.iter())
            .filter(|(key, _)| !self.all.contains_key(*key));
        let seen = self.all.len() + additional.clone().count();
        out["seen"] = json!(seen);
        let has_group_use = out["functions"].is_array();
        if let Some(word) = self.checks.word().filter(|word| *word != "on") {
            out["certificate_check"] = json!(word);
        }
        let mut selected = self.named(named);
        let room = named.saturating_sub(selected.len());
        selected.extend(
            additional
                .clone()
                .take(room)
                .map(|(key, facts)| (key, *facts)),
        );
        if selected.len() < seen && matches!(out["kind"].as_str(), Some("algorithm" | "protocol")) {
            let visible: BTreeSet<_> = selected.iter().map(|(key, _)| *key).collect();
            let mut retained = BTreeMap::new();
            for ((place, work), facts) in self
                .all
                .iter()
                .chain(additional)
                .filter(|(key, _)| !visible.contains(key))
            {
                let password = work.work().iter().any(|(key, _)| *key == "scheme");
                let key = (
                    &place.location,
                    place.evidence,
                    facts.checks,
                    facts.versions,
                    facts.uses,
                    password,
                    work.declared_non_security(),
                );
                *retained.entry(key).or_insert(0_usize) += 1;
            }
            out["retained"] = retained
                .into_iter()
                .map(
                    |((location, evidence, checks, versions, uses, password, declared), count)| {
                        let mut value =
                            json!({"location":location,"evidence":evidence.word(),"count":count});
                        if let Some(word) = checks.word() {
                            value["certificate_check"] = json!(word);
                        }
                        if let Some(versions) = versions.render() {
                            value["versions"] = versions;
                        }
                        if uses != 0 {
                            value["uses"] = json!(USES
                                .iter()
                                .copied()
                                .filter(|word| uses & use_bit(word) != 0)
                                .collect::<Vec<_>>());
                        }
                        if declared {
                            value["usedforsecurity"] = json!(false);
                        }
                        if password {
                            value["password"] = json!(true);
                        }
                        value
                    },
                )
                .collect();
        }
        let places = selected.into_iter().map(|((place, work), facts)| {
            let mut out = json!({"evidence": place.evidence.word(), "location": place.location,
                "symbol": place.symbol});
            if let Some(line) = place.line {
                out["line"] = json!(line);
            }
            if let Some(caller) = &place.caller {
                out["caller"] = json!(caller);
            }
            if let Some(source) = &place.source {
                out["source"] = json!(source);
            }
            if let Some(word) = facts.checks.word() {
                out["certificate_check"] = json!(word);
            }
            if let Some(versions) = facts.versions.render() {
                out["versions"] = versions;
            }
            if facts.uses != 0 {
                out["uses"] = json!(USES
                    .iter()
                    .copied()
                    .filter(|word| facts.uses & use_bit(word) != 0)
                    .collect::<Vec<_>>());
            } else if has_group_use {
                // Older kept layers can have group functions without place use.
                out["uses"] = Value::Null;
            }
            if work.declared_non_security() {
                out["usedforsecurity"] = json!(false);
            }
            let work = work.work();
            if !work.is_empty() {
                let parameters: serde_json::Map<_, _> = work
                    .iter()
                    .map(|(key, value)| ((*key).to_owned(), value.render()))
                    .collect();
                out["password_stretching"] = Value::Object(parameters);
            }
            out
        });
        out["occurrences"] = places.collect();
    }
}

#[derive(Default, Debug, serde::Serialize, serde::Deserialize)]
struct Finding {
    /// CycloneDX crypto functions. Empty when none could be told.
    #[serde(deserialize_with = "crate::wire::labels")]
    functions: BTreeSet<&'static str>,
    #[serde(deserialize_with = "crate::wire::labels")]
    paddings: BTreeSet<&'static str>,
    /// The key exchanges a protocol offers when nothing else is set.
    #[serde(deserialize_with = "crate::wire::labels")]
    groups: BTreeSet<&'static str>,
    #[serde(with = "absorb::defaults")]
    key_exchange_defaults: BTreeMap<(String, &'static str), Value>,
    /// Those that a setting names.
    #[serde(deserialize_with = "crate::wire::labels")]
    set_groups: BTreeSet<&'static str>,
    /// The cipher suites that a setting names, as IANA calls them.
    #[serde(deserialize_with = "crate::wire::labels")]
    suites: BTreeSet<&'static str>,
    /// The versions of a protocol that the code names.
    #[serde(deserialize_with = "crate::wire::labels")]
    versions: BTreeSet<&'static str>,
    /// The protocols whose own code uses it, and whether anything else does.
    #[serde(deserialize_with = "crate::wire::labels")]
    protocols: BTreeSet<&'static str>,
    is_used_elsewhere: bool,
    places: Places,
    #[serde(default)]
    aot_places: Places,
    #[serde(default)]
    cng_places: Places,
}

impl Finding {
    fn render(&self, algorithm: Algorithm, named: usize) -> Value {
        let kind = if algorithm.primitive.is_some() || algorithm.is_generator() {
            "algorithm"
        } else {
            "protocol"
        };
        let mut out = json!({"kind": kind, "name": algorithm.full_name()});
        if let Some(successor) = algorithm.standardized_as() {
            out["standardized_as"] = json!(successor);
        }
        if algorithm.is_generator() {
            out["generator_for_secrets"] = json!(false);
            out["description"] = json!(algorithms::GENERATOR_NOTE);
        }
        for (key, value) in [
            ("primitive", algorithm.primitive),
            ("family", algorithm.family),
            ("parameter", algorithm.parameter),
            ("mode", algorithm.mode),
        ] {
            if let Some(value) = value {
                out[key] = json!(value);
            }
        }
        let runtime_source = if self.key_exchange_defaults.values().any(|entry| {
            let status = entry["status"].as_str().unwrap_or_default();
            status.starts_with(knowledge::key_exchange::BUILD)
        }) {
            "build"
        } else {
            "default"
        };
        let (groups, from) = if self.set_groups.is_empty() {
            (&self.groups, runtime_source)
        } else {
            if !self.groups.is_empty() {
                out["runtime_groups"] = json!(self.groups);
                out["runtime_groups_from"] = json!(runtime_source);
            }
            (&self.set_groups, "config")
        };
        for (key, values) in [
            ("functions", &self.functions),
            ("paddings", &self.paddings),
            ("groups", groups),
            ("suites", &self.suites),
            ("versions", &self.versions),
        ] {
            if !values.is_empty() {
                out[key] = json!(values);
            }
        }
        if !self.protocols.is_empty() && !self.is_used_elsewhere {
            out["part_of"] = json!(self.protocols);
        }
        if !groups.is_empty() {
            out["groups_from"] = json!(from);
            if from == "config" {
                out["groups_usage"] = json!("allowed");
            }
        }
        if !self.key_exchange_defaults.is_empty() {
            let mut client_kex = false;
            let mut server_kex = false;
            if algorithm == algorithms::ssh() {
                for (place, _) in self.places.all.keys() {
                    if place.evidence != Evidence::Config
                        || !place.symbol.eq_ignore_ascii_case("KexAlgorithms")
                    {
                        continue;
                    }
                    let path = &place.location;
                    let server = path.ends_with("/sshd_config")
                        || path == "sshd_config"
                        || path.contains("sshd_config.d/");
                    server_kex |= server;
                    client_kex |= !server;
                }
            }
            let defaults = self
                .key_exchange_defaults
                .values()
                .cloned()
                .map(|mut entry| {
                    let configured = (entry["role"] == "client" && client_kex)
                        || (entry["role"] == "server" && server_kex);
                    if configured
                        && (entry["status"] == knowledge::key_exchange::DEFAULT
                            || entry["status"] == knowledge::key_exchange::UNCONFIRMED
                            || entry["status"] == knowledge::key_exchange::BUILD)
                    {
                        let fields = entry.as_object_mut().expect("a default entry");
                        for field in [
                            "groups",
                            "protocols",
                            "source",
                            "tls13-only",
                            "x25519mlkem768",
                        ] {
                            fields.remove(field);
                        }
                        entry["status"] = json!("set by configuration");
                    }
                    entry
                });
            out["key_exchange_defaults"] = Value::Array(defaults.collect());
        }
        self.places
            .render_with(&mut out, named, Some(&self.cng_places));
        out
    }
}

/// Finds the cryptography in one artifact at a time.
/// Where a file is when it is used can't be told, so only its own name counts.
fn script_name(path: &str) -> String {
    name(path.rsplit('/').next().unwrap_or(path))
}

#[derive(Default, serde::Serialize, serde::Deserialize)]
pub struct Cryptography {
    #[serde(with = "crate::wire::pairs")]
    findings: BTreeMap<Algorithm, Finding>,
    libraries: libraries::Inventory,
    #[serde(skip)]
    library_report: Vec<Value>,
    /// By fingerprint.
    certificates: BTreeMap<String, (material::Certificate, Places)>,
    #[serde(
        serialize_with = "crate::wire::pairs::serialize",
        deserialize_with = "absorb::keys"
    )]
    keys: BTreeMap<(&'static str, material::KeyId), material::Key>,
    #[serde(skip)]
    caddy_files: settings::CertificateFiles,
    #[serde(skip)]
    policies: Vec<settings::policy::Pending>,
    /// The names of the artifact's dependencies, in lower case, to tell their
    /// code from the project's own.
    packages: BTreeSet<String>,
    /// What waits until all Java classes are known.
    java: java::Later,
    #[serde(with = "crate::wire::path_keys")]
    runtimes: java::runtime::Runtimes,
    java_sets_groups: bool,
    java_options_set_groups: bool,
    #[serde(with = "crate::wire::path_values")]
    nodes: node::runtime::Runtimes,
    /// The libraries that programs need, until all files are known.
    native: native::Later,
    /// The same for JavaScript.
    node: node::Later,
    /// The same for Python files.
    python: python::Later,
    /// The Rust source, until it is known which crate each file is in.
    rust: rust::Later,
    /// Programs that only start the assembly beside them, and the assemblies
    /// that were read, both without the end of their names.
    #[serde(with = "crate::wire::paths")]
    launchers: BTreeSet<String>,
    /// Scripts and settings that others run or include, why that matters, and the
    /// place that does. Then the names of all texts that were read, alone and
    /// with their folder.
    #[serde(
        serialize_with = "crate::wire::path_values::serialize",
        deserialize_with = "absorb::needed"
    )]
    needed: BTreeMap<(String, &'static str), String>,
    texts: BTreeSet<String>,
    #[serde(with = "crate::wire::paths")]
    assemblies: BTreeSet<String>,
    read: usize,
    /// A checkout is read, and not something that was built.
    is_source: bool,
    /// Every place is named, and not only the first few.
    names_all: bool,
    unread_paths: Option<UnreadPaths>,
    short_coverage_paths: bool,
    /// The uses in Go source, until all modules are known.
    go: go::Later,
    /// The same for Dart. It is only read in a checkout, which has no layers.
    #[serde(skip)]
    dart: mobile::DartLater,
    /// The same for Swift.
    #[serde(skip)]
    swift: mobile::SwiftLater,
    /// The same for C#.
    #[serde(skip)]
    dotnet: dotnet::Files,
    #[serde(skip)]
    sidecars: dotnet::sidecar::Pending,
    /// What PHP, Ruby, Perl and Lua leave for the end.
    shared: scripts::Later,
    #[serde(with = "crate::wire::paths")]
    kernel_sources: BTreeSet<String>,
    /// How many times each reason kept something from being read, and the first
    /// file it did.
    #[serde(with = "absorb::path_reasons")]
    unread: Reasons,
    /// What doesn't make the answer incomplete, and is good to know.
    #[serde(with = "absorb::path_reasons")]
    notes: Reasons,
    /// The bytes of the texts in all of these.
    kept: usize,
    #[serde(default)]
    aot_kept: usize,
    #[serde(default)]
    cng_kept: usize,
    /// Something had no room, also if some was given back since.
    #[serde(skip)]
    is_full: bool,
}

/// How the names begin that stand for files of a disk or an archive which could not be listed.
const HIDES_FILES: &[&str] = &[
    "(files)",
    "(file ",
    "(folder ",
    "(disk)",
    // Behind where an archive seems to end.
    "(end)",
    "(journal)",
    "(snapshot",
    "(attributes)",
    "(catalog)",
    "(extents)",
    "(lost)",
    "(UDF)",
];

/// Unread paths for comparison. A truncated list cannot prove absence.
#[derive(serde::Serialize, serde::Deserialize)]
struct UnreadPaths {
    #[serde(with = "crate::wire::paths")]
    paths: BTreeSet<String>,
    left: usize,
}

impl UnreadPaths {
    const MAX: usize = 2 << 20;

    fn new() -> Self {
        Self {
            paths: BTreeSet::new(),
            left: Self::MAX,
        }
    }

    fn mark(&mut self, path: &str) {
        if self.left == 0 || self.paths.contains(path) {
            return;
        }
        let kept = name(path);
        if kept != path {
            self.left = 0;
            return;
        }
        self.left = self.left.saturating_sub(kept.len() + 64);
        if self.left != 0 {
            self.paths.insert(kept);
        }
    }

    /// A place can have a line and setting name after the file.
    fn mark_unread(&mut self, place: &str) {
        if place.len() > MAX_NAME {
            self.left = 0;
            return;
        }
        // Such a name stands for what a disk or an archive has, so all of that is unread.
        for (at, _) in place.match_indices("/(") {
            let name = &place[at + 1..];
            if HIDES_FILES.iter().any(|start| name.starts_with(start)) {
                self.mark(place[..at].trim_end_matches('!'));
            }
        }
        let ends = place.match_indices(" (").map(|(at, _)| at);
        for end in ends.chain([place.len()]) {
            let path = &place[..end];
            self.mark(path);
            if let Some((file, line)) = path.rsplit_once(':') {
                if !line.is_empty() && line.bytes().all(|byte| byte.is_ascii_digit()) {
                    self.mark(file);
                }
            }
        }
    }

    fn absorb(&mut self, other: Self) {
        if other.left == 0 {
            self.left = 0;
        } else {
            for path in other.paths {
                self.mark(&path);
            }
        }
    }
}

/// What a file is to this detector.
enum Kind {
    /// Apple's binary form of a list of settings.
    Plist,
    /// Dart that is only compiled in part.
    Dart,
    Beam,
    BeamSource,
    Go,
    GoSource,
    Java,
    JavaSource,
    DartSource,
    SwiftSource,
    DotnetSource(dotnet::DotnetSource),
    /// All classes of an Android app, or a part of them.
    Android,
    /// Something else that Android apps are made of.
    AndroidPart(android::Kind),
    Dotnet,
    /// Compiled, and none of the others.
    Native,
    /// The source of one of those.
    NativeSource,
    Wasm,
    /// JavaScript or TypeScript.
    Script,
    /// A page or drawing with scripts in it.
    Page,
    /// What npm knows of a package.
    Package,
    Julia,
    Python,
    PythonCompiled,
    Notebook,
    /// What a Python package says about itself.
    PythonPackage,
    /// Where each place of a bundle came from.
    Map,
    RustSource,
    SoliditySource,
    ZigSource,
    FsharpSource,
    /// A `Cargo.toml`.
    RustManifest,
    /// It only starts a .NET program: the one packed into it, or beside it.
    Launcher {
        packed: bool,
    },
    /// PHP, Ruby, Perl or Lua.
    Shared(scripts::Language, scripts::Form),
    /// Text that might be, or hold, keys or settings.
    Text,
    /// Settings or a script in a language that is known.
    Settings(settings::Format),
    /// Bytes in no known format, unless they are a certificate or key.
    Unknown,
    /// Code that can't be read, by what it is.
    Other(&'static str),
    /// Shown to be a picture, a font, documentation: nothing that runs or sets
    /// anything.
    Inert,
}

impl Cryptography {
    /// `packages` are the dependencies that are known, by the names their
    /// registries use: `Newtonsoft.Json`, `com.google.guava:guava`.
    pub fn new(packages: impl IntoIterator<Item = String>) -> Self {
        Self {
            packages: packages.into_iter().map(|p| p.to_lowercase()).collect(),
            ..Self::default()
        }
    }

    /// The same for a checkout. Some of what it has never ships, so its own
    /// calls are only said to be in the source.
    pub fn of_source(packages: impl IntoIterator<Item = String>) -> Self {
        Self {
            is_source: true,
            ..Self::new(packages)
        }
    }

    /// The same, naming every place it finds, which is what a join needs.
    pub fn naming_all(self) -> Self {
        Self {
            names_all: true,
            ..self
        }
    }

    pub fn tracking_paths(mut self) -> Self {
        self.unread_paths = Some(UnreadPaths::new());
        self
    }

    /// The detector has finished, including the readers that needed other files.
    /// Null means that the path list could not be kept.
    pub fn unread_paths(&self) -> Value {
        // What had no room can be of any file.
        let known = self.unread_paths.as_ref().filter(|_| !self.is_full);
        let Some(paths) = known.filter(|paths| paths.left > 0) else {
            return Value::Null;
        };
        json!(paths.paths)
    }

    /// Save room for the reason when coverage is written as terminal text.
    pub fn shortening_coverage_paths(self) -> Self {
        Self {
            short_coverage_paths: true,
            ..self
        }
    }

    pub fn coverage_notes(&self) -> Vec<String> {
        lines(&self.notes, self.short_coverage_paths)
    }

    fn found(
        &mut self,
        algorithm: Algorithm,
        function: Option<&'static str>,
        place: Occurrence,
    ) -> &mut Finding {
        self.found_in(algorithm, function, place, &BTreeSet::new())
    }

    fn found_native_extra(
        &mut self,
        algorithm: Algorithm,
        mut place: Occurrence,
        kind: NativeExtra,
    ) {
        let (algorithm, function, facts) = PlaceFacts::default().for_algorithm(algorithm, None);
        if matches!(kind, NativeExtra::Cng) {
            place.limit_text();
            let key = (place.clone(), CallParameters::Work(Box::default()));
            if self.findings.get(&algorithm).is_some_and(|finding| {
                [&finding.places, &finding.aot_places, &finding.cng_places]
                    .iter()
                    .any(|places| places.all.contains_key(&key))
            }) {
                return;
            }
        }
        let path = place.location.clone();
        let (kept, limit, unread) = match kind {
            NativeExtra::Aot => (&mut self.aot_kept, MAX_AOT_KEPT, MORE_AOT_PLACES),
            NativeExtra::Cng => (&mut self.cng_kept, MAX_CNG_KEPT, MORE_CNG_PLACES),
        };
        if *kept + Places::size(&place, &[]) > limit {
            self.missed(&path, unread);
            return;
        }
        let finding = self.findings.entry(algorithm).or_default();
        finding.is_used_elsewhere = true;
        finding
            .functions
            .extend(function.filter(|function| *function != "signature"));
        let places = match kind {
            NativeExtra::Aot => &mut finding.aot_places,
            NativeExtra::Cng => &mut finding.cng_places,
        };
        if !places.add_with_work(
            place,
            CallParameters::Work(Box::default()),
            facts,
            kept,
            None,
        ) {
            self.missed(&path, unread);
        }
    }

    fn found_password_scheme(&mut self, algorithm: Algorithm, place: Occurrence) -> &mut Finding {
        self.add_place(
            algorithm,
            None,
            place,
            &BTreeSet::new(),
            PlaceFacts {
                uses: use_bit("password"),
                ..PlaceFacts::default()
            },
            CallParameters::Work(Box::default()),
        )
        .0
    }

    /// TLS in a place that shows how it checks certificates.
    fn found_checked(&mut self, checks: Checks, place: Occurrence) -> &mut Finding {
        self.add(
            algorithms::tls(),
            None,
            place,
            &BTreeSet::new(),
            checks,
            Box::default(),
        )
    }

    fn found_versions(&mut self, place: Occurrence, versions: TlsVersions) -> &mut Finding {
        self.add_place(
            algorithms::tls(),
            None,
            place,
            &BTreeSet::new(),
            PlaceFacts {
                versions,
                ..PlaceFacts::default()
            },
            CallParameters::Work(Box::default()),
        )
        .0
    }

    /// The same for one that only the code of these protocols uses.
    fn found_in(
        &mut self,
        algorithm: Algorithm,
        function: Option<&'static str>,
        place: Occurrence,
        protocols: &BTreeSet<&'static str>,
    ) -> &mut Finding {
        self.add(
            algorithm,
            function,
            place,
            protocols,
            Checks::Unseen,
            Box::default(),
        )
    }

    fn found_with_work(
        &mut self,
        algorithm: Algorithm,
        function: Option<&'static str>,
        place: Occurrence,
        work: WorkParameters,
    ) -> &mut Finding {
        self.add(
            algorithm,
            function,
            place,
            &BTreeSet::new(),
            Checks::Unseen,
            work,
        )
    }

    /// The work of a call that was already told without it.
    fn give_work(
        &mut self,
        base: Algorithm,
        algorithm: Algorithm,
        place: Occurrence,
        work: WorkParameters,
    ) {
        let mut told = place.clone();
        told.evidence = self.evidence(&told);
        told.limit_text();
        let key = (told, CallParameters::Work(Box::default()));
        let base = base.without_use();
        let previous = self
            .findings
            .get_mut(&base)
            .and_then(|finding| finding.places.all.remove(&key));
        let size = Places::size(&key.0, key.1.work());
        if previous.is_some() {
            self.kept = self.kept.saturating_sub(size);
        }
        let (_, retained) = self.add_place(
            algorithm,
            None,
            place,
            &BTreeSet::new(),
            previous.unwrap_or_default(),
            CallParameters::Work(work),
        );
        if let Some(facts) = previous {
            let finding = self.findings.get_mut(&base).expect("the original finding");
            if !retained {
                finding.places.all.insert(key, facts);
                self.kept += size;
            } else if base != algorithm.without_use()
                && finding.places.all.is_empty()
                && finding.aot_places.all.is_empty()
            {
                self.findings.remove(&base);
            }
        }
    }

    fn evidence(&self, place: &Occurrence) -> Evidence {
        match place.evidence {
            Evidence::OwnCall if self.is_source => Evidence::Source,
            other => other,
        }
    }

    fn add(
        &mut self,
        algorithm: Algorithm,
        function: Option<&'static str>,
        place: Occurrence,
        protocols: &BTreeSet<&'static str>,
        checks: Checks,
        work: WorkParameters,
    ) -> &mut Finding {
        self.add_place(
            algorithm,
            function,
            place,
            protocols,
            PlaceFacts {
                checks,
                ..PlaceFacts::default()
            },
            CallParameters::Work(work),
        )
        .0
    }

    fn add_place(
        &mut self,
        algorithm: Algorithm,
        function: Option<&'static str>,
        mut place: Occurrence,
        protocols: &BTreeSet<&'static str>,
        facts: PlaceFacts,
        work: CallParameters,
    ) -> (&mut Finding, bool) {
        let signature_context = algorithm.in_signature;
        let (algorithm, function, facts) = facts.for_algorithm(algorithm, function);
        place.evidence = self.evidence(&place);
        self.sidecars.record(algorithm, &place, &work);
        let finding = self.findings.entry(algorithm).or_default();
        finding.protocols.extend(protocols);
        finding.is_used_elsewhere |= protocols.is_empty();
        let listed_function = if signature_context
            && algorithm.primitive == Some("hash")
            && matches!(function, Some("sign" | "verify"))
        {
            algorithm.only_function()
        } else {
            function
        };
        finding.functions.extend(listed_function.filter(|function| {
            !matches!(
                *function,
                "signature"
                    | "hybrid-component"
                    | "standalone-key-exchange"
                    | "tls-classical-groups"
                    | "tls-other-groups"
                    | "tls-groups-complete"
                    | "ssh-kex-shadowed"
                    | "ssh-kex-unresolved"
                    | "tls-offer"
            )
        }));
        let path = place.location.clone();
        let retained = finding.places.add_with_work(
            place,
            work,
            facts,
            &mut self.kept,
            Some(&mut self.dotnet),
        );
        if !retained {
            self.missed(&path, MORE_PLACES);
        }
        (self.findings.entry(algorithm).or_default(), retained)
    }

    /// Whether there is still room for a text this long.
    fn keep(&mut self, size: usize) -> bool {
        let size = size + size_of::<String>();
        let fits = self.make_room(size);
        self.kept += size;
        self.is_full |= !fits;
        fits
    }

    fn make_room(&mut self, size: usize) -> bool {
        self.dotnet.make_room(&mut self.kept, size);
        self.has_room(size)
    }

    /// The same without taking it.
    fn has_room(&self, size: usize) -> bool {
        self.kept + size <= MAX_KEPT
    }

    /// A text with this path is read.
    fn text(&mut self, path: &str) {
        let own = script_name(path);
        let in_folder = path.rsplit_once('/').map(|(folders, _)| {
            let folder = script_name(folders);
            format!("{folder}/{own}")
        });
        for name in in_folder.into_iter().chain([own]) {
            if !name.is_empty() && !self.texts.contains(&name) && self.keep(name.len()) {
                self.texts.insert(name);
            }
        }
    }

    /// A text runs or includes another one from this place, which is `reason`
    /// for not knowing all if it isn't there.
    fn needs(&mut self, path: &str, reason: &'static str, place: String) {
        let path = path.trim_end_matches('/');
        let mut name = script_name(path);
        if name.contains(['*', '?', '[']) {
            // Which files it means can only be told with their folder.
            let folder = path.rsplit_once('/').map(|(folders, _)| folders);
            name = format!("{}/{name}", script_name(folder.unwrap_or_default()));
        }
        let key = (name, reason);
        if self.needed.contains_key(&key) {
            return;
        }
        if self.keep(key.0.len() + place.len()) {
            self.needed.insert(key, place);
        } else {
            self.missed(&place, reason);
        }
    }

    /// Reports what was needed and is not there.
    fn look_for_needed(&mut self) {
        let texts = std::mem::take(&mut self.texts);
        // Each looks at all texts in its folder.
        let mut patterns = 0;
        for ((name, reason), place) in std::mem::take(&mut self.needed) {
            let begins = |start: &str| {
                let start = start.to_owned();
                texts
                    .range(start.clone()..)
                    .take_while(move |text| text.starts_with(&start))
            };
            let is_there = match name.split_once('*') {
                Some((start, end)) if !end.contains(['*', '?', '[']) => {
                    patterns += 1;
                    let long = start.len() + end.len();
                    patterns <= MAX_PATTERNS
                        && begins(start).any(|text| text.len() >= long && text.ends_with(end))
                }
                // The name of a folder means all that is in it.
                _ => texts.contains(&name) || begins(&format!("{name}/")).next().is_some(),
            };
            if !is_there {
                self.missed(&place, reason);
            }
        }
    }

    fn is_empty(&self) -> bool {
        self.findings.is_empty() && self.certificates.is_empty() && self.keys.is_empty()
    }

    /// To read a file a second time in another way.
    fn empty(&self) -> Self {
        Self {
            is_source: self.is_source,
            ..Self::default()
        }
    }

    /// Whether everything that another one found is here too, by the line it is in.
    fn has_all_of(&self, other: &Self) -> bool {
        let has = |(algorithm, theirs): (&Algorithm, &Finding)| {
            let Some(ours) = self.findings.get(algorithm) else {
                return false;
            };
            let mut lines: BTreeMap<_, PlaceFacts> = BTreeMap::new();
            for ((place, _), facts) in &ours.places.all {
                let known = lines.entry((&place.location, place.line)).or_default();
                known.merge(*facts);
            }
            let has_place = |((place, _), facts): (&PlaceKey, &PlaceFacts)| {
                let known = lines.get(&(&place.location, place.line));
                known.is_some_and(|known| {
                    known.checks >= facts.checks && known.uses & facts.uses == facts.uses
                })
            };
            theirs.functions.is_subset(&ours.functions)
                && theirs.versions.is_subset(&ours.versions)
                && theirs.places.all.iter().all(has_place)
        };
        other.unread.is_empty() && other.findings.iter().all(has)
    }

    fn missed(&mut self, path: &str, reason: impl Into<Cow<'static, str>>) {
        self.record_missed(path, reason.into(), false);
    }

    fn missed_at(&mut self, path: &str, reason: Cow<'static, str>) {
        self.record_missed(path, reason, true);
    }

    fn record_missed(&mut self, path: &str, reason: Cow<'static, str>, distinct: bool) {
        // All that an archive has was read, also if one of its links leads out of it.
        let leads_out = reason.starts_with("has ") && reason.ends_with(LEADS_OUT);
        if let Some(paths) = self.unread_paths.as_mut().filter(|_| !leads_out) {
            paths.mark_unread(path);
        }
        self.libraries.partial_source(path);
        self.unread.record(path, reason, false, distinct);
    }

    fn note(&mut self, path: &str, note: impl Into<Cow<'static, str>>) {
        self.notes.record(path, note.into(), true, false);
    }
}

#[derive(Default)]
struct Reasons {
    entries: BTreeMap<(String, Option<String>), Reason>,
    free: usize,
}

struct Reason {
    count: usize,
    first: String,
    fixed: Option<&'static str>,
}

const OTHER_REASONS: &str = "could not be read for yet other reasons";
const OTHER_NOTES: &str = "has more to note than is listed";
const NO_ROOM: &str = "comes after more names than are kept, so of it and others not all is told";

impl Reasons {
    fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    fn has(&self, text: &str) -> bool {
        self.entries.contains_key(&(text.to_owned(), None))
    }

    fn record(&mut self, path: &str, reason: Cow<'static, str>, note: bool, distinct: bool) {
        let fixed = match reason {
            Cow::Borrowed(text) if !distinct => Some(text),
            _ => None,
        };
        let text = shortened(&reason, MAX_NAME).into_owned();
        let key = (text, distinct.then(|| path.to_owned()));
        let is_full = fixed.is_none() && self.free >= MAX_REASONS;
        if is_full && !self.entries.contains_key(&key) {
            let other = if note { OTHER_NOTES } else { OTHER_REASONS };
            self.add((other.to_owned(), None), Some(other), 1, || path.to_owned());
            return;
        }
        self.add(key, fixed, 1, || path.to_owned());
    }

    fn add(
        &mut self,
        key: (String, Option<String>),
        fixed: Option<&'static str>,
        count: usize,
        path: impl FnOnce() -> String,
    ) {
        match self.entries.entry(key) {
            Entry::Occupied(mut entry) => {
                let reason = entry.get_mut();
                reason.count = reason.count.saturating_add(count);
                if reason.fixed.is_none() && fixed.is_some() {
                    reason.fixed = fixed;
                    self.free -= 1;
                }
            }
            Entry::Vacant(entry) => {
                self.free += usize::from(fixed.is_none());
                entry.insert(Reason {
                    count,
                    first: path(),
                    fixed,
                });
            }
        }
    }
}

fn lines(reasons: &Reasons, short_paths: bool) -> Vec<String> {
    let lines = reasons
        .entries
        .iter()
        .map(|((reason, _), Reason { count, first, .. })| {
            let prefix = if *count == 1 {
                String::new()
            } else {
                format!("{count} times, such as in ")
            };
            if first.is_empty() {
                return match count {
                    1 => reason.clone(),
                    _ => format!("{count} times: {reason}"),
                };
            }
            if short_paths {
                let path = crate::text::coverage_path(first, &prefix, reason);
                if path.is_empty() {
                    return match count {
                        1 => reason.clone(),
                        _ => format!("{count} times: {reason}"),
                    };
                }
                return format!("{prefix}{path}: {reason}");
            }
            format!("{prefix}{first}: {reason}")
        });
    lines.collect()
}

/// Finding nothing in one of these must not look as if nothing was there.
const LIBRARY: &str = "is a cryptography library, and the algorithms it offers are not listed";
const MORE_PLACES: &str = "has more uses of an algorithm than are listed";
const MORE_AOT_PLACES: &str = "has more native runtime evidence than is listed";
const MORE_CNG_PLACES: &str = "has more Windows library-name evidence than is listed";

impl Cryptography {
    fn look(&mut self, file: &File) -> Look {
        if self.is_source {
            // What a version control system keeps is no part of a checkout.
            let mut folders = file.path.split('/').skip(1);
            if folders.any(|part| matches!(part, ".git" | ".hg" | ".svn")) {
                return Ok(());
            }
        }
        if file.bytes.starts_with(b"BSJB")
            && file
                .name()
                .rsplit_once('.')
                .is_some_and(|(_, ext)| ext.eq_ignore_ascii_case("pdb"))
        {
            self.sidecars.read(file)?;
            self.read += 1;
            return Ok(());
        }
        if file.bytes.starts_with(b"regf")
            && (file.name().eq_ignore_ascii_case("SYSTEM")
                || file.name().eq_ignore_ascii_case("SOFTWARE")
                || file.bytes.get(4..32).is_some_and(|h| h.contains(&0)))
        {
            return settings::hive::read(self, file).map_err(Into::into);
        }
        if containers::read(self, file)? {
            return Ok(());
        }
        libraries::read(self, file);
        if self.is_source {
            match file.name() {
                "go.mod" => {
                    go::module(self, file);
                    return Ok(());
                }
                // The digests of what `go.mod` names.
                "go.sum" => return Ok(()),
                "pubspec.yaml" => {
                    mobile::pubspec(self, file);
                    return Ok(());
                }
                "pubspec.lock" => return Ok(()),
                "project.pbxproj" => {
                    mobile::project(self, file.path);
                    return Ok(());
                }
                name if name.to_ascii_lowercase().ends_with(".vbproj") => {
                    dotnet::basic_project(self, file)?;
                    return Ok(());
                }
                name if [".csproj", ".props", ".targets"]
                    .iter()
                    .any(|end| name.ends_with(end))
                    && dotnet::project(self, file) =>
                {
                    return Ok(());
                }
                _ => {}
            }
        }
        native::openssl::package(self, file)?;
        java::runtime::options(self, file)?;
        let kind = match kind(file) {
            Kind::Other(_) | Kind::Text | Kind::Unknown
                if self.is_source && file.name().ends_with(".jl") =>
            {
                Kind::Julia
            }
            Kind::Other(_) if self.is_source && file.name().ends_with(".go") => Kind::GoSource,
            Kind::Other(_) | Kind::Text | Kind::Unknown
                if java::clojure::matches(file.name())
                    && (self.is_source
                        || (file.path.contains(".jar!/")
                            && file.name() != "deps.edn"
                            && file.name() != "project.clj")) =>
            {
                Kind::JavaSource
            }
            Kind::Other(_) if self.is_source && file.name().ends_with(".java") => Kind::JavaSource,
            Kind::Other(_) if self.is_source && is_kotlin(file.name()) => Kind::JavaSource,
            Kind::Other(_) if self.is_source && file.name().ends_with(".dart") => Kind::DartSource,
            Kind::Other(_) if self.is_source && file.name().ends_with(".swift") => {
                Kind::SwiftSource
            }
            Kind::Other(_)
                if self.is_source
                    && (java::groovy::matches(file.name())
                        || java::scala::matches(file.name())) =>
            {
                Kind::JavaSource
            }
            kind @ (Kind::Unknown | Kind::Text | Kind::Other(_)) if self.is_source => {
                match dotnet::DotnetSource::of(file.name()) {
                    Some(source) => Kind::DotnetSource(source),
                    None if file.name().ends_with(".fs") || file.name().ends_with(".fsx") => {
                        Kind::FsharpSource
                    }
                    None => kind,
                }
            }
            kind => kind,
        };
        if matches!(
            kind,
            Kind::NativeSource
                | Kind::RustSource
                | Kind::GoSource
                | Kind::JavaSource
                | Kind::DotnetSource(_)
        ) || matches!(kind, Kind::Settings(format) if format.is_code())
            || self.is_source && matches!(kind, Kind::Other(SCRIPT)) && {
                let name = file.name().to_ascii_lowercase();
                let name = name.trim_end_matches(".gz").trim_end_matches(".zst");
                name.ends_with(".vbs") || name.ends_with(".bas")
            }
        {
            linux_kernel::source_code::raw(self, file)?;
        }
        // They can be written into any file, also into one that is not read.
        let is_text = matches!(kind, Kind::Text | Kind::Package | Kind::Settings(_));
        if is_text {
            self.text(file.path);
        }
        if material::openpgp::read(self, file) {
            return Ok(());
        }
        if let Some(read) = material::putty(self, file) {
            read?;
            self.read += 1;
            return Ok(());
        }
        let redacted = if let Some(key) = dns::private_key(self, file) {
            if key.whole {
                self.read += 1;
                return Ok(());
            }
            key.redacted
        } else {
            None
        };
        let masked = redacted.as_deref().map(|bytes| File { bytes, ..*file });
        let file = masked.as_ref().unwrap_or(file);
        let extension = material::extension::format(file)
            .map(|signature| material::extension::read(self, file, signature));
        if extension.is_some() {
            file.budget.spend(file.bytes.len()).ok_or(SPENT)?;
        }
        let marks = material::embedded(self, file, is_text);
        if extension.is_none() && release::read(self, file) {
            self.read += 1;
            return Ok(());
        }
        if extension.is_none() && settings::policy::remember(self, file) {
            self.read += 1;
            return Ok(());
        }
        if let Some(read) = extension {
            read?;
            self.read += 1;
            return Ok(());
        }
        if matches!(kind, Kind::Text | Kind::Settings(_)) {
            // The DNS reader knows which parts are settings and which are data.
            // Lines that it can't read can be the settings of something else.
            if let Some(whole) = dns::read(self, file, marks.ssh) {
                self.read += 1;
                if whole {
                    return Ok(());
                }
            }
        }
        match kind {
            Kind::Go => {
                if let Err(why) = go::read(self, file) {
                    // A Rust program can have one of Go packed into it.
                    if !rust::is_program(file.bytes) {
                        return Err(why.into());
                    }
                    native::read(self, file)?;
                    self.missed(file.path, format!("has a Go program in it: {why}"));
                } else {
                    native::signed(self, file);
                    native::encrypted(self, file);
                }
            }
            Kind::GoSource => go::source(self, file)?,
            Kind::Java => java::read(self, file)?,
            Kind::JavaSource => java::source(self, file)?,
            Kind::DartSource => mobile::dart(self, file)?,
            Kind::SwiftSource => mobile::swift(self, file)?,
            Kind::DotnetSource(source) => dotnet::source(self, file, source)?,
            Kind::Android => java::read_dex(self, file)?,
            // An app of which only these are read is not read.
            Kind::AndroidPart(kind) => return Ok(android::read(self, file, kind)?),
            Kind::Dotnet => dotnet::read(self, file)?,
            Kind::Native => native::read(self, file)?,
            Kind::NativeSource => native::source::read(self, file)?,
            Kind::Plist => {
                plist::read(self, file)?;
                return Ok(());
            }
            Kind::Wasm => {
                let used = match node::is_of_others(file.path) {
                    true => Evidence::DependencyCall,
                    false => Evidence::OwnCall,
                };
                native::wasm::read(self, file, native::wasm::From { used, line: None });
            }
            Kind::Script => node::read(self, file)?,
            Kind::RustSource => rust::read_source(self, file)?,
            Kind::FsharpSource => dotnet::fsharp::read(self, file)?,
            Kind::SoliditySource => solidity::read(self, file)?,
            Kind::ZigSource => zig::read(self, file)?,
            Kind::RustManifest => {
                rust::manifest(self, file)?;
                return Ok(());
            }
            Kind::Page => node::page(self, file, &marks)?,
            Kind::Shared(language, form) => {
                scripts::read(self, file, &marks, language, form)?;
                // `sshd_config.erb` is Ruby in the settings of SSH, and a recipe
                // of Chef is settings in Ruby.
                if let Some(format) = settings::around(file.path, file.bytes) {
                    settings::known(self, file, format, &marks);
                }
            }
            Kind::Julia => julia::read(self, file)?,
            Kind::Python => python::read(self, file)?,
            Kind::PythonCompiled => python::compiled(self, file)?,
            Kind::Notebook => python::notebook(self, file)?,
            Kind::PythonPackage => {
                python::needs(self, file);
                return Ok(());
            }
            Kind::Dart => dart::unfinished(self, file)?,
            Kind::Beam => beam::read(self, file)?,
            Kind::BeamSource => beam::source::read(self, file)?,
            Kind::Unknown => material::binary(self, file)?,
            Kind::Other(what) => return Err(what.into()),
            Kind::Launcher { packed: true } => {}
            Kind::Launcher { packed: false } => {
                if self.keep(file.path.len()) {
                    self.launchers.insert(without_end(file.path).to_owned());
                    return Ok(());
                }
                return Err(LAUNCHES.into());
            }
            // These aren't what an answer rests on: a package of unread code
            // with a list of its files is not read.
            Kind::Package => {
                node::package(self, file, &marks);
                return Ok(());
            }
            Kind::Text => {
                let name = file.name().to_ascii_lowercase();
                let name = name.strip_suffix(".gz").unwrap_or(&name);
                if checksums::manifest(self, file)? {
                    return Ok(());
                }
                if !scripts::package(self, file, name) && !java::runtime::read(self, file) {
                    plist::text(self, file);
                    settings::read(self, file, &marks);
                }
                return Ok(());
            }
            Kind::Map => {
                node::map(self, file);
                return Ok(());
            }
            Kind::Settings(format) => {
                settings::known(self, file, format, &marks);
                if !format.is_code() {
                    return Ok(());
                }
            }
            Kind::Inert => return Ok(()),
        }
        self.libraries.read_source(file.path);
        self.read += 1;
        Ok(())
    }
}

impl Detector for Cryptography {
    fn name(&self) -> &'static str {
        "cryptography"
    }

    fn version(&self) -> &'static str {
        crate::WALKER
    }

    fn covers(&self) -> &'static [&'static str] {
        &[
            "go",
            "java",
            "android",
            "dotnet",
            "node",
            "php",
            "ruby",
            "perl",
            "lua",
            "python",
            "erlang",
            "native",
            "webassembly",
            "rust",
            "settings",
            "shell",
            "sql",
            "certificates",
            "keys",
        ]
    }

    fn context(&self) -> Value {
        if self.unread_paths.is_some() {
            return json!({"packages": self.packages, "source": self.is_source,
                "all": self.names_all, "unread_paths": true});
        }
        // Answers are kept by this too, and those of a checkout are others.
        if self.is_source || self.names_all {
            json!({"packages": self.packages, "source": self.is_source, "all": self.names_all})
        } else {
            json!(self.packages)
        }
    }

    fn begin(&mut self) {
        let packages = std::mem::take(&mut self.packages);
        let sidecars = self.sidecars.reset();
        *self = Self {
            sidecars,
            packages,
            is_source: self.is_source,
            names_all: self.names_all,
            unread_paths: self.unread_paths.as_ref().map(|_| UnreadPaths::new()),
            short_coverage_paths: self.short_coverage_paths,
            ..Self::default()
        };
    }

    fn file(&mut self, file: &File) -> Look {
        let look = self.look(file);
        if look.is_ok() {
            settings::CertificateFiles::remember(self, file);
        }
        if self.is_full {
            self.missed(file.path, NO_ROOM);
        }
        look
    }

    fn encryption(&mut self, path: &str, format: &str, header: &[u8]) {
        containers::header(self, path, format, header);
    }

    fn checksum(&mut self, path: &str, algorithm: &str, purpose: &str) {
        checksums::record(self, path, algorithm, purpose, None);
    }

    fn unread(&mut self, path: &str, reason: &str) {
        dotnet::unread_input(self, path);
        self.missed(path, reason.to_owned());
    }

    fn unread_fixed(&mut self, path: &str, reason: &'static str) {
        dotnet::unread_input(self, path);
        self.missed(path, reason);
    }

    fn unscanned_link(&mut self, path: &str) {
        dotnet::unread_input(self, path);
    }

    fn finish(&mut self) -> Outcome {
        dotnet::sidecar::Pending::finish(self);
        settings::CertificateFiles::finish(self);
        settings::policy::finish(self);
        java::finish(self);
        native::finish(self);
        go::finish(self);
        mobile::finish(self);
        dotnet::finish(self);
        node::finish(self);
        scripts::finish(self);
        python::finish(self);
        rust::finish(self);
        linux_kernel::source_code::finish(self);
        self.look_for_needed();
        java::runtime::finish(self);
        node::runtime::finish(self);
        for launcher in std::mem::take(&mut self.launchers) {
            if !self.assemblies.contains(&launcher) {
                self.missed(&launcher, LAUNCHES);
            }
        }
        let (libraries, unread) = self.libraries.report(&self.findings);
        for finding in self.findings.values_mut() {
            finding.places.join(std::mem::take(&mut finding.aot_places));
        }
        self.library_report = libraries;
        if let Some(path) = unread {
            self.missed(&path, "has more library attributions than could be read");
        }
        if self.is_full && !self.unread.has(NO_ROOM) {
            let mut places = self.findings.values().flat_map(|one| one.places.all.keys());
            let path = places.next().map(|(place, _)| place.location.clone());
            self.missed(&path.unwrap_or_default(), NO_ROOM);
        }
        let parts = lines(&self.unread, self.short_coverage_paths);
        let (state, reason) = match (self.read, parts.is_empty()) {
            (0, true) if self.is_empty() => (
                State::Covered,
                Some("It holds no code, no certificates or keys, and no settings that name cryptography.".to_owned()),
            ),
            (_, true) => (State::Covered, None),
            (0, false) if self.is_empty() && self.library_report.is_empty() => (State::NotCovered, None),
            (_, false) => (State::Partial, None),
        };
        let reason = if self.short_coverage_paths || self.notes.is_empty() {
            reason
        } else {
            let notes = self.coverage_notes().join(". ");
            Some(match reason {
                Some(reason) => format!("{reason} {notes}"),
                None => notes,
            })
        };
        let named = match self.names_all {
            true => MAX_SEEN,
            false => MAX_OCCURRENCES,
        };
        let mut findings: Vec<_> = self
            .findings
            .iter()
            .map(|(algorithm, finding)| finding.render(*algorithm, named))
            .collect();
        let issuers = chrome_p256::issuers(
            self.certificates
                .values()
                .filter_map(|(cert, _)| cert.chrome.as_ref()),
        );
        for (fingerprint, (certificate, places)) in &self.certificates {
            let mut out = certificate.render(fingerprint);
            if let Some(chrome) = &certificate.chrome {
                let roles = chrome.roles(&issuers);
                if roles.contains(&chrome_p256::AUTHORITY) {
                    out["chrome_p256_ca_key"] = json!(chrome.public_key());
                }
                if !roles.is_empty() {
                    out["chrome_p256_plan"] = json!(roles);
                }
            }
            places.render(&mut out, named);
            findings.push(out);
        }
        material::keys(self, &mut findings, named);
        Outcome {
            state,
            reason,
            parts,
            findings,
        }
    }

    fn details(&mut self) -> Value {
        let mut details = Value::Null;
        if !self.library_report.is_empty() {
            details["libraries"] = json!(std::mem::take(&mut self.library_report));
        }
        if !self.unread.is_empty()
            && self
                .findings
                .values()
                .any(|finding| !finding.set_groups.is_empty())
        {
            let notes = lines(&self.unread, self.short_coverage_paths);
            let gaps: Vec<_> = self
                .unread
                .entries
                .values()
                .zip(notes)
                .map(|(reason, note)| {
                    json!({"count": reason.count, "example": reason.first, "note": note})
                })
                .collect();
            details["coverage_gaps"] = json!(gaps);
        }
        details
    }
}

const NO_SCRIPT: &str = "runs a script that is not there";
const NO_SETTINGS: &str = "includes settings that are not there";
/// How many patterns such as `conf.d/*.conf` are looked for.
const MAX_PATTERNS: usize = 100;
const LAUNCHES: &str = "starts a .NET program that is not beside it";

/// The path of a program or library without `.exe` or `.dll`.
fn without_end(path: &str) -> &str {
    let end = path.len().saturating_sub(4);
    match path.get(end..) {
        Some(last) if last.eq_ignore_ascii_case(".exe") || last.eq_ignore_ascii_case(".dll") => {
            &path[..end]
        }
        _ => path,
    }
}

/// Pictures, sound and type, by how each begins. A name alone shows nothing: a
/// file that is wrongly taken for one of these is one that nobody is told about.
fn is_media(bytes: &[u8], extension: &str) -> bool {
    let has = |at: usize, mark: &[u8]| bytes.get(at..).is_some_and(|b| b.starts_with(mark));
    const MARKS: &[&[u8]] = &[
        b"\x89PNG\r\n\x1a\n",
        b"\xff\xd8\xff",
        b"GIF87a",
        b"GIF89a",
        b"icns",
        // Windows and buttons of Apple's systems.
        b"NIBArchive",
        b"wOFF",
        b"wOF2",
        b"OTTO",
        b"OggS",
        b"ID3",
        b"%PDF-",
    ];
    MARKS.iter().any(|mark| has(0, mark))
        || has(0, b"RIFF") && (has(8, b"WEBP") || has(8, b"WAVE"))
        || match extension {
            "ttf" => has(0, &[0, 1, 0, 0]) || has(0, b"true") || has(0, b"ttcf"),
            "eot" => has(34, b"LP"),
            "ico" => has(0, &[0, 0, 1, 0]),
            "bmp" => has(0, b"BM"),
            "mp3" => bytes.len() > 1 && bytes[0] == 0xff && bytes[1] & 0xe0 == 0xe0,
            "mp4" => has(4, b"ftyp"),
            "webm" => has(0, &[0x1a, 0x45, 0xdf, 0xa3]),
            _ => false,
        }
}

/// What compilers write about code that is itself in another file.
fn is_about_code(bytes: &[u8], extension: &str) -> bool {
    match extension {
        "pdb" => bytes.starts_with(b"BSJB"),
        "kotlin_module" => bytes.starts_with(&[0, 0, 0, 3]),
        "sjsir" => bytes.starts_with(&[0xca, 0xfe, 0x4a, 0x53]),
        _ => false,
    }
}

/// What a system knows about time zones, terminals, languages and libraries, by
/// how each begins, and where that is short also by the folder it is for.
fn is_system_data(bytes: &[u8], path: &str) -> bool {
    let has = |mark: &[u8]| bytes.starts_with(mark);
    has(b"TZif")
        || has(b"glibc-ld.so.cache")
        || has(b"ld.so-1.7.0\0")
        // Translations.
        || has(&[0xde, 0x12, 0x04, 0x95])
        || (has(&[0x1a, 0x01]) || has(&[0x1e, 0x02])) && path.contains("/terminfo/")
        || path.contains("/locale/") && is_locale(bytes)
}

/// What a language and country has for dates, money and letters, as glibc has it:
/// a mark, a count, where each part starts, and the parts, one behind the other.
fn is_locale(bytes: &[u8]) -> bool {
    let number = |bytes: &[u8]| bytes.first_chunk().map(|word| u32::from_le_bytes(*word));
    let Some(count) = bytes.get(4..).and_then(number) else {
        return false;
    };
    let count = count as usize;
    let is_known = matches!(
        bytes,
        [_, 0x11, 0x03, 0x20, ..] | [_, 0x07, 0x09, 0x20, ..] | [_, 0x10, 0x05, 0x20, ..]
    );
    let Some(starts) = bytes
        .get(8..)
        .and_then(|rest| rest.get(..count.checked_mul(4)?))
    else {
        return false;
    };
    let starts: Vec<_> = starts.chunks(4).filter_map(number).collect();
    let first = 8 + 4 * count;
    is_known
        && starts.first().is_some_and(|start| *start as usize == first)
        && starts.is_sorted()
        && starts
            .last()
            .is_some_and(|last| *last as usize <= bytes.len())
}

/// Lists of packages with a digest for each.
const PACKAGES: &[&str] = &[
    "cargo.lock",
    // What `Cargo.toml` was made from in a crate.
    "cargo.toml.orig",
    "package-lock.json",
    ".package-lock.json",
    "npm-shrinkwrap.json",
    "yarn.lock",
    "pnpm-lock.yaml",
];

/// The licence of a project, or those of what is built into it, by the names that most
/// tools give them.
const LICENCES: &[&str] = &[
    "copying",
    "license",
    "license.txt",
    "notice",
    "notice.txt",
    "third-party-licenses",
    "third-party-licenses.txt",
    "third-party-notices",
    "third-party-notices.txt",
    "third_party_licenses.txt",
    "third_party_notices.txt",
    "thirdpartylicenses.txt",
    "thirdpartynotices.txt",
];

/// Documentation and lists, among files that are text to their end.
fn is_prose(file: &File, name: &str, extension: &str) -> bool {
    let bytes = file.bytes;
    const ENDS: &[&str] = &["md", "rst", "adoc", "css", "map", "sf"];
    const NAMES: &[&str] = &[
        "manifest.mf",
        "pom.xml",
        "pom.properties",
        "authors",
        "dependencies",
        "changelog",
        "readme",
        "readme.txt",
        // What Helm says once a chart is installed.
        "notes.txt",
        "[content_types].xml",
        ".rels",
    ];
    ENDS.contains(&extension)
        || NAMES.contains(&name)
        || material::extension::is_cose_manifest(file)
        || LICENCES.contains(&name) && licence::is_one(bytes)
        || PACKAGES.contains(&name)
        // With places that Helm's own tools fill in.
        || name.ends_with(".md.gotmpl")
        || [".d.ts", ".d.mts", ".d.cts"]
            .iter()
            .any(|end| name.ends_with(end))
        // Types for Python, whose code is in another file.
        || extension == "pyi"
        || name.ends_with(".deps.json")
        || extension == "xml" && is_documentation(bytes)
        || matches!(extension, "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8") && is_manual(bytes)
}

/// Manual pages begin with an instruction for the program that prints them.
fn is_manual(bytes: &[u8]) -> bool {
    [&b".\\\""[..], b"'\\\"", b".TH ", b".Dd ", b".so "]
        .iter()
        .any(|start| bytes.starts_with(start))
}

/// Code in text, by its first line or the end of its name.
fn script(bytes: &[u8], name: &str, extension: &str) -> Option<&'static str> {
    if name == "jenkinsfile" {
        return Some("source code is not read yet");
    }
    Some(match extension {
        "pyx" | "pxd" | "pxi" => "Cython is not read yet",
        "go" | "java" | "kt" | "kts" | "scala" | "groovy" | "gradle" | "cs" | "csx" | "fs"
        | "fsx" | "vb" | "c" | "h" | "cc" | "cxx" | "cpp" | "hpp" | "m" | "mm" | "swift" | "r"
        | "jl" | "ex" | "exs" | "erl" | "clj" | "cljc" | "dart" | "sql" | "jsp" | "cshtml"
        | "razor" | "astro" | "sc" | "sbt" | "cljs" | "cljr" | "bb" | "gvy" | "gy" | "gsh" => {
            "source code is not read yet"
        }
        "sh" | "bash" | "zsh" | "ksh" | "csh" | "fish" | "ps1" | "psm1" | "psd1" | "bat"
        | "cmd" | "vbs" | "bas" | "wsf" | "awk" | "tcl" => SCRIPT,
        _ if bytes.starts_with(b"#!") => SCRIPT,
        _ => return None,
    })
}

const SCRIPT: &str = "scripts are not read yet";

fn is_kotlin(name: &str) -> bool {
    name.ends_with(".kt") || name.ends_with(".kts")
}

/// Whatever isn't known for certain to be something else is unknown here, and so
/// reported as not read.
fn kind(file: &File) -> Kind {
    if file.bytes.starts_with(b"Microsoft C/C++ MSF 7.00\r\n") {
        return Kind::Other("Windows PDB symbols are not read");
    }
    let bytes = file.bytes;
    if settings::is_vault(bytes) {
        return Kind::Settings(settings::Format::Vault);
    }
    let word = |at: usize| Some(u16::from_be_bytes(bytes.get(at..at + 2)?.try_into().ok()?));
    // A Mach-O file for several processors starts with the same four bytes,
    // followed by a small count where a class has its version.
    let class = bytes.starts_with(&[0xca, 0xfe, 0xba, 0xbe]);
    if class && word(6).is_some_and(|major| major >= 45) {
        return Kind::Java;
    }
    if native::is_program(bytes) {
        return if dotnet::is_assembly(bytes) {
            Kind::Dotnet
        } else if go::is_program(bytes) {
            Kind::Go
        } else {
            launcher(file).unwrap_or(Kind::Native)
        };
    }
    if java::dex::is_dex(bytes) {
        return Kind::Android;
    }
    if plist::is_binary(bytes) {
        return Kind::Plist;
    }
    if dart::is_unfinished(bytes) {
        return Kind::Dart;
    }
    if native::wasm::is_wasm(bytes) {
        return Kind::Wasm;
    }
    let name = file.name().to_ascii_lowercase();
    // One that is compressed by itself was unpacked, and goes by the name before.
    let name = [".gz", ".zst"]
        .iter()
        .find_map(|end| name.strip_suffix(end))
        .unwrap_or(&name);
    let extension = name.rsplit_once('.').map_or("", |(_, extension)| extension);
    if extension == "tasty" && bytes.starts_with(&[0x5c, 0xa1, 0xab, 0x1f]) {
        return match java::tasty(file) {
            Ok(true) => Kind::Other("has Scala code whose calls are not read"),
            Ok(false) => Kind::Inert,
            Err(reason) => Kind::Other(reason),
        };
    }
    if extension == "beam" || beam::is_beam(bytes) {
        return Kind::Beam;
    }
    if matches!(extension, "ex" | "exs" | "erl" | "hrl") {
        return Kind::BeamSource;
    }
    if matches!(extension, "app" | "rel")
        && beam::release_manifest(extension, bytes)
        && settings::is_text(bytes)
    {
        return Kind::Inert;
    }
    if extension == "appup"
        || extension == "boot" && beam::release_boot(bytes)
        || matches!(name, "sys.config" | "vm.args")
    {
        return Kind::Other("Erlang release metadata or settings are not read yet");
    }
    if extension == "ez" {
        return Kind::Other("is not an OTP application archive that can be read");
    }
    if bytes.is_empty() && extension != "py" {
        return Kind::Inert;
    }
    if extension == "sol" {
        return Kind::SoliditySource;
    }
    if extension == "zig" {
        return Kind::ZigSource;
    }
    if extension == "rs" {
        return Kind::RustSource;
    }
    if name == "cargo.toml" {
        return Kind::RustManifest;
    }
    if let Some(what) = scripts::compiled(bytes) {
        return Kind::Other(what);
    }
    if let Some((language, form)) = scripts::language(bytes, name, extension) {
        return Kind::Shared(language, form);
    }
    let is_text = settings::is_text(bytes);
    // Some of it says that it is for a shell, which then starts Python.
    match extension {
        "pyc" | "pyo" => return Kind::PythonCompiled,
        "ipynb" => return Kind::Notebook,
        _ if python::is_source(bytes, extension) => return Kind::Python,
        _ => {}
    }
    // Lists of packages set nothing, whatever is in their names, and what npm
    // is told about one has a reader of its own.
    let is_package = name == "package.json" || PACKAGES.contains(&name);
    let is_package = is_package || name.ends_with(".deps.json");
    let is_package = is_package || scripts::is_about(file.path, name);
    let is_text = is_text || settings::is_wide(file.path, bytes);
    if let Some(format) = settings::format(file.path, bytes)
        .filter(|format| (is_text || *format == settings::Format::Toml) && !is_package)
    {
        return Kind::Settings(format);
    }
    if is_text && native::source::is_source(bytes, extension) {
        return Kind::NativeSource;
    }
    // Code comes first, since it can begin like anything else.
    let declares = [".d.ts", ".d.mts", ".d.cts"]
        .iter()
        .any(|end| name.ends_with(end));
    if !declares || bytes.starts_with(b"#!") {
        if node::is_script(bytes, extension) {
            return Kind::Script;
        }
        if let Some(what) = script(bytes, name, extension) {
            return Kind::Other(what);
        }
    }
    if let Some(kind) = android::kind(bytes, name, is_text) {
        return Kind::AndroidPart(kind);
    }
    if is_text && python::is_about_package(file.path, bytes) {
        return Kind::PythonPackage;
    }
    let is_inert = if is_text {
        // The linker of GNU takes these for a library.
        let is_script = extension == "so" && bytes.starts_with(b"/* GNU ld script");
        is_script || is_prose(file, name, extension)
    } else {
        is_system_data(bytes, file.path)
            || is_media(bytes, extension)
            || is_about_code(bytes, extension)
            || android::is_inert(bytes, name)
    };
    if is_inert {
        let is_map = [".js.map", ".mjs.map", ".cjs.map"];
        return match is_text && is_map.iter().any(|end| name.ends_with(end)) {
            true => Kind::Map,
            false => Kind::Inert,
        };
    }
    if name == "package.json" && is_text {
        return Kind::Package;
    }
    match extension {
        "class" => Kind::Other("is not a class that can be read"),
        // Archives are opened before, and programs told by their first bytes.
        "jar" | "war" | "ear" | "aar" | "zip" | "whl" | "nupkg" | "apk" | "exe" | "dll" | "so"
        | "dylib" | "tar" | "gz" | "tgz" | "zst" | "deb" | "rpm" => {
            Kind::Other("is not what its name says it is")
        }
        "html" | "htm" | "xhtml" | "svg" | "vue" | "svelte" if is_text => Kind::Page,
        "html" | "htm" | "xhtml" | "svg" => Kind::Other("is a page that is not text"),
        _ if is_text
            && !matches!(
                extension,
                "go" | "java" | "kt" | "kts" | "cs" | "vb" | "fs" | "fsx"
            )
            && settings::is_java_arguments(name, bytes) =>
        {
            Kind::Settings(settings::Format::JavaArguments)
        }
        _ if is_text => Kind::Text,
        _ => Kind::Unknown,
    }
}

/// The small program that comes with .NET to start another. Its text can be put
/// into any file, so by itself it shows nothing: what it starts has to be there.
fn launcher(file: &File) -> Option<Kind> {
    let bytes = file.bytes;
    if !dotnet::is_launcher(bytes) || bundle::places(bytes).len() != 1 {
        return None;
    }
    let (files, wrong) = bundle::files(bytes);
    if wrong.is_none() && files.iter().any(|file| file.name.ends_with(".dll")) {
        return Some(Kind::Launcher { packed: true });
    }
    // The name of the assembly beside it is written into it.
    let name = format!("{}.dll\0", without_end(file.name()));
    let named = files.is_empty() && crate::contains(bytes, name.as_bytes());
    named.then_some(Kind::Launcher { packed: false })
}

/// What .NET compilers write about an assembly's members.
fn is_documentation(bytes: &[u8]) -> bool {
    let start = &bytes[..bytes.len().min(512)];
    crate::contains(start, b"<doc>") && crate::contains(start, b"<assembly>")
}

/// How many archives with one of these endings the file is in: a jar in a jar
/// is a dependency.
fn archives(path: &str, endings: &[&str]) -> usize {
    path.rsplit("!/")
        .skip(1)
        .filter(|archive| endings.iter().any(|ending| archive.ends_with(ending)))
        .count()
}
