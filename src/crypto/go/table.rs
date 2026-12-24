//! What is known about Go, from `knowledge/go.json`: the functions of the
//! standard library, golang.org/x/crypto and a few packages that bring their
//! own implementation, and what TLS offers when nobody chooses.

use serde_json::Value;
use std::sync::LazyLock;

type Name = &'static str;
type Pairs = LazyLock<Vec<(Name, Name)>>;
/// Function, algorithm or mode, and what calling it does.
type Rows = LazyLock<Vec<(Name, Name, Option<Name>)>>;
type Names = LazyLock<Vec<Name>>;

static KNOWLEDGE: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../../../knowledge/go.json")).expect("the tests read it")
});
/// The newest release of each line that the watch checked.
static CHECKED: LazyLock<Value> = LazyLock::new(|| {
    serde_json::from_str(include_str!("../../../knowledge/checked.json"))
        .expect("the tests read it")
});

fn list(value: &'static Value) -> impl Iterator<Item = &'static Value> {
    value.as_array().expect("this is a list").iter()
}

fn text(value: &'static Value) -> Name {
    value.as_str().expect("this is text")
}

fn names(part: &str) -> Vec<Name> {
    list(&KNOWLEDGE[part]).map(text).collect()
}

fn pairs(part: &str) -> Vec<(Name, Name)> {
    let rows = list(&KNOWLEDGE[part]);
    rows.map(|row| (text(&row[0]), text(&row[1]))).collect()
}

fn rows(part: &str) -> Vec<(Name, Name, Option<Name>)> {
    let rows = list(&KNOWLEDGE[part]);
    rows.map(|row| (text(&row[0]), text(&row[1]), row[2].as_str()))
        .collect()
}

pub(super) static FUNCTIONS: Rows = LazyLock::new(|| rows("functions"));

/// Go's own code brings these into most programs, so that they are there means
/// nothing. Only a call from elsewhere does.
pub(super) static ONLY_CALLED: Names = LazyLock::new(|| names("only_called"));

/// Packages of hashes give these to `crypto.RegisterHash` when a program
/// starts, whether it hashes anything or not.
pub(super) static REGISTERED: Names = LazyLock::new(|| names("registered"));

/// These take any block cipher. Which one it is shows in the same function.
pub(super) static MODES: Rows = LazyLock::new(|| rows("modes"));
pub(super) static CIPHERS: Pairs = LazyLock::new(|| pairs("ciphers"));

/// Curves are chosen by calling one of these.
pub(super) static CURVES: Pairs = LazyLock::new(|| pairs("curves"));

/// Who calls these uses TLS. The first is in every program that can.
pub(super) static TLS: Names = LazyLock::new(|| names("tls"));
pub(super) static SSH: Names = LazyLock::new(|| names("ssh"));

/// Packages that are one algorithm.
pub(super) static PACKAGES: Pairs = LazyLock::new(|| pairs("packages"));

/// What says nothing about an algorithm, or always stands beside something
/// that does. The file has the reason for each. A newer Go can have others.
pub(super) static NOTHING: Names = LazyLock::new(|| {
    let all = KNOWLEDGE["nothing"].as_object().expect("this has reasons");
    all.values().flat_map(list).map(text).collect()
});

/// A key exchange that TLS offers when the program doesn't choose.
pub(super) struct Offer {
    pub(super) group: Name,
    /// The first and the last Go that does, such as 24 for Go 1.24.
    from: Option<u64>,
    until: Option<u64>,
    /// Settings that leave it out, such as `tlsmlkem=0`.
    unless: Vec<Name>,
}

impl Offer {
    /// A program that doesn't say its version could be of any before those
    /// that added something.
    pub(super) fn is_made(&self, minor: Option<u32>, is_set: impl Fn(&str) -> bool) -> bool {
        let minor = u64::from(minor.unwrap_or(0));
        self.from.is_none_or(|from| minor >= from)
            && self.until.is_none_or(|until| minor <= until)
            && !self.unless.iter().any(|setting| is_set(setting))
    }
}

pub(super) static OFFERS: LazyLock<Vec<Offer>> = LazyLock::new(|| {
    let offers = list(&KNOWLEDGE["offers"]);
    offers
        .map(|offer| Offer {
            group: text(&offer["group"]),
            from: offer["from"].as_u64(),
            until: offer["until"].as_u64(),
            unless: list(&offer["unless"]).map(text).collect(),
        })
        .collect()
});

/// A release of Go 1, in the order they come out.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub(super) struct Release {
    pub(super) minor: u32,
    stage: Stage,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Stage {
    Beta(u32),
    Candidate(u32),
    Patch(u32),
    /// Built from its source at some later time.
    Development,
}

impl Release {
    /// Reads `go1.27.5`, `go1.28rc1`, `go1.27.5 X:some-experiment` and
    /// `devel go1.28-0a1b2c`.
    pub(super) fn read(version: &str) -> Option<Self> {
        let (before, rest) = version.split_once("go1.")?;
        let number = |text: &str| {
            let end = text.find(|c: char| !c.is_ascii_digit());
            text[..end.unwrap_or(text.len())].parse::<u32>().ok()
        };
        let minor = number(rest)?;
        let after = rest.trim_start_matches(|c: char| c.is_ascii_digit());
        let stage = if before.contains("devel") || after.starts_with("-devel") {
            Stage::Development
        } else if let Some(patch) = after.strip_prefix('.') {
            Stage::Patch(number(patch)?)
        } else if let Some(candidate) = after.strip_prefix("rc") {
            Stage::Candidate(number(candidate)?)
        } else if let Some(beta) = after.strip_prefix("beta") {
            Stage::Beta(number(beta)?)
        } else {
            Stage::Patch(0)
        };
        Some(Self { minor, stage })
    }

    /// What nobody has checked yet about this one.
    pub(super) fn unchecked(self) -> Option<Unchecked> {
        static KNOWN: LazyLock<Vec<Release>> = LazyLock::new(|| {
            let known = list(&CHECKED["go"]);
            known
                .map(|one| Release::read(&format!("go{}", text(one))).expect("it is a release"))
                .collect()
        });
        self.beyond(&KNOWN)
    }

    fn beyond(self, known: &[Self]) -> Option<Unchecked> {
        let newest = known.iter().max()?;
        match known.iter().find(|one| one.minor == self.minor) {
            Some(same) if self <= *same => None,
            // A candidate says little about what comes out in the end.
            Some(same) if matches!(same.stage, Stage::Patch(_)) => Some(Unchecked::Patch(*same)),
            None if self < *newest => None,
            _ => Some(Unchecked::Line(*newest)),
        }
    }
}

impl std::fmt::Display for Release {
    fn fmt(&self, out: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(out, "Go 1.{}", self.minor)?;
        match self.stage {
            Stage::Beta(number) => write!(out, "beta{number}"),
            Stage::Candidate(number) => write!(out, "rc{number}"),
            Stage::Patch(number) => write!(out, ".{number}"),
            Stage::Development => write!(out, " from its source"),
        }
    }
}

/// Up to where something was checked, for a release that is newer.
#[derive(PartialEq, Debug)]
pub(super) enum Unchecked {
    /// Only a later patch of a line that was.
    Patch(Release),
    /// The newest one of all.
    Line(Release),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_release_is_held_against_what_was_checked() {
        let release = |version| Release::read(version).unwrap();
        let known = ["go1.26.12", "go1.27.5", "go1.28rc1"].map(release);
        let (patch, line) = (Unchecked::Patch, Unchecked::Line);
        for (version, expected) in [
            ("go1.18", None),
            ("go1.26.12", None),
            ("go1.26.13", Some(patch(known[0]))),
            ("go1.27rc2", None),
            ("go1.27", None),
            ("go1.27.5 X:nodwarf5", None),
            ("go1.27.6-custom", Some(patch(known[1]))),
            ("devel go1.27-0a1b2c Mon", Some(patch(known[1]))),
            ("go1.28beta1", None),
            ("go1.28rc2", Some(line(known[2]))),
            ("go1.28.0", Some(line(known[2]))),
            ("go1.28-devel_0a1b2c", Some(line(known[2]))),
            ("go1.29.1", Some(line(known[2]))),
        ] {
            assert_eq!(release(version).beyond(&known), expected, "{version}");
        }
        for version in ["", "go1.", "go2.1", "go1.27.", "go1.99999999999", "unknown"] {
            assert_eq!(Release::read(version), None, "{version}");
        }
    }

    #[test]
    fn the_knowledge_has_no_unknown_part() {
        let parts = KNOWLEDGE.as_object().unwrap().keys();
        let parts: Vec<_> = parts.map(String::as_str).collect();
        let expected =
            "ciphers curves functions modes nothing offers only_called packages registered ssh tls";
        assert_eq!(parts.join(" "), expected);
        for offer in list(&KNOWLEDGE["offers"]) {
            for part in offer.as_object().unwrap().keys() {
                assert!(
                    ["group", "from", "until", "unless"].contains(&&**part),
                    "{part}"
                );
            }
        }
        for part in ["functions", "modes", "ciphers", "curves", "packages"] {
            let mut seen = std::collections::BTreeSet::new();
            for (name, ..) in rows(part) {
                assert!(seen.insert(name), "{name} is there twice");
            }
        }
        assert!(CHECKED["go"]
            .as_array()
            .is_some_and(|known| !known.is_empty()));
    }
}
