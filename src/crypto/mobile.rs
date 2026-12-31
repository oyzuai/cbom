//! Source of the languages that apps for phones and Macs are written in, and
//! that no other reader has: Dart and Swift. They write most things alike, so
//! they share all but what their libraries call things.

mod address;
mod checks;
mod code;
mod dart;
mod outline;
mod swift;
mod uses;

pub(super) use dart::{pubspec, read as dart, Later as DartLater};
pub(super) use swift::{project, read as swift, Later as SwiftLater};

use super::{algorithms::Algorithm, Cryptography, Occurrence};
use crate::shortened;
use uses::Found;

/// Which of the two a file is in.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Language {
    Dart,
    Swift,
}

const CHOSEN: &str = "an algorithm is chosen when it runs";
const BROKEN: &str = "is source that can't be parsed";

pub(super) fn finish(into: &mut Cryptography) {
    dart::finish(into);
    swift::finish(into);
}

/// Reports what a use was found to be.
fn settle(into: &mut Cryptography, found: &Found, place: Occurrence) {
    for text in &found.unknown {
        let text = shortened(text, 64);
        into.missed(
            &place.location,
            format!("asks for the algorithm {text:?}, which is not known"),
        );
    }
    if found.is_open {
        into.missed(&place.location, CHOSEN);
    }
    if let Some(reason) = found.reason {
        into.missed(&place.location, reason);
    }
    for algorithm in &found.algorithms {
        let functions = found.functions.iter().map(|it| Some(*it));
        let fits = functions.filter(|function| fits(algorithm, function.unwrap_or("")));
        let mut fits: Vec<_> = fits.collect();
        if fits.is_empty() {
            fits.push(None);
        }
        for function in fits {
            let finding = into.found(*algorithm, function, place.clone());
            finding.versions.extend(found.version);
        }
    }
}

/// Whether an algorithm can do this. A signature with SHA-256 in it signs, and
/// the hash only makes a digest.
fn fits(algorithm: &Algorithm, function: &str) -> bool {
    match algorithm.primitive {
        Some("hash" | "mac" | "kdf") => false,
        Some("signature") => matches!(function, "sign" | "verify" | "keygen"),
        Some("key-agree") => matches!(function, "keyderive" | "keygen"),
        Some("block-cipher" | "stream-cipher" | "ae" | "pke") => {
            matches!(function, "encrypt" | "decrypt" | "keygen")
        }
        _ => true,
    }
}
