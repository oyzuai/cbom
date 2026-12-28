//! WebAssembly: modules, and components with modules in them, as files or packed
//! into a script. Its instructions are read only for the numbers in them, so that
//! ones of a newer version change nothing.
//!
//! https://webassembly.github.io/spec/core/binary/modules.html

use super::{super::rust, *};

const BROKEN: &str = "is WebAssembly that could not be read to its end";
const OWN_CODE: &str =
    "has WebAssembly with code of its own, and of the cryptography in that only what a known name or a fixed table shows is told";
const BY_HOST: &str =
    "asks what runs it for cryptography, and which algorithm that is gets chosen when it runs";
/// What it takes to look at even the smallest one.
const ONE: usize = 4096;
/// Components can be in components.
const MAX_NESTED: usize = 16;

/// Where a module was found.
#[derive(Clone, Copy)]
pub(in crate::crypto) struct From {
    /// How sure it is that what it takes from others is used.
    pub used: Evidence,
    /// The line of a script that it is packed into.
    pub line: Option<u32>,
}

pub(in crate::crypto) fn is_wasm(bytes: &[u8]) -> bool {
    bytes.starts_with(b"\0asm")
}

pub(in crate::crypto) fn read(into: &mut Cryptography, file: &File, from: From) {
    let bytes = file.bytes;
    let mut module = Module::default();
    if module.sections(bytes, 0, file.budget).is_none() {
        let is_spent = file.budget.is_spent();
        into.missed(file.path, if is_spent { crate::SPENT } else { BROKEN });
    }
    let place = |evidence, symbol: &str| Occurrence {
        evidence,
        location: file.path.to_owned(),
        line: from.line,
        symbol: super::super::name(symbol),
        caller: None,
        source: None,
    };
    let mut own: Vec<Algorithm> = Vec::new();
    for (names, evidence) in [(&module.calls, from.used), (&module.has, Evidence::Linked)] {
        for name in names {
            let is_own = evidence == Evidence::Linked;
            match function(name) {
                Some(Meaning::Uses(all)) => {
                    for (algorithm, function) in all {
                        // That it is there says nothing of what it is used for.
                        let function = function.filter(|_| !is_own);
                        into.found(algorithm, function, place(evidence, name));
                        own.extend(is_own.then_some(algorithm));
                    }
                }
                Some(Meaning::Tls(version)) => {
                    let finding = into.found(tls(), None, place(evidence, name));
                    finding.versions.extend(version);
                }
                Some(Meaning::Unread(what)) => into.missed(file.path, what),
                Some(Meaning::Control | Meaning::Version(_)) => into.missed(file.path, VERSIONS),
                Some(Meaning::Chooses(..) | Meaning::Later) => into.missed(file.path, LATER),
                None if is_own => {
                    for part in parts(name) {
                        if let Some(algorithm) = implementation(part).or_else(|| offered(part)) {
                            into.found(algorithm, None, place(evidence, name));
                            own.push(algorithm);
                        }
                    }
                }
                None => {}
            }
        }
    }
    if module.asks_host {
        into.missed(file.path, BY_HOST);
    }
    let code: usize = module.code.iter().map(|range| range.len()).sum();
    // A script can have a great many small ones in it.
    if file.budget.spend(ONE + bytes.len() + code).is_none() {
        return into.missed(file.path, crate::SPENT);
    }
    let mut found = by_marks(&marks::find_in_wasm(
        bytes,
        &module.code,
        own.iter().map(|algorithm| algorithm.name),
    ));
    not_told(&mut found, &own);
    if !rust::module(into, file, from.line, &found) {
        for algorithm in found {
            into.found(algorithm, None, place(Evidence::Linked, "constants"));
        }
    }
    // Names of files that are left out by that would be missing in silence.
    if file.budget.is_spent() {
        into.missed(file.path, crate::SPENT);
    }
    if own.is_empty() {
        if let Some(library) = built_in(bytes) {
            into.missed(
                file.path,
                format!("has {library} built in, and which of it is used can't be told"),
            );
        }
    }
    if code > 0 {
        into.missed(file.path, OWN_CODE);
    }
}

/// The words of a name that can say what a function does: all of a name in C, and
/// each part of a path in Rust or C++, also where the compiler joined them with
/// their lengths.
fn parts(name: &str) -> Vec<&str> {
    let joined = name.strip_prefix("_ZN");
    let Some(mut rest) = joined.map(|rest| rest.strip_prefix('K').unwrap_or(rest)) else {
        return name.split("::").collect();
    };
    let mut parts = Vec::new();
    loop {
        let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
        let length = rest[..digits].parse().unwrap_or(0);
        let Some((part, after)) = rest[digits..].split_at_checked(length) else {
            return parts;
        };
        if part.is_empty() {
            return parts;
        }
        parts.push(part);
        rest = after;
    }
}

/// What packages for JavaScript call the functions they offer, and no program
/// has for something else.
fn offered(name: &str) -> Option<Algorithm> {
    const NAMES: &[(&str, &str)] = &[
        ("argon2_hash", "Argon2"),
        ("argon2_verify", "Argon2"),
        ("argon2d", "Argon2"),
        ("argon2i", "Argon2"),
        ("argon2id", "Argon2"),
        ("bcrypt", "bcrypt"),
        ("pbkdf2", "PBKDF2"),
        ("scrypt", "scrypt"),
        ("siphash", "SipHash"),
        ("xchacha20", "ChaCha20"),
        ("xsalsa20", "Salsa20"),
        ("xsalsa20_xor", "Salsa20"),
    ];
    let name = name.trim_start_matches('_').to_ascii_lowercase();
    let known = NAMES.iter().find(|(offered, _)| *offered == name)?;
    named(known.1)
}

/// What is read of a module, or of all modules in a component.
#[derive(Default)]
struct Module {
    /// Functions it takes from others.
    calls: BTreeSet<String>,
    /// Its own, that it offers or has a name for.
    has: BTreeSet<String>,
    /// Where its code is.
    code: Vec<std::ops::Range<usize>>,
    asks_host: bool,
    /// How many functions the module that is read takes from others. Those come
    /// first in its list.
    imported: usize,
}

impl Module {
    /// `None` if it ends too early, or asks for too much work.
    fn sections(&mut self, all: &[u8], start: usize, budget: &crate::Budget) -> Option<()> {
        self.nested(all, start..all.len(), 0, budget)
    }

    fn nested(
        &mut self,
        all: &[u8],
        within: std::ops::Range<usize>,
        depth: usize,
        budget: &crate::Budget,
    ) -> Option<()> {
        let bytes = all.get(within.clone())?;
        // The version, and whether it is a component.
        let is_component = match bytes.get(..8)? {
            [0, b'a', b's', b'm', _, _, 0, 0] => false,
            [0, b'a', b's', b'm', _, _, 1, 0] => true,
            _ => return None,
        };
        self.imported = 0;
        let mut rest = Rest(&bytes[8..]);
        while !rest.0.is_empty() {
            budget.spend(1)?;
            let kind = rest.byte()?;
            let length = rest.number()?;
            let at = within.end - rest.0.len();
            let content = rest.take(length)?;
            match (is_component, kind) {
                (true, 1 | 4) => {
                    (depth < MAX_NESTED).then_some(())?;
                    self.nested(all, at..at + length, depth + 1, budget)?;
                }
                (true, _) => {}
                (false, 0) => self.custom(Rest(content), budget)?,
                (false, 2) => self.imports(Rest(content), budget)?,
                (false, 7) => self.exports(Rest(content), budget)?,
                (false, 10) if length > 1 => self.code.push(at..at + length),
                _ => {}
            }
        }
        Some(())
    }

    fn imports(&mut self, mut rest: Rest, budget: &crate::Budget) -> Option<()> {
        for _ in 0..rest.number()? {
            let module = rest.name(budget)?;
            let name = rest.name(budget)?;
            match rest.byte()? {
                // A function, and one whose type is exact.
                0 | 0x20 => {
                    rest.number()?;
                    self.imported += 1;
                    self.asks_host |= module.starts_with(b"wasi_ephemeral_crypto");
                    keep(&mut self.calls, name);
                }
                // A table: what is in it, and its limits.
                1 => {
                    rest.kind()?;
                    rest.limits()?;
                }
                2 => rest.limits()?,
                3 => {
                    rest.kind()?;
                    rest.byte()?;
                }
                4 => {
                    rest.byte()?;
                    rest.number()?;
                }
                _ => return None,
            }
        }
        Some(())
    }

    fn exports(&mut self, mut rest: Rest, budget: &crate::Budget) -> Option<()> {
        for _ in 0..rest.number()? {
            let name = rest.name(budget)?;
            let kind = rest.byte()?;
            rest.number()?;
            if kind == 0 {
                keep(&mut self.has, name);
            }
        }
        Some(())
    }

    /// Of the parts that tools add, the one with the names of its functions. A
    /// module runs also with a broken one, and then only the names are lost.
    fn custom(&mut self, mut rest: Rest, budget: &crate::Budget) -> Option<()> {
        if rest.name(budget)? != b"name" {
            return Some(());
        }
        while !rest.0.is_empty() {
            let kind = rest.byte()?;
            let length = rest.number()?;
            let mut names = Rest(rest.take(length)?);
            if kind != 1 {
                continue;
            }
            for _ in 0..names.number()? {
                let index = names.number()?;
                let name = names.name(budget)?;
                if index >= self.imported {
                    keep(&mut self.has, name);
                }
            }
        }
        Some(())
    }
}

/// Names that can't be one that is known are not kept.
fn keep(names: &mut BTreeSet<String>, name: &[u8]) {
    const LONGEST: usize = 1024;
    let Some(name) = std::str::from_utf8(name)
        .ok()
        .filter(|name| name.len() <= LONGEST)
    else {
        return;
    };
    let is_known = function(name).is_some()
        || parts(name)
            .iter()
            .any(|part| implementation(part).or_else(|| offered(part)).is_some());
    if is_known {
        names.insert(name.to_owned());
    }
}

struct Rest<'a>(&'a [u8]);

impl<'a> Rest<'a> {
    fn byte(&mut self) -> Option<u8> {
        let (first, rest) = self.0.split_first()?;
        self.0 = rest;
        Some(*first)
    }

    fn take(&mut self, length: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(length)?;
        self.0 = rest;
        Some(taken)
    }

    /// A number without a sign, in groups of seven bits.
    fn number(&mut self) -> Option<usize> {
        let mut value = 0_u64;
        for group in 0..10 {
            let byte = self.byte()?;
            value |= u64::from(byte & 0x7f).checked_shl(group * 7)?;
            if byte < 0x80 {
                return usize::try_from(value).ok();
            }
        }
        None
    }

    fn name(&mut self, budget: &crate::Budget) -> Option<&'a [u8]> {
        let length = self.number()?;
        // Each is looked up in several lists.
        budget.spend(64 + length.min(self.0.len()))?;
        self.take(length)
    }

    /// The type of a value. One for references can name what it refers to.
    fn kind(&mut self) -> Option<()> {
        if matches!(self.byte()?, 0x63 | 0x64) {
            self.number()?;
        }
        Some(())
    }

    fn limits(&mut self) -> Option<()> {
        let flags = self.byte()?;
        self.number()?;
        if flags & 1 != 0 {
            self.number()?;
        }
        if flags & 8 != 0 {
            self.number()?;
        }
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_path_is_read_by_its_parts() {
        assert_eq!(
            parts("sha2::sha256::compress"),
            ["sha2", "sha256", "compress"]
        );
        assert_eq!(
            parts("_ZN4sha26sha2568compress17h0123456789abcdefE"),
            ["sha2", "sha256", "compress", "h0123456789abcdef"]
        );
        assert_eq!(parts("_ZN9é"), Vec::<&str>::new());
        assert_eq!(parts("_ZN2é1a"), ["é", "a"]);
        assert_eq!(parts("sha256_init"), ["sha256_init"]);
    }

    #[test]
    fn what_is_offered_has_a_known_name() {
        for name in [
            "argon2_hash",
            "argon2d",
            "argon2i",
            "argon2id",
            "bcrypt",
            "pbkdf2",
        ] {
            assert!(offered(name).is_some(), "{name}");
        }
        for name in [
            "_scrypt",
            "siphash",
            "xchacha20",
            "xsalsa20",
            "xsalsa20_xor",
        ] {
            assert!(offered(name).is_some(), "{name}");
        }
        assert!(offered("scrypted").is_none());
    }
}
