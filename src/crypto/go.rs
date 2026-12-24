//! Go programs. Each one carries the names of its functions for stack traces,
//! also when it was stripped, and the linker drops what can't be reached. A
//! name that is there is code the program can run.

mod program;
mod source;
mod table;

use super::{
    algorithms::{curve, hash, hmac, named, size, ssh, tls, Algorithm},
    Cryptography, Evidence, File, Occurrence,
};
use aho_corasick::AhoCorasick;
use program::{Program, Use};
pub(super) use source::{finish, module, read as source, Later};
use std::{
    collections::{BTreeSet, HashMap},
    sync::LazyLock,
};
use table::{CIPHERS, CURVES, FUNCTIONS, MODES, PACKAGES, REGISTERED, SSH, TLS};

/// In every Go program, so without it the names were taken out.
const NAMES: &str = "runtime.main";
/// Before the version and the list of modules.
const BUILD: &[u8] = b"\xff Go buildinf:";

/// Everything that is looked for, in this order.
static WANTED: LazyLock<Vec<&'static str>> = LazyLock::new(|| {
    let functions = FUNCTIONS.iter().map(|(function, ..)| *function);
    let modes = MODES.iter().map(|(function, ..)| *function);
    let curves = CURVES.iter().map(|(function, _)| *function);
    functions
        .chain(modes)
        .chain(curves)
        .chain(TLS.iter().copied())
        .chain(SSH.iter().copied())
        .chain([NAMES])
        .collect()
});
static SEARCH: LazyLock<AhoCorasick> =
    LazyLock::new(|| AhoCorasick::new(WANTED.iter()).expect("the names are fixed and few"));

pub(super) fn is_program(bytes: &[u8]) -> bool {
    crate::contains(bytes, BUILD)
}

/// What the program says about its own build.
struct Build {
    /// Such as 27 for Go 1.27.
    minor: Option<u32>,
    /// The path of the project's own module.
    module: Option<String>,
    /// Settings that change the defaults of the standard library.
    debug: String,
}

impl Build {
    fn read(bytes: &[u8]) -> Self {
        Self::texts(bytes).unwrap_or(Self {
            minor: None,
            module: None,
            debug: String::new(),
        })
    }

    /// The version and the modules, each with its length before it. That is
    /// how Go writes them since 1.18.
    fn texts(bytes: &[u8]) -> Option<Self> {
        let at = AhoCorasick::new([BUILD]).ok()?.find(bytes)?.start();
        let info = bytes.get(at..)?;
        if info.get(15)? & 2 == 0 {
            return None;
        }
        let mut rest = info.get(32..)?;
        let mut text = || {
            let mut length = 0_usize;
            for shift in (0..28).step_by(7) {
                let (byte, after) = rest.split_first()?;
                rest = after;
                length |= usize::from(byte & 0x7f) << shift;
                if byte & 0x80 == 0 {
                    let (text, after) = rest.split_at_checked(length)?;
                    rest = after;
                    return Some(String::from_utf8_lossy(text).into_owned());
                }
            }
            None
        };
        let version = text()?;
        let modules = text().unwrap_or_default();
        let line = |key: &str| modules.lines().find_map(|line| line.strip_prefix(key));
        let minor = version.split("go1.").nth(1).and_then(|rest| {
            let digits = rest.split(|c: char| !c.is_ascii_digit()).next()?;
            digits.parse().ok()
        });
        Some(Self {
            minor,
            module: line("mod\t").and_then(|rest| Some(rest.split('\t').next()?.to_owned())),
            debug: line("build\tDefaultGODEBUG=")
                .unwrap_or_default()
                .to_owned(),
        })
    }

    /// The key exchanges that TLS offers when the program doesn't choose.
    fn groups(&self) -> Vec<&'static str> {
        let mut groups = vec!["X25519", "P-256", "P-384", "P-521"];
        let off = |setting: &str| self.debug.split(',').any(|set| set == setting);
        match self.minor {
            Some(24..) if !off("tlsmlkem=0") => {
                groups.push("X25519MLKEM768");
                if self.minor >= Some(26) && !off("tlssecpmlkem=0") {
                    groups.extend(["SecP256r1MLKEM768", "SecP384r1MLKEM1024"]);
                }
            }
            Some(23) if !off("tlskyber=0") => groups.push("X25519Kyber768Draft00"),
            _ => {}
        }
        groups
    }

    /// Whose code a function is.
    fn whose(&self, function: &str) -> Whose {
        let package = package(function);
        let own = self.module.as_deref().is_some_and(|module| {
            let rest = package.strip_prefix(module);
            rest.is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        });
        if own || package == "main" {
            Whose::Own
        } else if package
            .split('/')
            .next()
            .is_some_and(|first| first.contains('.'))
        {
            Whose::Dependency
        } else {
            Whose::Standard
        }
    }
}

#[derive(Clone, Copy, PartialEq)]
enum Whose {
    Own,
    Dependency,
    Standard,
}

/// `github.com/a/b` of `github.com/a/b.(*Type).Method[...]`. A method that is
/// there because a type is part of another has a second path behind its first.
fn package(function: &str) -> &str {
    // What the compiler makes for a type is part of the type's package.
    let function = ["type:.eq.", "type:.hash.", "go:"]
        .iter()
        .find_map(|start| function.strip_prefix(start))
        .unwrap_or(function);
    // The types it is made for have packages of their own.
    let function = function.split('[').next().unwrap_or(function);
    let mut end = 0;
    for (index, part) in function.split('/').enumerate() {
        // Only the name of the host may have a dot and go on.
        let host = index == 0 && function.len() > part.len() && !part.starts_with("main.");
        match part.find(['.', '(']) {
            Some(dot) if !host => return &function[..end + dot],
            _ => end += part.len() + 1,
        }
    }
    function
}

/// Whether a function only runs to set up its package.
fn sets_up(function: &str) -> bool {
    let package = package(function);
    let Some(rest) = function.strip_prefix(package) else {
        return false;
    };
    let rest = rest.trim_start_matches('.');
    rest == "init" || rest.starts_with("init.") || rest.starts_with("map.init")
}

fn presence(bytes: &[u8]) -> Vec<bool> {
    let mut present = vec![false; WANTED.len()];
    for found in SEARCH.find_overlapping_iter(bytes) {
        // Only the whole name counts: `aes.NewCipher`, not `aes.NewCipherX`.
        // The standard library keeps its own copy of x/crypto in `vendor/`.
        let before = &bytes[..found.start()];
        let whole = before.last() == Some(&0) || before.ends_with(b"\0vendor/");
        // One that takes types has them behind its name.
        if whole && matches!(bytes.get(found.end()), Some(&(0 | b'['))) {
            present[found.pattern().as_usize()] = true;
        }
    }
    present
}

pub(super) fn read(into: &mut Cryptography, file: &File) -> Result<(), &'static str> {
    let present = presence(file.bytes);
    if present.last() != Some(&true) {
        return Err("the names of its Go functions were taken out");
    }
    let build = Build::read(file.bytes);
    if build.minor.is_none() {
        into.missed(
            file.path,
            "doesn't say which Go built it, so its names may have been changed",
        );
    }
    let program = Program::read(file.bytes, file.budget);
    let mut callers: HashMap<usize, Vec<Use>> = HashMap::new();
    let mut in_data = vec![true; WANTED.len()];
    if let Some(program) = &program {
        let uses = program.uses(&WANTED);
        in_data = uses.in_data;
        for used in uses.uses {
            let own = package(WANTED[used.wanted]) == package(used.caller);
            if !own && !(sets_up(used.caller) && REGISTERED.contains(&WANTED[used.wanted])) {
                callers.entry(used.wanted).or_default().push(used);
            }
        }
        packages(into, file, program, &build);
        if program
            .functions()
            .any(|name| name == "x_cgo_init" || name.starts_with("_cgo_"))
        {
            into.missed(file.path, "the C code linked into it is not read yet");
        }
    } else {
        into.missed(file.path, "which of its code uses what could not be told");
    }
    let seen = Seen {
        file,
        build: &build,
        present: &present,
        callers: &callers,
        in_data: &in_data,
        traced: program.is_some(),
    };
    seen.functions(into);
    seen.modes(into);
    seen.protocols(into);
    Ok(())
}

/// What was learned about each wanted function.
struct Seen<'a, 'b> {
    file: &'a File<'a>,
    build: &'a Build,
    present: &'a [bool],
    callers: &'a HashMap<usize, Vec<Use<'b>>>,
    in_data: &'a [bool],
    traced: bool,
}

impl<'b> Seen<'_, 'b> {
    /// The places a function is used from, best evidence only for each caller.
    fn places(&self, index: usize) -> Vec<(Occurrence, Option<&Use<'b>>)> {
        let symbol = WANTED[index];
        let mut out = Vec::new();
        for used in self.callers.get(&index).into_iter().flatten() {
            let evidence = match self.build.whose(used.caller) {
                Whose::Own => Evidence::OwnCall,
                Whose::Dependency => Evidence::DependencyCall,
                Whose::Standard => continue,
            };
            let mut place = self.place(evidence, symbol, Some(used.caller.to_owned()));
            place.source = used.source.map(|(file, line)| format!("{file}:{line}"));
            out.push((place, Some(used)));
        }
        if out.is_empty() {
            let used = self.callers.contains_key(&index) || self.in_data[index];
            let only_registered = REGISTERED.contains(&symbol) && !(self.traced && used);
            let evidence = if only_registered {
                Evidence::LibraryName
            } else {
                Evidence::Linked
            };
            // One of the standard library's own functions, to show the way.
            let callers = self.callers.get(&index).into_iter().flatten();
            let caller = callers.map(|used| used.caller.to_owned()).min();
            out.push((self.place(evidence, symbol, caller), None));
        }
        out
    }

    fn place(&self, evidence: Evidence, symbol: &str, caller: Option<String>) -> Occurrence {
        Occurrence {
            evidence,
            location: self.file.path.to_owned(),
            line: None,
            symbol: symbol.to_owned(),
            caller,
            source: None,
        }
    }

    /// The one thing of these that belongs to a use of something else: the only
    /// one in the same function, or the last one before it.
    fn belonging(&self, to: &Use, of: &[(&str, &'static str)]) -> Option<&'static str> {
        let mut near: Vec<_> = of
            .iter()
            .filter_map(|(function, name)| {
                let index = WANTED.iter().position(|wanted| wanted == function)?;
                Some((self.callers.get(&index)?, *name))
            })
            .flat_map(|(uses, name)| uses.iter().map(move |used| (used, name)))
            .filter(|(used, _)| used.caller == to.caller)
            .map(|(used, name)| (used.at, name))
            .collect();
        near.sort_unstable();
        let (_, first) = near.first()?;
        if near.iter().all(|(_, name)| name == first) {
            return Some(first);
        }
        let before = near.iter().rev().find(|(at, _)| *at <= to.at);
        before.map(|(_, name)| *name)
    }

    /// The digest that is handed over in the line of a call, as in
    /// `hmac.New(sha256.New, key)`.
    fn digest(&self, to: &Use) -> Option<&'static str> {
        let source = to.source?;
        let mut all = FUNCTIONS
            .iter()
            .enumerate()
            .filter(|(index, (_, name, _))| {
                hash(name).is_some()
                    && self
                        .callers
                        .get(index)
                        .into_iter()
                        .flatten()
                        .any(|used| used.caller == to.caller && used.source == Some(source))
            });
        let (_, (_, name, _)) = all.next()?;
        all.all(|(_, (_, other, _))| other == name).then_some(*name)
    }

    fn functions(&self, into: &mut Cryptography) {
        for (index, (symbol, name, function)) in FUNCTIONS.iter().enumerate() {
            if !self.present[index] {
                continue;
            }
            let algorithm = named(name).expect("the table names known algorithms");
            for (place, used) in self.places(index) {
                let parameter = used.and_then(|used| match *symbol {
                    "crypto/rsa.GenerateKey" => {
                        let bits = used
                            .numbers
                            .iter()
                            .rev()
                            .find(|(argument, _)| *argument == 2)?;
                        size(bits.1).filter(|_| bits.1 >= 512)
                    }
                    "crypto/ecdsa.GenerateKey" => self.belonging(used, CURVES),
                    _ if matches!(*name, "HMAC" | "HKDF" | "PBKDF2") => self.digest(used),
                    _ => None,
                });
                let own = parameter.filter(|_| *name == "HMAC").and_then(hmac);
                let algorithm = own.unwrap_or_else(|| algorithm.with(parameter));
                into.found(algorithm, *function, place);
            }
        }
        // A curve by itself is a key exchange when it comes from crypto/ecdh.
        for (at, (symbol, on)) in CURVES.iter().enumerate() {
            let index = FUNCTIONS.len() + MODES.len() + at;
            if !symbol.starts_with("crypto/ecdh.") || !self.present[index] {
                continue;
            }
            let algorithm = match curve(on) {
                Some(on) => named("ECDH").map(|ecdh| ecdh.with(Some(on))),
                None => named(on),
            };
            for (place, _) in self.places(index) {
                into.found(algorithm.expect("known curves"), None, place);
            }
        }
    }

    fn modes(&self, into: &mut Cryptography) {
        let linked: Vec<_> = CIPHERS
            .iter()
            .filter(|(function, _)| {
                let index = WANTED.iter().position(|wanted| wanted == function);
                index.is_some_and(|index| self.present[index])
            })
            .collect();
        for (at, (_, mode, function)) in MODES.iter().enumerate() {
            let index = FUNCTIONS.len() + at;
            if !self.present[index] {
                continue;
            }
            for (place, used) in self.places(index) {
                let cipher =
                    used.and_then(|used| self.belonging(used, CIPHERS))
                        .or(match linked[..] {
                            [(_, only)] => Some(*only),
                            _ => None,
                        });
                let known: Option<Algorithm> = cipher.and_then(named);
                match known {
                    Some(cipher) => {
                        into.found(cipher.in_mode(mode), *function, place);
                    }
                    // The standard library's own use is that of TLS and keys.
                    None if place.evidence == Evidence::Linked => {}
                    None => {
                        let unknown = named("Unknown cipher").expect("it has a row");
                        into.found(unknown.in_mode(mode), *function, place);
                    }
                }
            }
        }
    }

    fn protocols(&self, into: &mut Cryptography) {
        let start = FUNCTIONS.len() + MODES.len() + CURVES.len();
        for (protocol, first, count) in [
            (tls(), start, TLS.len()),
            (ssh(), start + TLS.len(), SSH.len()),
        ] {
            // Without the handshake nothing can speak it.
            if !self.present[first] {
                continue;
            }
            let mut any = false;
            for index in (first + 1..first + count).filter(|index| self.present[*index]) {
                for (place, _) in self.places(index) {
                    if place.evidence != Evidence::Linked {
                        into.found(protocol, None, place);
                        any = true;
                    }
                }
            }
            if !any {
                let place = self.place(Evidence::Linked, WANTED[first], None);
                into.found(protocol, None, place);
            }
            if protocol == tls() {
                let finding = into.findings.entry(protocol).or_default();
                finding.groups.extend(self.build.groups());
            }
        }
    }
}

/// Words in the path of a package that brings cryptography of its own.
const TELLING: &[&str] = &[
    "aes",
    "bls12381",
    "blake2b",
    "blake2s",
    "blake3",
    "blst",
    "bn256",
    "chacha20",
    "circl",
    "crypto",
    "curve25519",
    "dilithium",
    "ecdsa",
    "ed25519",
    "edwards25519",
    "kyber",
    "md5",
    "mldsa",
    "mlkem",
    "openpgp",
    "pgp",
    "ristretto255",
    "rsa",
    "secp256k1",
    "sha1",
    "sha256",
    "sha3",
    "sm2",
    "sm3",
    "sm4",
    "sphincs",
    "x25519",
];

/// These use the cryptography of others, which is found where it is.
const HELPERS: &[&str] = &[
    "github.com/ProtonMail/go-crypto/openpgp",
    "github.com/golang-jwt/jwt",
    "go.step.sm/crypto",
    "github.com/cloudflare/circl/internal",
    "github.com/cloudflare/circl/math",
    "github.com/cloudflare/circl/pke/kyber",
    "github.com/cloudflare/circl/simd",
    "golang.org/x/crypto/acme",
    "golang.org/x/crypto/cryptobyte",
    "golang.org/x/crypto/ocsp",
    "golang.org/x/crypto/openpgp",
    "golang.org/x/crypto/ssh",
    "golang.org/x/net",
    "golang.org/x/oauth2",
    "golang.org/x/sys",
    "golang.org/x/text",
];

/// Packages that bring one algorithm of their own are known by their path, and
/// others that sound like cryptography are named as not known.
/// Whether a dependency's name says that it is about cryptography, and it isn't
/// one that is known.
fn may_bring_its_own(package: &str) -> bool {
    static KNOWN: LazyLock<BTreeSet<&str>> = LazyLock::new(|| {
        let all = WANTED.iter().map(|name| self::package(name));
        all.chain(PACKAGES.iter().map(|(path, _)| *path)).collect()
    });
    let is_standard = !package.split('/').next().unwrap_or(package).contains('.');
    let telling = package
        .split(['/', '-', '_'])
        .skip(1)
        .any(|part| TELLING.contains(&part));
    telling
        && !is_standard
        && !HELPERS.iter().any(|helper| package.starts_with(helper))
        && !package.contains("/internal/")
        && !KNOWN.iter().any(|known| known.starts_with(package))
}

fn packages(into: &mut Cryptography, file: &File, program: &Program, build: &Build) {
    let (mut found, mut unknown) = (BTreeSet::new(), BTreeSet::new());
    let mut last = "";
    for function in program.functions() {
        let package = package(function);
        if package == last || sets_up(function) {
            continue;
        }
        last = package;
        if let Some((_, name)) = PACKAGES.iter().find(|(path, _)| *path == package) {
            found.insert((package, *name));
            continue;
        }
        // Those of the standard library are only reached through its public
        // ones, and the project's own code calls what is known.
        if build.whose(function) == Whose::Dependency && may_bring_its_own(package) {
            unknown.insert(package);
        }
    }
    for (package, name) in found {
        let place = Occurrence {
            evidence: Evidence::Linked,
            location: file.path.to_owned(),
            line: None,
            symbol: package.to_owned(),
            caller: None,
            source: None,
        };
        into.found(
            named(name).expect("the table names known algorithms"),
            None,
            place,
        );
    }
    // A package within another one is a part of it.
    let whole: Vec<_> = unknown
        .iter()
        .filter(|package| {
            !unknown.iter().any(|other| {
                package
                    .strip_prefix(other)
                    .is_some_and(|rest| rest.starts_with('/'))
            })
        })
        .copied()
        .collect();
    if !whole.is_empty() {
        let more = whole.len().saturating_sub(8);
        let mut names = whole[..whole.len() - more].join(", ");
        if more > 0 {
            names = format!("{names} and {more} more");
        }
        into.missed(
            file.path,
            format!("has packages that may bring cryptography of their own: {names}"),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_function_names_a_known_algorithm() {
        for (function, name, _) in FUNCTIONS {
            assert!(named(name).is_some(), "{function}: {name}");
        }
        for (_, name) in CIPHERS.iter().chain(PACKAGES) {
            assert!(named(name).is_some(), "{name}");
        }
    }

    #[test]
    fn a_function_belongs_to_its_package() {
        for (function, expected) in [
            ("main.main", "main"),
            ("crypto/tls.(*Conn).Read", "crypto/tls"),
            (
                "github.com/a/b/v2.New[go.shape.int/x.y]",
                "github.com/a/b/v2",
            ),
        ] {
            assert_eq!(package(function), expected);
        }
        assert!(sets_up("crypto/sha256.init.0"));
        assert!(!sets_up("main.initialise"));
    }
}
