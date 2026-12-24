//! The cryptography in built files: which algorithms their code asks for, which
//! certificates and keys lie among them, and which settings name any. It never
//! judges them.
//!
//! A finding of the kind `algorithm` or `protocol` is `{kind, name, primitive,
//! family, parameter, mode, paddings, functions, groups, groups_from, versions,
//! seen,
//! occurrences: [{evidence, location, symbol, caller}]}`. A `certificate` has
//! `{kind, name, subject, issuer, serial, not_before, not_after, fingerprint,
//! algorithms, seen, occurrences}` and a `key` has `{kind, name, type,
//! algorithm, encrypted, seen, occurrences}`. What wasn't seen is left out.
//! Nothing of a private key is ever written but what kind it is.

mod algorithms;
mod dotnet;
mod go;
mod java;
mod material;
mod settings;

use crate::{bundle, Detector, File, Outcome, State};
use algorithms::Algorithm;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

/// How many places of one finding are named. `seen` counts them all.
const MAX_OCCURRENCES: usize = 20;
/// How many places are told apart, so that a hostile file can't fill memory.
const MAX_SEEN: usize = 100_000;
const MAX_CERTIFICATES: usize = 5_000;

/// How sure a finding is that the program uses the algorithm.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
enum Evidence {
    /// The project's own code asks for it.
    OwnCall,
    /// Code of a dependency inside the artifact asks for it.
    DependencyCall,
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
            Self::Linked => "linked",
            Self::Certificate => "certificate",
            Self::LibraryName => "library-name",
        }
    }
}

/// One place an algorithm was seen.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Debug)]
struct Occurrence {
    evidence: Evidence,
    location: String,
    /// The function, class or certificate that was named.
    symbol: String,
    /// The code that asks for it, where that can be told.
    caller: Option<String>,
}

#[derive(Default, Debug)]
struct Places(BTreeSet<Occurrence>);

impl Places {
    fn add(&mut self, place: Occurrence) {
        if self.0.len() < MAX_SEEN {
            self.0.insert(place);
        }
    }

    fn render(&self, out: &mut Value) {
        out["seen"] = json!(self.0.len());
        let places = self.0.iter().take(MAX_OCCURRENCES).map(|place| {
            let mut out = json!({"evidence": place.evidence.word(), "location": place.location,
                "symbol": place.symbol});
            if let Some(caller) = &place.caller {
                out["caller"] = json!(caller);
            }
            out
        });
        out["occurrences"] = places.collect();
    }
}

#[derive(Default, Debug)]
struct Finding {
    /// CycloneDX crypto functions. Empty when none could be told.
    functions: BTreeSet<&'static str>,
    paddings: BTreeSet<&'static str>,
    /// The key exchanges a protocol offers.
    groups: BTreeSet<&'static str>,
    /// The versions of a protocol that the code names.
    versions: BTreeSet<&'static str>,
    places: Places,
}

impl Finding {
    fn render(&self, algorithm: Algorithm) -> Value {
        let kind = match algorithm.primitive {
            Some(_) => "algorithm",
            None => "protocol",
        };
        let mut out = json!({"kind": kind, "name": algorithm.full_name()});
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
        for (key, values) in [
            ("functions", &self.functions),
            ("paddings", &self.paddings),
            ("groups", &self.groups),
            ("versions", &self.versions),
        ] {
            if !values.is_empty() {
                out[key] = json!(values);
            }
        }
        if !self.groups.is_empty() {
            out["groups_from"] = json!("default");
        }
        self.places.render(&mut out);
        out
    }
}

/// Finds the cryptography in one artifact at a time.
#[derive(Default)]
pub struct Cryptography {
    findings: BTreeMap<Algorithm, Finding>,
    /// By fingerprint.
    certificates: BTreeMap<String, (material::Certificate, Places)>,
    /// By name, what it is, and whether a password protects it.
    keys: BTreeMap<(String, &'static str, bool), Places>,
    /// The names of the artifact's dependencies, in lower case, to tell their
    /// code from the project's own.
    packages: BTreeSet<String>,
    /// Archives with Java code that chooses an algorithm when it runs, and the
    /// names of algorithms in their code, which it may choose from.
    chosen_later: BTreeSet<String>,
    choices: BTreeMap<String, BTreeSet<(Algorithm, Occurrence)>>,
    read: usize,
    /// How many files each reason kept from being read, and the first of them.
    unread: BTreeMap<String, (usize, String)>,
}

/// What a file is to this detector.
enum Kind {
    Go,
    Java,
    Dotnet,
    /// It only starts the code in other files.
    Launcher,
    /// Text that might be, or hold, keys or settings.
    Text,
    /// Bytes in no known format, unless they are a certificate or key.
    Unknown,
    /// Code that can't be read, by what it is.
    Other(&'static str),
    /// Pictures, fonts, documentation: nothing that runs or sets anything.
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

    fn found(
        &mut self,
        algorithm: Algorithm,
        function: Option<&'static str>,
        place: Occurrence,
    ) -> &mut Finding {
        let finding = self.findings.entry(algorithm).or_default();
        finding
            .functions
            .extend(function.or(algorithm.only_function()));
        finding.places.add(place);
        finding
    }

    fn is_empty(&self) -> bool {
        self.findings.is_empty() && self.certificates.is_empty() && self.keys.is_empty()
    }

    fn missed(&mut self, path: &str, reason: impl Into<String>) {
        let entry = self
            .unread
            .entry(reason.into())
            .or_insert_with(|| (0, path.to_owned()));
        entry.0 += 1;
    }
}

impl Detector for Cryptography {
    fn name(&self) -> &'static str {
        "cryptography"
    }

    fn version(&self) -> &'static str {
        "2"
    }

    fn covers(&self) -> &'static [&'static str] {
        &["go", "java", "dotnet", "certificates", "keys"]
    }

    fn context(&self) -> Value {
        json!(self.packages)
    }

    fn begin(&mut self) {
        let packages = std::mem::take(&mut self.packages);
        *self = Self {
            packages,
            ..Self::default()
        };
    }

    fn file(&mut self, file: &File) {
        let read = match kind(file) {
            Kind::Inert | Kind::Launcher => return,
            Kind::Go => go::read(self, file),
            Kind::Java => java::read(self, file),
            Kind::Dotnet => dotnet::read(self, file),
            // Text without a word of it isn't what an answer rests on: a
            // package of unread code with a list of its files is not read.
            Kind::Text => {
                settings::read(self, file);
                material::embedded(self, file);
                return;
            }
            Kind::Unknown => material::binary(self, file),
            Kind::Other(what) => Err(what),
        };
        match read {
            Ok(()) => self.read += 1,
            Err(reason) => self.missed(file.path, reason),
        }
        // Certificates and keys can be written into any program.
        material::embedded(self, file);
    }

    fn unread(&mut self, path: &str, reason: &str) {
        self.missed(path, reason);
    }

    fn finish(&mut self) -> Outcome {
        java::choices(self);
        let parts: Vec<_> = self
            .unread
            .iter()
            .map(|(reason, (count, first))| match count {
                1 => format!("{first}: {reason}"),
                _ => format!("{count} files, such as {first}: {reason}"),
            })
            .collect();
        let (state, reason) = match (self.read, parts.is_empty()) {
            (0, true) if self.is_empty() => (
                State::Covered,
                Some("It holds no code, and nothing in it names cryptography.".to_owned()),
            ),
            (_, true) => (State::Covered, None),
            (0, false) if self.is_empty() => (State::NotCovered, None),
            (_, false) => (State::Partial, None),
        };
        let mut findings: Vec<_> = self
            .findings
            .iter()
            .map(|(algorithm, finding)| finding.render(*algorithm))
            .collect();
        for (fingerprint, (certificate, places)) in &self.certificates {
            let mut out = certificate.render(fingerprint);
            places.render(&mut out);
            findings.push(out);
        }
        for ((algorithm, what, encrypted), places) in &self.keys {
            let words = what.replace('-', " ");
            let mut out = json!({"kind": "key", "name": format!("{algorithm} {words}"),
                "type": what, "algorithm": algorithm, "encrypted": encrypted});
            places.render(&mut out);
            findings.push(out);
        }
        Outcome {
            state,
            reason,
            parts,
            findings,
        }
    }
}

/// Files that carry no code and no settings, by what they are called. Only
/// names that leave no doubt are here: a file that is wrongly in this list is
/// one that nobody is told about.
const INERT: &[&str] = &[
    // Pictures, sound and type.
    "png",
    "jpg",
    "jpeg",
    "gif",
    "bmp",
    "ico",
    "icns",
    "webp",
    "svg",
    "woff",
    "woff2",
    "ttf",
    "otf",
    "eot",
    "mp3",
    "mp4",
    "wav",
    "ogg",
    "webm", // Documentation.
    "md",
    "rst",
    "adoc",
    "html",
    "htm",
    "css",
    "pdf",
    "1",
    "3",
    "5",
    "7",
    "8",
    // What compilers write about code that is itself in another file.
    "pdb",
    "map",
    "sf",
    "kotlin_module",
    "d.ts",
    "tasty",
    "sjsir",
];
const INERT_NAMES: &[&str] = &[
    "manifest.mf",
    "pom.xml",
    "pom.properties",
    "license",
    "license.txt",
    "notice",
    "notice.txt",
    "copying",
    "authors",
    "dependencies",
    "changelog",
    "readme",
    "readme.txt",
    // Lists of packages with a digest for each.
    "package-lock.json",
    "[content_types].xml",
    ".rels",
    ".signature.p7s",
];

fn kind(file: &File) -> Kind {
    let bytes = file.bytes;
    let word = |at: usize| Some(u16::from_be_bytes(bytes.get(at..at + 2)?.try_into().ok()?));
    // A Mach-O file for several processors starts with the same four bytes,
    // followed by a small count where a class has its version.
    let class = bytes.starts_with(&[0xca, 0xfe, 0xba, 0xbe]);
    if class && word(6).is_some_and(|major| major >= 45) {
        return Kind::Java;
    }
    let native = class
        || bytes.starts_with(b"\x7fELF")
        || bytes.starts_with(&[0xcf, 0xfa, 0xed, 0xfe])
        || bytes.starts_with(&[0xce, 0xfa, 0xed, 0xfe]);
    if native || bytes.starts_with(b"MZ") {
        return if dotnet::is_assembly(bytes) {
            Kind::Dotnet
        } else if go::is_program(bytes) {
            Kind::Go
        } else if bundle::place(bytes).is_some() && dotnet::is_launcher(bytes) {
            Kind::Launcher
        } else {
            Kind::Other("native code is not read yet")
        };
    }
    if bytes.starts_with(b"dex\n") {
        return Kind::Other("Android code is not read yet");
    }
    if bytes.starts_with(b"\0asm") {
        return Kind::Other("WebAssembly is not read yet");
    }
    let name = file.name().to_ascii_lowercase();
    let extension = name.rsplit_once('.').map_or("", |(_, extension)| extension);
    match extension {
        "ts" if name.ends_with(".d.ts") => return Kind::Inert,
        "js" | "mjs" | "cjs" | "jsx" => return Kind::Other("JavaScript is not read yet"),
        "ts" | "tsx" | "mts" => return Kind::Other("TypeScript is not read yet"),
        "py" | "pyc" => return Kind::Other("Python is not read yet"),
        "rs" => return Kind::Other("Rust source is not read yet"),
        "rb" => return Kind::Other("Ruby is not read yet"),
        "php" => return Kind::Other("PHP is not read yet"),
        "go" | "java" | "kt" | "scala" | "groovy" | "cs" | "fs" | "vb" | "c" | "h" | "cc"
        | "cpp" | "hpp" | "swift" | "pl" | "pm" | "lua" => {
            return Kind::Other("source code is not read yet")
        }
        "class" => return Kind::Other("is not a class that can be read"),
        // Archives are opened before, and programs told by their first bytes.
        "jar" | "war" | "ear" | "aar" | "zip" | "whl" | "nupkg" | "apk" | "exe" | "dll" | "so"
        | "dylib" | "tar" | "gz" | "tgz" | "zst" | "deb" | "rpm" => {
            return Kind::Other("is not what its name says it is")
        }
        _ => {}
    }
    if bytes.is_empty()
        || INERT.contains(&extension)
        || INERT_NAMES.contains(&name.as_str())
        || name.ends_with(".deps.json")
        || (extension == "xml" && is_documentation(bytes))
    {
        return Kind::Inert;
    }
    if settings::is_text(bytes) {
        Kind::Text
    } else {
        Kind::Unknown
    }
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
