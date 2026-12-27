//! What stands between an artifact and a finding in it: the layers, packages and
//! programs, each with the digest that its own build would give it. That is how
//! the bill of an image and the bill of a jar in it are told to be about the same
//! jar.

use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fmt::Write,
    io::{self, Read},
};

/// What the paths may take. An artifact with more in it than this doesn't list
/// the rest. Where its findings are still says it.
const MAX_KEPT: usize = 64 << 20;
/// Archives are not opened as deep as this, and a name can look like many.
const MAX_AROUND: usize = 32;

/// Every archive and program that was opened, by its path.
#[derive(Default, serde::Serialize, serde::Deserialize)]
pub struct Contents {
    #[serde(with = "crate::wire::path_keys")]
    known: HashMap<String, Content>,
    kept: usize,
    peak: usize,
    /// How many files were found in others.
    pub inside: u64,
}

#[derive(serde::Serialize, serde::Deserialize)]
pub struct Content {
    /// `None` when it isn't certain, such as for two files with the same path.
    sha256: Option<String>,
    /// Of what was in it, for a compressed file. An image names its layers by
    /// both.
    unpacked: Option<String>,
    is_program: bool,
}

impl Contents {
    pub(crate) fn absorb(&mut self, other: Self) -> Option<()> {
        let Self {
            known,
            kept,
            peak,
            inside,
        } = other;
        if self.kept + peak > MAX_KEPT || known.keys().any(|path| self.known.contains_key(path)) {
            return None;
        }
        self.peak = self.peak.max(self.kept + peak);
        self.kept += kept;
        self.inside += inside;
        self.known.extend(known);
        Some(())
    }

    /// What is known by this path, which is then free for what is read next.
    pub fn take(&mut self, path: &str) -> Option<Content> {
        let content = self.known.remove(path)?;
        self.kept -= size(path);
        Some(content)
    }

    /// The digest of an archive, and of what was in it if it was compressed.
    pub fn digests(&self, path: &str) -> Option<(&str, Option<&str>)> {
        let content = self.known.get(path)?;
        Some((content.sha256.as_deref()?, content.unpacked.as_deref()))
    }

    pub fn add(&mut self, path: &str, content: Content) {
        if self.kept + size(path) <= MAX_KEPT && !self.known.contains_key(path) {
            self.kept += size(path);
            self.peak = self.peak.max(self.kept);
            self.known.insert(path.to_owned(), content);
        }
    }

    /// A file was read. `sha256` is there when it was read as a stream, and
    /// `before` is what had the same path earlier.
    pub fn read(&mut self, path: &str, sha256: Option<String>, before: Option<Content>) {
        let inner = self.take(path);
        let content = match (inner, sha256) {
            // What a compressed file has in it was read by the same path.
            (Some(inner), Some(sha256)) => Some(Content {
                unpacked: inner.unpacked.or(inner.sha256),
                is_program: inner.is_program,
                sha256: Some(sha256),
            }),
            (None, Some(sha256)) => Some(Content::new(sha256, false)),
            (inner, None) => inner,
        };
        let content = match (content, before) {
            (Some(one), Some(other)) => Some(Content {
                sha256: None,
                unpacked: None,
                is_program: one.is_program && other.is_program,
            }),
            (content, before) => content.or(before),
        };
        if let Some(content) = content {
            self.add(path, content);
        }
    }

    /// Those that a finding is in, without the artifact itself.
    pub fn answer(&self, artifact: &str, findings: &Value) -> Vec<Value> {
        let lists = findings.as_object().into_iter().flat_map(Map::values);
        let occurrences = lists
            .flat_map(|list| list.as_array().into_iter().flatten())
            .flat_map(|finding| finding["occurrences"].as_array().into_iter().flatten());
        let locations: BTreeSet<_> = occurrences
            .filter_map(|place| place["location"].as_str())
            .collect();
        let mut used = BTreeMap::new();
        for location in locations {
            for path in around(location).filter(|path| *path != artifact) {
                if let Some(content) = self.known.get(path) {
                    // A class or a certificate is nothing that is built by itself.
                    if path.len() < location.len() || content.is_program {
                        used.insert(path, content);
                    }
                }
            }
        }
        used.into_iter()
            .map(|(path, content)| content.answer(path))
            .collect()
    }
}

/// The paths of all that can be around a finding, from the outermost on, and
/// where it is itself.
pub fn around(location: &str) -> impl DoubleEndedIterator<Item = &str> {
    let ends = location.match_indices("!/").map(|(at, _)| at);
    let ends: Vec<_> = ends.take(MAX_AROUND).chain([location.len()]).collect();
    ends.into_iter().map(|end| &location[..end])
}

impl Content {
    pub fn new(sha256: String, is_program: bool) -> Self {
        Self {
            sha256: Some(sha256),
            unpacked: None,
            is_program,
        }
    }

    fn answer(&self, path: &str) -> Value {
        let kind = if self.is_program {
            "program"
        } else {
            "archive"
        };
        let mut out = json!({"path": path, "kind": kind});
        for (key, digest) in [
            ("sha256", &self.sha256),
            ("unpacked_sha256", &self.unpacked),
        ] {
            if let Some(digest) = digest {
                out[key] = json!(digest);
            }
        }
        out
    }
}

fn size(path: &str) -> usize {
    path.len() + size_of::<(String, Content)>() + 2 * 64
}

/// Whether this is something a system can run or load.
pub fn is_program(bytes: &[u8]) -> bool {
    const STARTS: &[&[u8]] = &[
        b"\x7fELF",
        b"MZ",
        b"\xfe\xed\xfa\xce",
        b"\xfe\xed\xfa\xcf",
        b"\xce\xfa\xed\xfe",
        b"\xcf\xfa\xed\xfe",
        b"\0asm",
    ];
    STARTS.iter().any(|start| bytes.starts_with(start))
}

pub fn sha256(bytes: &[u8]) -> String {
    hex(Sha256::digest(bytes).as_slice())
}

pub(crate) fn hex(digest: &[u8]) -> String {
    digest.iter().fold(String::new(), |mut out, byte| {
        let _ = write!(out, "{byte:02x}");
        out
    })
}

/// Makes a digest of what is read through it, unless it is told not to.
pub struct Hashed<R> {
    input: R,
    hasher: Option<Sha256>,
}

impl<R: Read> Hashed<R> {
    pub fn new(input: R) -> Self {
        Self {
            input,
            hasher: Some(Sha256::new()),
        }
    }

    pub fn stop(&mut self) {
        self.hasher = None;
    }

    /// The digest of everything, also of what nobody has read yet. `None` if that
    /// can't be read to the end.
    pub fn finish(mut self) -> Option<String> {
        if self.hasher.is_some() {
            io::copy(&mut self, &mut io::sink()).ok()?;
        }
        Some(hex(self.hasher?.finalize().as_slice()))
    }
}

impl<R: Read> Read for Hashed<R> {
    fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
        let count = self.input.read(into)?;
        if let Some(hasher) = &mut self.hasher {
            hasher.update(&into[..count]);
        }
        Ok(count)
    }
}
