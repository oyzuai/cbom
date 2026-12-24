//! What stands between an artifact and a finding in it: the layers, packages and
//! programs, each with the digest that its own build would give it. That is how
//! the bill of an image and the bill of a jar in it are told to be about the same
//! jar.

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeSet, HashMap},
    fmt::Write,
    io::{self, Read},
};

/// What the paths may take. An artifact with more in it than this has no digest
/// for the rest.
const MAX_KEPT: usize = 64 << 20;

/// Every archive and program that was opened, by its path.
#[derive(Default)]
pub struct Contents {
    known: HashMap<String, Content>,
    kept: usize,
    /// How many files were found in others.
    pub inside: u64,
}

pub struct Content {
    /// `None` when two files have the same path.
    sha256: Option<String>,
    /// Of what was in it, for a compressed file. An image names its layers by
    /// both.
    unpacked: Option<String>,
    is_program: bool,
}

impl Contents {
    /// What is known by this path, which is then free for what is read next.
    pub fn take(&mut self, path: &str) -> Option<Content> {
        let content = self.known.remove(path)?;
        self.kept -= size(path);
        Some(content)
    }

    pub fn add(&mut self, path: &str, content: Content) {
        if self.kept + size(path) <= MAX_KEPT && !self.known.contains_key(path) {
            self.kept += size(path);
            self.known.insert(path.to_owned(), content);
        }
    }

    /// A file that was read from its start to its end. `inner` is what was read
    /// by the same path meanwhile, and `before` what was there already.
    pub fn read(&mut self, path: &str, sha256: String, before: Option<Content>) {
        let mut content = match self.take(path) {
            // It was compressed.
            Some(inner) => Content {
                unpacked: inner.unpacked.or(inner.sha256),
                is_program: inner.is_program,
                sha256: Some(sha256),
            },
            None => Content::new(sha256, false),
        };
        if before.is_some() {
            (content.sha256, content.unpacked) = (None, None);
        }
        self.add(path, content);
    }

    /// Those that a finding is in, without the artifact itself.
    pub fn answer(&self, artifact: &str, findings: &Value) -> Vec<Value> {
        let lists = findings.as_object().into_iter().flat_map(|all| all.values());
        let occurrences = lists
            .flat_map(|list| list.as_array().into_iter().flatten())
            .flat_map(|finding| finding["occurrences"].as_array().into_iter().flatten());
        let mut used = BTreeSet::new();
        for location in occurrences.filter_map(|place| place["location"].as_str()) {
            let ends = location.match_indices("!/").map(|(at, _)| at);
            used.extend(ends.map(|at| &location[..at]));
            // A class or a certificate is nothing that is built by itself.
            if self.known.get(location).is_some_and(|content| content.is_program) {
                used.insert(location);
            }
        }
        let used = used.into_iter().filter(|path| *path != artifact);
        used.map(|path| {
            let content = self.known.get(path);
            let is_program = content.is_some_and(|content| content.is_program);
            let kind = if is_program { "program" } else { "archive" };
            let mut out = json!({"path": path, "kind": kind});
            if let Some(content) = content {
                for (key, digest) in [
                    ("sha256", &content.sha256),
                    ("unpacked_sha256", &content.unpacked),
                ] {
                    if let Some(digest) = digest {
                        out[key] = json!(digest);
                    }
                }
            }
            out
        })
        .collect()
    }
}

impl Content {
    pub fn new(sha256: String, is_program: bool) -> Self {
        Self {
            sha256: Some(sha256),
            unpacked: None,
            is_program,
        }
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

pub fn hex(digest: &[u8]) -> String {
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

    /// The digest of everything, also of what nobody has read yet.
    pub fn finish(mut self) -> io::Result<Option<String>> {
        if self.hasher.is_some() {
            io::copy(&mut self, &mut io::sink())?;
        }
        Ok(self.hasher.map(|hasher| hex(hasher.finalize().as_slice())))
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
