//! Opens an artifact, and every archive inside it, and shows each file to the
//! detectors. Nothing is ever run or written to disk.
//!
//! What it opens is untrusted. All limits count bytes and files, never time, so
//! the same artifact always gives the same answer, and reaching one is reported
//! as something that wasn't read.

use crate::{archive, bundle, Detector, File, State};
use serde_json::{json, Value};
use std::{
    cell::Cell,
    io::{self, Cursor, Read},
    path::Path,
};

/// How much of one artifact is read.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// The largest single file. Archives other than tars count as one.
    pub file: u64,
    /// Everything read. A file in an archive counts again for each archive it
    /// is in, since it is read out of each.
    pub total: u64,
    /// What is in memory at one time, with archives in archives.
    pub held: u64,
    pub files: usize,
    /// Archives in archives, such as a class in a jar in a jar in an image
    /// layer. A compressed file counts as an archive.
    pub depth: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            file: 512 << 20,
            total: 32 << 30,
            held: 1 << 30,
            files: 1_000_000,
            depth: 8,
        }
    }
}

const PAST_LIMIT: &str = "is past the limit on what is read of one artifact";
const DAMAGED: &str = "is damaged, so the rest of it could not be read";

/// Show one artifact, a file or a folder, to the detectors. `name` begins every
/// location in the answer.
pub fn artifact(
    path: &Path,
    name: &str,
    detectors: &mut [&mut dyn Detector],
    limits: Limits,
) -> Value {
    run(name, detectors, limits, |walk| walk.top(path, name))
}

/// The same for an artifact in memory.
pub fn bytes(
    bytes: &[u8],
    name: &str,
    detectors: &mut [&mut dyn Detector],
    limits: Limits,
) -> Value {
    run(name, detectors, limits, |walk| {
        walk.stream(name, &mut Cursor::new(bytes), 0)
    })
}

fn run(
    name: &str,
    detectors: &mut [&mut dyn Detector],
    limits: Limits,
    read: impl FnOnce(&mut Walk) -> io::Result<()>,
) -> Value {
    let left = Cell::new(limits.total);
    let mut walk = Walk {
        detectors,
        limits,
        left: &left,
        held: 0,
        files: 0,
    };
    for detector in walk.detectors.iter_mut() {
        detector.begin();
    }
    if read(&mut walk).is_err() {
        walk.unread(name, walk.why("could not be read"));
    }
    walk.answer()
}

struct Walk<'a, 'b> {
    detectors: &'a mut [&'b mut dyn Detector],
    limits: Limits,
    /// How many more bytes may be read.
    left: &'a Cell<u64>,
    held: u64,
    files: usize,
}

/// Counts what comes through against what may still be read. It fails at the
/// limit: ending there would look like the end of the file.
struct Metered<'a, R> {
    input: R,
    left: &'a Cell<u64>,
}

impl<R: Read> Read for Metered<'_, R> {
    fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
        if self.left.get() == 0 && !into.is_empty() {
            return Err(io::Error::other(PAST_LIMIT));
        }
        let most = usize::try_from(self.left.get()).map_or(into.len(), |left| left.min(into.len()));
        let count = self.input.read(&mut into[..most])?;
        self.left.set(self.left.get() - count as u64);
        Ok(count)
    }
}

impl Walk<'_, '_> {
    fn answer(&mut self) -> Value {
        let (mut detectors, mut findings) = (Vec::new(), json!({}));
        for detector in self.detectors.iter_mut() {
            let outcome = detector.finish();
            let mut state = outcome.state;
            let mut reason = outcome.reason;
            if self.files == 0 && state == State::Covered {
                state = State::NotCovered;
                reason = Some("There was no file to read.".to_owned());
            }
            let mut record = json!({"name": detector.name(), "version": detector.version(),
                "covers": detector.covers(), "state": state.word()});
            if let Some(reason) = reason {
                record["reason"] = json!(reason);
            }
            if !outcome.parts.is_empty() {
                record["parts"] = json!(outcome.parts);
            }
            detectors.push(record);
            findings[detector.name()] = json!(outcome.findings);
        }
        json!({"detectors": detectors, "findings": findings})
    }

    fn unread(&mut self, path: &str, reason: &str) {
        for detector in self.detectors.iter_mut() {
            detector.unread(path, reason);
        }
    }

    /// Why reading failed: the limit, or else this.
    fn why(&self, otherwise: &'static str) -> &'static str {
        if self.left.get() == 0 {
            PAST_LIMIT
        } else {
            otherwise
        }
    }

    /// An artifact is a file or a folder. A link isn't followed: what it leads
    /// to is either a file of the artifact too or not part of it.
    fn top(&mut self, path: &Path, name: &str) -> io::Result<()> {
        let kind = std::fs::symlink_metadata(path)?.file_type();
        if kind.is_dir() {
            let mut entries: Vec<_> = std::fs::read_dir(path)?.collect::<io::Result<Vec<_>>>()?;
            entries.sort_by_key(std::fs::DirEntry::file_name);
            for entry in entries {
                let inner = format!("{name}/{}", entry.file_name().to_string_lossy());
                if self.top(&entry.path(), &inner).is_err() {
                    self.unread(&inner, self.why("could not be read"));
                }
            }
        } else if kind.is_file() {
            self.stream(name, &mut std::fs::File::open(path)?, 0)?;
        }
        Ok(())
    }

    /// Tars and compressed files are read as they come, since an image can be
    /// larger than memory. Everything else is read whole.
    fn stream(&mut self, path: &str, input: &mut dyn Read, depth: usize) -> io::Result<()> {
        if self.files >= self.limits.files || depth > self.limits.depth {
            self.unread(path, PAST_LIMIT);
            return Ok(());
        }
        let mut input = Metered {
            input,
            left: self.left,
        };
        let mut head = Vec::new();
        (&mut input)
            .take(archive::BLOCK as u64)
            .read_to_end(&mut head)?;
        let mut whole = Cursor::new(head.clone()).chain(input);
        if head.starts_with(&[0x1f, 0x8b]) {
            let mut inner = flate2::read::MultiGzDecoder::new(whole);
            return self.stream(path, &mut inner, depth + 1);
        }
        if head.starts_with(&[0x28, 0xb5, 0x2f, 0xfd]) {
            let mut inner = ruzstd::decoding::StreamingDecoder::new(whole)
                .map_err(|error| io::Error::other(error.to_string()))?;
            return self.stream(path, &mut inner, depth + 1);
        }
        if archive::is_tar(&head) {
            self.files += 1;
            return archive::tar(&mut whole, &mut |name, skipped, entry| {
                let inner = format!("{path}!/{name}");
                match skipped {
                    Some(reason) => self.unread(&inner, reason),
                    None => self.inner(&inner, entry, depth),
                }
            });
        }
        if head.starts_with(archive::AR) {
            self.files += 1;
            return archive::ar(&mut whole, &mut |name, entry| {
                self.inner(&format!("{path}!/{name}"), entry, depth);
            });
        }
        let most = self
            .limits
            .file
            .min(self.limits.held.saturating_sub(self.held));
        let mut bytes = Vec::new();
        (&mut whole).take(most + 1).read_to_end(&mut bytes)?;
        self.files += 1;
        if bytes.len() as u64 > most {
            self.unread(path, "is too large to be read whole");
            return Ok(());
        }
        self.held += bytes.len() as u64;
        self.whole(path, &bytes, depth);
        self.held -= bytes.len() as u64;
        Ok(())
    }

    fn whole(&mut self, path: &str, bytes: &[u8], depth: usize) {
        if archive::is_zip(bytes) {
            self.zip(path, bytes, depth);
            return;
        }
        // The program that starts it is a file by itself, so it is shown too.
        if let Some(packed) = bundle::files(bytes) {
            match packed {
                Ok(files) => {
                    for file in files {
                        let inner = format!("{path}!/{}", file.name);
                        if file.compressed {
                            let mut content = flate2::read::DeflateDecoder::new(file.bytes);
                            self.inner(&inner, &mut content, depth);
                        } else {
                            self.inner(&inner, &mut Cursor::new(file.bytes), depth);
                        }
                    }
                }
                Err(reason) => self.unread(path, reason),
            }
        }
        for detector in self.detectors.iter_mut() {
            detector.file(&File { path, bytes });
        }
    }

    fn zip(&mut self, path: &str, bytes: &[u8], depth: usize) {
        // The list of files is kept in memory, so it is counted before.
        let listed = memchr_count(bytes, b"PK\x01\x02");
        if listed > self.limits.files.saturating_sub(self.files) {
            self.unread(path, PAST_LIMIT);
            return;
        }
        let Ok(mut archive) = zip::ZipArchive::new(Cursor::new(bytes)) else {
            self.unread(path, "is an archive that could not be opened");
            return;
        };
        for index in 0..archive.len() {
            let name = match archive.name_for_index(index) {
                Some(Ok(name)) => name.into_owned(),
                _ => format!("(file {index})"),
            };
            let inner = format!("{path}!/{name}");
            match archive.by_index(index) {
                Ok(mut entry) if entry.is_file() => self.inner(&inner, &mut entry, depth),
                Ok(_) => {}
                Err(_) => self.unread(&inner, "is encrypted or packed in a way that is not known"),
            }
        }
    }

    /// One broken entry says nothing about the others.
    fn inner(&mut self, path: &str, input: &mut dyn Read, depth: usize) {
        if self.stream(path, input, depth + 1).is_err() {
            self.unread(path, self.why(DAMAGED));
        }
    }
}

fn memchr_count(bytes: &[u8], wanted: &[u8]) -> usize {
    aho_corasick::AhoCorasick::new([wanted])
        .map_or(usize::MAX, |search| search.find_iter(bytes).count())
}
