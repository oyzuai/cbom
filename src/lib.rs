//! Looks inside built artifacts, whatever made them, for the cryptography in
//! them. It needs no build tool, account or network: only the files.
//!
//! [`walk::artifact`] reads every file of an artifact once, also those in
//! archives, and hands each to the detectors. A detector says what it could
//! read and what it couldn't, because an artifact that nothing could read must
//! never look like one where nothing was found.
//!
//! Not having read a file is what every file starts as. A detector has to say
//! that it did, and whatever stops it is reported, also when it breaks.
//!
//! What it promises to a program that calls it: the same bytes give the same
//! answer for the same [`WALKER`] version, detector version and context, and
//! bad input is part of the answer, never an error.

mod archive;
mod bundle;
mod contents;
pub mod crypto;
pub mod cyclonedx;
mod image;
pub mod join;
mod links;
mod packed;
mod phar;
pub mod sarif;
mod unpack;
pub mod walk;

use serde_json::Value;
use std::{borrow::Cow, cell::Cell};

/// What this tool calls itself in everything it writes.
pub const TOOL: &str = env!("CARGO_PKG_NAME");
/// Changes with every line of this library, because `build.rs` makes it of them.
/// Together with each detector's version and context it decides whether an
/// earlier answer still holds.
pub const WALKER: &str = env!("READER");

/// One file of an artifact, with its whole contents.
pub struct File<'a> {
    /// From the artifact's own name on: `app.jar!/com/example/Main.class`.
    pub path: &'a str,
    pub bytes: &'a [u8],
    pub budget: &'a Budget,
}

/// How much may still be done. Reading a file from one end to the other is free,
/// since what is read is counted by itself. What goes back and forth in it, or
/// follows what the file says, has to pay for every byte or entry it looks at:
/// a few bytes can ask for more than anyone has time for.
///
/// It counts work and not time, so that the same bytes give the same answer on
/// a slow machine and on a fast one.
pub struct Budget {
    file: Cell<u64>,
    scan: Cell<u64>,
}

/// Each file may take this much for each of its bytes, and a little to start.
const WORK_PER_BYTE: u64 = 32;
const WORK_PER_FILE: u64 = 16 << 20;

pub const SPENT: &str = "asks for too much work, so not all of it was read";

impl Budget {
    fn new(scan: u64) -> Self {
        Self {
            file: Cell::new(0),
            scan: Cell::new(scan),
        }
    }

    /// For what is read after all files, and belongs to none of them.
    fn of(work: usize) -> Self {
        Self {
            file: Cell::new(work as u64),
            scan: Cell::new(work as u64),
        }
    }

    fn begin(&self, bytes: usize) {
        let more = (bytes as u64).saturating_mul(WORK_PER_BYTE);
        self.file.set(more.saturating_add(WORK_PER_FILE));
    }

    /// More of the artifact was opened.
    fn allow(&self, work: u64) {
        self.scan.set(self.scan.get().saturating_add(work));
    }

    /// What the whole artifact may still ask for.
    fn left(&self) -> u64 {
        self.scan.get()
    }

    /// What the file may still ask for.
    pub(crate) fn of_file(&self) -> usize {
        usize::try_from(self.file.get().min(self.scan.get())).unwrap_or(usize::MAX)
    }

    /// `None` once there is nothing left, and from then on.
    pub fn spend(&self, work: usize) -> Option<()> {
        let work = work as u64;
        for left in [&self.file, &self.scan] {
            let Some(rest) = left.get().checked_sub(work) else {
                left.set(0);
                return None;
            };
            left.set(rest);
        }
        (!self.is_spent()).then_some(())
    }

    /// The same for what is done before there is a file to show, which counts for
    /// the scan alone.
    pub(crate) fn unpack(&self, work: usize) -> Option<()> {
        let rest = self.scan.get().checked_sub(work as u64);
        self.scan.set(rest.unwrap_or(0));
        rest.filter(|rest| *rest > 0).map(|_| ())
    }

    pub(crate) fn is_over(&self) -> bool {
        self.scan.get() == 0
    }

    pub fn is_spent(&self) -> bool {
        self.file.get() == 0 || self.scan.get() == 0
    }
}

/// `Ok` when everything in the file that could hold an answer was understood, or
/// was reported piece by piece as not read. Otherwise why it wasn't read.
pub type Look = Result<(), Cow<'static, str>>;

impl File<'_> {
    /// Its own name, without the folders and archives around it.
    pub fn name(&self) -> &str {
        self.path.rsplit('/').next().unwrap_or(self.path)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum State {
    /// Everything that could hold an answer was read.
    Covered,
    /// Some of it was read; the outcome's parts name the rest.
    Partial,
    NotCovered,
}

impl State {
    pub fn word(self) -> &'static str {
        match self {
            Self::Covered => "covered",
            Self::Partial => "partial",
            Self::NotCovered => "not-covered",
        }
    }
}

/// What a detector could see of one artifact.
pub struct Outcome {
    pub state: State,
    pub reason: Option<String>,
    /// What wasn't read, and why.
    pub parts: Vec<String>,
    /// What it found, in the detector's own form.
    pub findings: Vec<Value>,
}

pub trait Detector {
    fn name(&self) -> &'static str;
    /// Changes when the detector learns to find more.
    fn version(&self) -> &'static str;
    /// What it can tell apart, so that finding none of them means something.
    fn covers(&self) -> &'static [&'static str];
    /// Anything besides the artifact that its answer depends on.
    fn context(&self) -> Value {
        Value::Null
    }
    fn begin(&mut self);
    /// Until a detector says otherwise a file is one that wasn't read.
    fn file(&mut self, _file: &File) -> Look {
        Err("nothing here can read it".into())
    }
    /// The walk couldn't open this one.
    fn unread(&mut self, path: &str, reason: &str);
    fn finish(&mut self) -> Outcome;
}

/// A text of the artifact, without its middle where it is longer than any real
/// one. The end stays, since it says what kind of file a path leads to.
pub(crate) fn shortened(text: &str, most: usize) -> Cow<'_, str> {
    if text.len() <= most {
        return Cow::Borrowed(text);
    }
    let start = text.floor_char_boundary(most / 2);
    let end = text.ceil_char_boundary(text.len() - most / 2);
    Cow::Owned(format!("{}(cut){}", &text[..start], &text[end..]))
}

/// The text that begins here and ends with a zero, no longer than `most`. Many
/// places of a file can lead to the same text, so each look at it is paid for.
pub(crate) fn text_at<'a>(
    table: &'a [u8],
    at: usize,
    most: usize,
    budget: &Budget,
) -> Option<&'a str> {
    let rest = table.get(at..)?;
    let rest = &rest[..rest.len().min(most)];
    let end = rest.iter().position(|byte| *byte == 0);
    budget.spend(1 + end.unwrap_or(rest.len()))?;
    std::str::from_utf8(&rest[..end?]).ok()
}

/// A text of the artifact for a terminal, which would act on some characters or
/// show the text in another order.
pub fn printable(text: &str) -> String {
    let acts = |letter: char| {
        letter.is_control()
            || matches!(letter, '\u{200e}' | '\u{200f}' | '\u{61c}' | '\u{feff}')
            || ('\u{2028}'..='\u{202e}').contains(&letter)
            || ('\u{2066}'..='\u{2069}').contains(&letter)
    };
    text.chars().fold(String::new(), |mut out, letter| {
        if acts(letter) {
            out.extend(letter.escape_unicode());
        } else {
            out.push(letter);
        }
        out
    })
}

/// Finds texts at the same speed in anything. Looking for a rare letter first is
/// faster in most files, and many times slower in one that is made of it.
pub(crate) fn finder(texts: &[&str]) -> aho_corasick::AhoCorasick {
    aho_corasick::AhoCorasick::builder()
        .kind(Some(aho_corasick::AhoCorasickKind::DFA))
        .prefilter(false)
        .build(texts)
        .expect("a few fixed texts")
}

/// A mark that others are known by, with each bit turned. What this program looks for
/// isn't in it that way, or it would take itself for one of them.
pub(crate) const fn turned<const N: usize>(mark: &[u8; N]) -> [u8; N] {
    let mut out = [0; N];
    let mut at = 0;
    while at < N {
        out[at] = !mark[at];
        at += 1;
    }
    out
}

/// The mark itself.
pub(crate) fn mark<const N: usize>(turned: &'static [u8; N]) -> [u8; N] {
    // Otherwise it is made while this is built, and is there all the same.
    std::hint::black_box(turned).map(|byte| !byte)
}

/// Whether the bytes are anywhere in these.
pub(crate) fn contains(bytes: &[u8], wanted: &[u8]) -> bool {
    aho_corasick::AhoCorasick::new([wanted]).is_ok_and(|search| search.is_match(bytes))
}
