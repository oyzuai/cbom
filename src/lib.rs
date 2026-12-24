//! Looks inside built artifacts, whatever made them, for the cryptography in
//! them. It needs no build tool, account or network: only the files.
//!
//! [`walk::artifact`] reads every file of an artifact once, also those in
//! archives, and hands each to the detectors. A detector says what it could
//! read and what it couldn't, because an artifact that nothing could read must
//! never look like one where nothing was found.
//!
//! What it promises to a program that calls it: the same bytes give the same
//! answer for the same [`WALKER`] version, detector version and context, and
//! bad input is part of the answer, never an error.

mod archive;
mod bundle;
pub mod crypto;
pub mod cyclonedx;
pub mod sarif;
pub mod walk;

use serde_json::Value;

/// What this tool calls itself in everything it writes.
pub const TOOL: &str = env!("CARGO_PKG_NAME");
/// Changes when the walk reaches more files. Together with each detector's
/// version and context it decides whether an earlier answer still holds.
pub const WALKER: &str = "2";

/// One file of an artifact, with its whole contents.
pub struct File<'a> {
    /// From the artifact's own name on: `app.jar!/com/example/Main.class`.
    pub path: &'a str,
    pub bytes: &'a [u8],
}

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
    fn file(&mut self, file: &File);
    /// The walk couldn't open this one.
    fn unread(&mut self, path: &str, reason: &str);
    fn finish(&mut self) -> Outcome;
}

/// Whether the bytes are anywhere in these.
pub(crate) fn contains(bytes: &[u8], wanted: &[u8]) -> bool {
    aho_corasick::AhoCorasick::new([wanted]).is_ok_and(|search| search.is_match(bytes))
}
