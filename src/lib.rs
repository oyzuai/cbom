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
pub mod compare;
mod contents;
pub mod crypto;
pub mod cyclonedx;
pub mod html;
mod image;
pub mod join;
mod links;
pub mod merge;
mod packed;
mod phar;
pub mod rules;
pub mod sarif;
pub mod table;
pub mod text;
mod unpack;
pub mod validate;
pub mod walk;
mod wire;

use serde_json::Value;
use std::{
    borrow::Cow,
    cell::{Cell, RefCell},
    path::{Path, PathBuf},
};

/// What this tool calls itself in everything it writes.
pub const TOOL: &str = env!("CARGO_PKG_NAME");
/// Changes with every line of this library, because `build.rs` makes it of them.
/// Together with each detector's version and context it decides whether an
/// earlier answer still holds.
pub const WALKER: &str = env!("READER");

const UNKNOWN: &str = "its format is not known";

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
    scan: Remaining,
    pub(crate) xpi_manifest: RefCell<Option<String>>,
    pub(crate) disk_file: RefCell<Option<PathBuf>>,
    aot_file: Cell<u64>,
    aot: Option<Remaining>,
}

use std::sync::{
    atomic::{AtomicBool, AtomicU64, Ordering},
    Arc,
};

/// A limit counted locally in the serial walker or by all readers of one artifact.
pub(crate) struct Remaining {
    local: Cell<u64>,
    shared: Option<Arc<SharedRemaining>>,
    spent: Cell<u64>,
}

struct SharedRemaining {
    left: AtomicU64,
    limits: Arc<Reached>,
}

/// What a limit does that all readers of an artifact share. Once a layer is read
/// apart, where the limit falls depends on the others, so the artifact is read
/// again from the start, one file after the other. Before that nothing was read out
/// of order: the walk goes on from there, and no layer is read apart any more.
#[derive(Default)]
pub(crate) struct Reached {
    is_split: AtomicBool,
    is_serial: AtomicBool,
    again: AtomicBool,
}

impl Reached {
    pub(crate) fn hit(&self) {
        if self.is_split.load(Ordering::Relaxed) {
            self.start_again();
        } else {
            self.is_serial.store(true, Ordering::Relaxed);
        }
    }

    pub(crate) fn start_again(&self) {
        self.again.store(true, Ordering::Relaxed);
    }

    pub(crate) fn is_over(&self) -> bool {
        self.again.load(Ordering::Relaxed)
    }

    /// Whether a layer may be read apart, which the caller then does.
    pub(crate) fn split(&self) -> bool {
        let may = !self.is_serial.load(Ordering::Relaxed);
        if may {
            self.is_split.store(true, Ordering::Relaxed);
        }
        may
    }
}

impl Remaining {
    pub(crate) fn new(left: u64, limits: Option<Arc<Reached>>) -> Self {
        Self {
            local: Cell::new(left),
            shared: limits.map(|limits| {
                Arc::new(SharedRemaining {
                    left: AtomicU64::new(left),
                    limits,
                })
            }),
            spent: Cell::new(0),
        }
    }

    pub(crate) fn fork(&self) -> Self {
        Self {
            local: Cell::new(self.get()),
            shared: self.shared.clone(),
            spent: Cell::new(0),
        }
    }

    pub(crate) fn get(&self) -> u64 {
        self.shared.as_ref().map_or_else(
            || self.local.get(),
            |shared| {
                if shared.limits.is_over() {
                    0
                } else {
                    shared.left.load(Ordering::Relaxed)
                }
            },
        )
    }

    pub(crate) fn allow(&self, amount: u64) {
        if let Some(shared) = &self.shared {
            shared.left.fetch_add(amount, Ordering::Relaxed);
        } else {
            self.local.set(self.local.get().saturating_add(amount));
        }
    }

    pub(crate) fn take(&self, amount: u64) -> Option<u64> {
        let before = if let Some(shared) = &self.shared {
            if shared.limits.is_over() {
                return None;
            }
            shared
                .left
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |left| {
                    Some(left.saturating_sub(amount))
                })
                .ok()?
        } else {
            let before = self.local.get();
            self.local.set(before.saturating_sub(amount));
            before
        };
        self.spent
            .set(self.spent.get().saturating_add(amount.min(before)));
        if before <= amount {
            if let Some(shared) = &self.shared {
                shared.limits.hit();
            }
        }
        before.checked_sub(amount)
    }

    pub(crate) fn spent(&self) -> u64 {
        self.spent.get()
    }
}

/// Each file may take this much for each of its bytes, and a little to start.
const WORK_PER_BYTE: u64 = 32;
const WORK_PER_FILE: u64 = 16 << 20;
const AOT_WORK: u64 = 2 << 30;

pub const SPENT: &str = "asks for too much work, so not all of it was read";

impl Budget {
    fn new(scan: u64) -> Self {
        Self {
            file: Cell::new(0),
            scan: Remaining::new(scan, None),
            xpi_manifest: RefCell::default(),
            disk_file: RefCell::default(),
            aot_file: Cell::new(0),
            aot: None,
        }
    }

    fn parallel(scan: u64, limits: Arc<Reached>) -> Self {
        Self {
            scan: Remaining::new(scan, Some(limits.clone())),
            ..Self::new(scan)
        }
        .with_aot(scan, limits)
    }

    fn with_aot(mut self, scan: u64, limits: Arc<Reached>) -> Self {
        self.aot = Some(Remaining::new(scan.min(AOT_WORK), Some(limits)));
        self
    }

    fn fork(&self) -> Self {
        Self {
            file: Cell::new(0),
            scan: self.scan.fork(),
            xpi_manifest: RefCell::default(),
            disk_file: RefCell::default(),
            aot_file: Cell::new(0),
            aot: self.aot.as_ref().map(Remaining::fork),
        }
    }

    /// For what is read after all files, and belongs to none of them.
    fn of(work: usize) -> Self {
        Self {
            file: Cell::new(work as u64),
            aot_file: Cell::new(work as u64),
            ..Self::new(work as u64)
        }
    }

    fn begin_aot(&self, work: usize) {
        self.aot_file.set(work as u64);
    }

    fn spend_aot(&self, work: usize) -> Option<()> {
        let work = work as u64;
        let before = self.aot_file.get();
        self.aot_file.set(before.saturating_sub(work));
        if before <= work {
            return None;
        }
        self.charge_aot(work)
    }

    fn charge_aot(&self, work: u64) -> Option<()> {
        match &self.aot {
            Some(aot) if work != 0 => (aot.take(work)? > 0).then_some(()),
            _ => Some(()),
        }
    }

    fn aot_spent(&self) -> u64 {
        self.aot.as_ref().map_or(0, Remaining::spent)
    }

    fn begin(&self, bytes: usize) {
        let more = (bytes as u64).saturating_mul(WORK_PER_BYTE);
        self.file.set(more.saturating_add(WORK_PER_FILE));
    }

    /// More of the artifact was opened.
    fn allow(&self, work: u64) {
        self.scan.allow(work);
    }

    /// What the whole artifact may still ask for.
    fn left(&self) -> u64 {
        self.scan.get()
    }

    /// What the file may still ask for.
    pub(crate) fn of_file(&self) -> usize {
        let scan = self.scan.get();
        let file = self.file.get();
        if scan < file {
            if let Some(shared) = &self.scan.shared {
                shared.limits.hit();
            }
        }
        usize::try_from(file.min(scan)).unwrap_or(usize::MAX)
    }

    /// `None` once there is nothing left, and from then on.
    pub fn spend(&self, work: usize) -> Option<()> {
        let work = work as u64;
        let before = self.file.get();
        self.file.set(before.saturating_sub(work));
        before.checked_sub(work)?;
        self.scan.take(work)?;
        (!self.is_spent()).then_some(())
    }

    /// The same for what is done before there is a file to show, which counts for
    /// the scan alone.
    pub(crate) fn unpack(&self, work: usize) -> Option<()> {
        self.scan
            .take(work as u64)
            .filter(|rest| *rest > 0)
            .map(|_| ())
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
    /// Clear header metadata for a LUKS volume, ZIP member or 7z coder.
    /// The payload is still reported as unread.
    fn encryption(&mut self, _path: &str, _format: &str, _header: &[u8]) {}
    /// A digest named by package or file-system metadata. The walk reports
    /// the field and its algorithm, never the stored digest.
    fn checksum(&mut self, _path: &str, _algorithm: &str, _purpose: &str) {}
    /// The walk couldn't open this one.
    fn unread(&mut self, path: &str, reason: &str);
    /// The walk couldn't open this one and has a fixed reason.
    fn unread_fixed(&mut self, path: &str, reason: &'static str) {
        self.unread(path, reason);
    }
    /// A link identity is present, and the walk did not read bytes under that name.
    fn unscanned_link(&mut self, _path: &str) {}
    fn finish(&mut self) -> Outcome;
    /// Supplemental results that are not findings of the detector.
    fn details(&mut self) -> Value {
        Value::Null
    }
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
    let acts = |letter: char| letter.is_control() || is_unseen(letter);
    text.chars().fold(String::new(), |mut out, letter| {
        if acts(letter) {
            out.extend(letter.escape_unicode());
        } else {
            out.push(letter);
        }
        out
    })
}

/// A path on this machine, in the spelling used in scan results.
pub fn path_text(path: &Path) -> String {
    let text = path.to_string_lossy();
    if cfg!(windows) {
        windows_path_text(&text)
    } else {
        text.into_owned()
    }
}

pub(crate) fn windows_path_text(text: &str) -> String {
    let text = text.replace('\\', "/");
    if let Some(path) = text.strip_prefix("//?/UNC/") {
        format!("//{path}")
    } else if let Some(path) = text.strip_prefix("//?/").filter(
        |path| matches!(path.as_bytes(), [drive, b':', b'/', ..] if drive.is_ascii_alphabetic()),
    ) {
        path.to_owned()
    } else {
        text
    }
}

pub fn terminal_name(text: &str) -> String {
    printable(&text.replace('\\', "\\\\"))
}

/// Letters that nobody sees, or that change how those around them are shown:
/// Unicode's formats (Cf), what separates lines, and fillers. Those from U+E0000
/// on can write a whole text that is hidden.
fn is_unseen(letter: char) -> bool {
    matches!(letter,
        '\u{ad}' | '\u{61c}' | '\u{6dd}' | '\u{70f}' | '\u{8e2}' | '\u{180e}' | '\u{feff}'
        | '\u{600}'..='\u{605}' | '\u{890}'..='\u{891}' | '\u{200b}'..='\u{200f}'
        | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{fff0}'..='\u{fffb}'
        | '\u{110bd}' | '\u{110cd}' | '\u{13430}'..='\u{1343f}' | '\u{1bca0}'..='\u{1bca3}'
        | '\u{1d173}'..='\u{1d17a}' | '\u{e0000}'..='\u{e0fff}'
        | '\u{34f}' | '\u{17b4}'..='\u{17b5}' | '\u{fe00}'..='\u{fe0f}'
        | '\u{115f}' | '\u{1160}' | '\u{2800}' | '\u{3164}' | '\u{ffa0}')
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
