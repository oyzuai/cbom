//! Opens an artifact, and every archive inside it, and shows each file to the
//! detectors. Nothing is ever run or written to disk.
//!
//! What it opens is untrusted. All limits count bytes and files, never time, so
//! the same artifact always gives the same answer, and reaching one is reported
//! as something that wasn't read.

mod kept;
mod layers;

use crate::{
    archive::{self, Entry},
    bundle,
    contents::{self, Content, Contents, Hashed},
    crypto::Cryptography,
    image::{self, Images},
    links::{self, Links},
    packed, path_text, phar, shortened,
    unpack::{
        self, compress, cpio,
        disk::{Disk, OnDisk, Pieces},
        dmg, program, rpm, Meter,
    },
    Budget, Detector, File, Reached, Remaining, State, SPENT,
};
use kept::Kept;
use layers::{Held, Layer, Pending, Pool};
use serde_json::{json, Value};
use std::{
    borrow::Cow,
    io::{self, Cursor, Read, Seek},
    panic::{catch_unwind, AssertUnwindSafe},
    path::{Path, PathBuf},
    rc::Rc,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
};

/// How much of one artifact is read.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Limits {
    /// The largest file held whole. Nested 7z files sharing two rewinds per solid folder
    /// can be unpacked again instead of being held whole.
    pub file: u64,
    /// Everything read. A file in an archive counts again for each archive it
    /// is in, since it is read out of each. A small artifact may take less, see
    /// [`Walk::allow`].
    pub total: u64,
    /// What is in memory at one time, with archives in archives.
    pub held: u64,
    pub files: usize,
    /// Archives in archives, such as a class in a jar in a jar in an image
    /// layer. A compressed file counts as an archive. A self-extracting
    /// program and its archive count together as one.
    pub depth: usize,
    /// How much may be done with what was read, counted as [`Budget`] says.
    pub work: u64,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            file: 512 << 20,
            total: 32 << 30,
            held: 1 << 30,
            files: 1_000_000,
            depth: 8,
            work: 1 << 35,
        }
    }
}

/// What any artifact may have read of it, and how much more for each of its bytes.
/// Real ones unpack to a few times their size, and a small file that unpacks to
/// more than this is made to take up time.
const FIRST_BYTES: u64 = 1 << 30;
const BYTES_PER_BYTE: u64 = 64;
/// The same for work.
const FIRST_WORK: u64 = 1 << 32;
const WORK_PER_BYTE: u64 = 1 << 10;

const PAST_LIMIT: &str = "is past the limit on what is read of one artifact";
/// What is said of an archive or a folder whose links lead out of it.
pub(crate) const LEADS_OUT: &str = "to something that is not in the artifact";
const DAMAGED: &str = "is damaged, so the rest of it could not be read";
const BROKE: &str = "could not be read, because reading it broke this tool";
const CHANGED: &str = "changed while it was read";
const TWICE: &str = "is an archive with more than one file of the same name, and only one was read";
const UNLISTED: &str = "is an archive with files that its list of files leaves out";
const MORE: &str = "is an archive with something between or behind its files that it does not list";
/// Longer than the path of any real file.
const MAX_PATH: usize = 4 << 10;
/// The contents of a link are the path it leads to.
const MAX_LINK: u64 = 4 << 10;
const MAX_ARCHIVE_DEPTH: usize = 16;

/// Show one artifact, a file or a folder, to the detectors. `name` begins every
/// location in the answer.
pub fn artifact(
    path: &Path,
    name: &str,
    detectors: &mut [&mut dyn Detector],
    limits: Limits,
) -> Value {
    run(name, detectors, limits, |walk| {
        let root = path.canonicalize()?;
        walk.top(path, name, &root)
    })
}

/// Read container layers with their own detector state and resolve the artifact once.
pub fn artifact_layers(
    path: &Path,
    name: &str,
    detector: &mut Cryptography,
    limits: Limits,
) -> Value {
    artifact_kept(path, name, detector, limits, None).0
}

/// An optional layer store shared by the artifact walks of one command.
pub struct LayerCache(Arc<Kept>);

impl LayerCache {
    pub fn open(folder: &Path) -> Option<Self> {
        match Kept::open(folder) {
            Ok(cache) => Some(Self(Arc::new(cache))),
            Err(why) => {
                eprintln!("oyzu-cbom: ignoring --kept: {why}");
                None
            }
        }
    }
}

/// Read an artifact with optional cache reuse and return the number of layer hits.
pub fn artifact_kept(
    path: &Path,
    name: &str,
    detector: &mut Cryptography,
    limits: Limits,
    cache: Option<&LayerCache>,
) -> (Value, usize) {
    let read = |walk: &mut Walk| {
        let root = path.canonicalize()?;
        walk.top(path, name, &root)
    };
    run_mode(
        name,
        Readers::Layered(detector),
        limits,
        cache.map(|cache| cache.0.clone()),
        read,
    )
    .unwrap_or_else(|| (artifact(path, name, &mut [detector], limits), 0))
}

/// Scan a single file held open by the caller through any retry and digest.
pub fn opened(
    file: &std::fs::File,
    path: &Path,
    name: &str,
    detector: &mut Cryptography,
    limits: Limits,
    is_source: bool,
    cache: Option<&LayerCache>,
) -> (Value, usize) {
    let read = |walk: &mut Walk| {
        let mut input = file;
        input.rewind()?;
        walk.read_file(file, path, name, true)
    };
    if !is_source {
        if let Some(answer) = run_mode(
            name,
            Readers::Layered(detector),
            limits,
            cache.map(|cache| cache.0.clone()),
            read,
        ) {
            return answer;
        }
    }
    (run(name, &mut [detector], limits, read), 0)
}

/// The same for an artifact in memory.
pub fn bytes(
    bytes: &[u8],
    name: &str,
    detectors: &mut [&mut dyn Detector],
    limits: Limits,
) -> Value {
    run(name, detectors, limits, |walk| {
        walk.guarded(name, DAMAGED, |walk| {
            walk.allow(bytes.len() as u64);
            walk.stream(name, &mut Cursor::new(bytes), 0)
        });
        Ok(())
    })
}

/// The layer walk for an artifact already in memory.
pub fn bytes_layers(
    bytes: &[u8],
    name: &str,
    detector: &mut Cryptography,
    limits: Limits,
) -> Value {
    let read = |walk: &mut Walk| {
        walk.guarded(name, DAMAGED, |walk| {
            walk.allow(bytes.len() as u64);
            walk.stream(name, &mut Cursor::new(bytes), 0)
        });
        Ok(())
    };
    run_mode(name, Readers::Layered(detector), limits, None, read).map_or_else(
        || self::bytes(bytes, name, &mut [detector], limits),
        |(answer, _)| answer,
    )
}

fn run(
    name: &str,
    detectors: &mut [&mut dyn Detector],
    limits: Limits,
    read: impl FnOnce(&mut Walk) -> io::Result<()>,
) -> Value {
    run_mode(name, Readers::All(detectors), limits, None, read)
        .expect("the serial walk has no retry")
        .0
}

enum Readers<'a, 'b> {
    All(&'a mut [&'b mut dyn Detector]),
    Layered(&'a mut Cryptography),
}

impl Readers<'_, '_> {
    fn each(&mut self, mut read: impl FnMut(&mut dyn Detector)) {
        match self {
            Self::All(detectors) => detectors
                .iter_mut()
                .for_each(|detector| read(&mut **detector)),
            Self::Layered(detector) => read(&mut **detector),
        }
    }
}

fn unread_at<'a>(path: &'a str, reason: Cow<'static, str>) -> impl FnMut(&mut dyn Detector) + 'a {
    move |detector| match &reason {
        Cow::Borrowed(text) => detector.unread_fixed(path, text),
        Cow::Owned(text) => detector.unread(path, text),
    }
}

fn run_mode(
    name: &str,
    detectors: Readers<'_, '_>,
    mut limits: Limits,
    cache: Option<Arc<Kept>>,
    read: impl FnOnce(&mut Walk) -> io::Result<()>,
) -> Option<(Value, usize)> {
    limits.depth = limits.depth.min(MAX_ARCHIVE_DEPTH);
    let retry = Arc::new(Reached::default());
    let parallel = matches!(detectors, Readers::Layered(_));
    let initial = limits.work.min(FIRST_WORK);
    let left = Remaining::new(
        limits.total.min(FIRST_BYTES),
        parallel.then(|| retry.clone()),
    );
    let pool = parallel.then(|| Arc::new(Pool::new(limits.held)));
    let counts = parallel.then(|| Arc::new(Counts::default()));
    let threads = if parallel {
        std::thread::available_parallelism().map_or(1, |cores| cores.get().min(MAX_WORKERS))
    } else {
        1
    };
    let mut walk = Walk {
        detectors,
        limits,
        left: &left,
        retry: &retry,
        held: Held::new(pool, 0),
        doubts: 0,
        remnants: None,
        files: 0,
        budget: Rc::new(if parallel {
            Budget::parallel(initial, retry.clone())
        } else {
            Budget::new(initial).with_aot(initial, retry.clone())
        }),
        size: 0,
        contents: Contents::default(),
        images: Images::default(),
        links: Links::default(),
        counts,
        threads,
        cache,
        reused: 0,
    };
    walk.detectors.each(|detector| detector.begin());
    walk.guarded(name, "could not be read", read);
    if retry.is_over() {
        return None;
    }
    walk.follow();
    let reused = walk.reused;
    if reused == 0 {
        return Some((walk.answer(name), 0));
    }
    catch_unwind(AssertUnwindSafe(|| walk.answer(name)))
        .ok()
        .map(|answer| (answer, reused))
}

struct Walk<'a, 'b> {
    detectors: Readers<'a, 'b>,
    limits: Limits,
    /// How many more bytes may be read.
    left: &'a Remaining,
    retry: &'a Arc<Reached>,
    held: Held,
    /// The bits of what nothing can check, in all of it.
    doubts: u64,
    /// At this depth only, the bytes came from gaps between tree entries.
    remnants: Option<usize>,
    files: usize,
    budget: Rc<Budget>,
    /// Of the artifact, as far as it was opened.
    size: u64,
    contents: Contents,
    /// What it says about the layers of container images.
    images: Images,
    links: Links,
    counts: Option<Arc<Counts>>,
    threads: usize,
    cache: Option<Arc<Kept>>,
    reused: usize,
}

/// Layers read at once. Each has a detector of its own, whose memory the pool doesn't
/// count, so a machine with many cores must not hold as many of them.
const MAX_WORKERS: usize = 4;

#[derive(Default)]
struct Counts {
    files: AtomicU64,
    doubts: AtomicU64,
}

/// Counts what comes through against what may still be read. It fails at the
/// limit: ending there would look like the end of the file.
/// A private key in a file takes 48 bytes or more.
const MAX_DOUBTS: u64 = 32 * 8;

struct Metered<'a, R> {
    input: R,
    left: &'a Remaining,
    retry: &'a Reached,
}

impl<R: Read> Read for Metered<'_, R> {
    fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
        if self.retry.is_over() || self.left.get() == 0 && !into.is_empty() {
            return Err(io::Error::other(PAST_LIMIT));
        }
        let most = usize::try_from(self.left.get()).map_or(into.len(), |left| left.min(into.len()));
        let count = self.input.read(&mut into[..most])?;
        self.left
            .take(count as u64)
            .ok_or_else(|| io::Error::other(PAST_LIMIT))?;
        Ok(count)
    }
}

type Unpack = fn(&mut dyn Read, &mut dyn unpack::Out) -> io::Result<()>;
/// What it costs to begin with a compressed file, or with one of a package.
const COMPRESSED: usize = 4 << 10;
const PACKED: usize = 256;
/// What it costs to tell what a disk or a part of one is. No real one has many.
const DISK: usize = 16 << 10;
/// How much of a file tells what it is, if that is read as it comes.
const HEAD: u64 = archive::BLOCK as u64;

/// Below the artifact root only an archive boundary can spell "!/". A directory that already
/// ends in "!~" also gains a tilde, and so on, to keep names distinct.
fn directory_separator(name: &str) -> &'static str {
    if name.trim_end_matches('~').ends_with('!') {
        "~/"
    } else {
        "/"
    }
}

fn within(archive: &str, name: &str) -> String {
    let mut path = format!("{archive}!/");
    let mut rest = name.trim_end_matches('/');
    while let Some((dir, child)) = rest.split_once('/') {
        path.push_str(dir);
        path.push_str(directory_separator(dir));
        rest = child;
    }
    path.push_str(rest);
    shortened(&path, MAX_PATH).into_owned()
}

/// What is read from one end to the other.
fn is_stream(head: &[u8]) -> bool {
    compress::kind(head).is_some()
        || archive::is_tar(head)
        || head.starts_with(archive::AR)
        || rpm::is_rpm(head)
        || cpio::is_cpio(head)
}

fn over() -> io::Error {
    io::Error::other(SPENT)
}

/// Takes what comes out of a package.
struct Files<'w, 'a, 'b> {
    walk: &'w mut Walk<'a, 'b>,
    path: &'w str,
    depth: usize,
}

impl<'w, 'a, 'b> Files<'w, 'a, 'b> {
    fn new(walk: &'w mut Walk<'a, 'b>, path: &'w str, depth: usize) -> Self {
        Self { walk, path, depth }
    }

    fn read_disk(&mut self, name: &str, disk: &dyn Disk, depth: usize, fallback: usize) {
        let path = match name {
            "" => self.path.to_owned(),
            _ => within(self.path, name),
        };
        self.walk.guarded(&path, DAMAGED, |walk| {
            walk.budget.unpack(DISK).ok_or_else(over)?;
            match walk.image(&path, disk, depth)? {
                true => Ok(()),
                false => {
                    // Keep scanning the bytes as a file, but a string or a
                    // second program alone does not explain the attachment.
                    if fallback > depth && !name.is_empty() {
                        walk.unread(&path, "has an unknown attachment behind the program");
                    }
                    walk.stream(&path, &mut Pieces::whole(disk), fallback)
                }
            }
        });
    }
}

impl unpack::Out for Files<'_, '_, '_> {
    fn encryption(&mut self, format: &'static str, header: &[u8]) {
        self.walk.encryption(self.path, format, header);
    }

    fn checksum(&mut self, name: &str, algorithm: &'static str, purpose: &'static str) {
        let work = PACKED + self.path.len() + name.len();
        if self.walk.budget.unpack(work).is_none() {
            return self.missed(name, SPENT);
        }
        let path = within(self.path, name);
        self.walk.detectors.each(|detector| {
            if catch_unwind(AssertUnwindSafe(|| {
                detector.checksum(&path, algorithm, purpose)
            }))
            .is_err()
            {
                detector.unread_fixed(&path, BROKE);
            }
        });
    }

    fn file(&mut self, name: &str, content: &mut dyn Read) {
        let work = PACKED + self.path.len() + name.len();
        match self.walk.budget.unpack(work) {
            Some(()) => self.walk.inner(self.path, name, None, content, self.depth),
            None => self.missed(name, SPENT),
        }
    }

    fn whole_limit(&self) -> u64 {
        self.walk.room()
    }

    fn replay_seven(&mut self, name: &str, disk: &dyn Disk, prefix: u64, rewinds: u64) -> bool {
        let depth = self.depth + 1;
        let path = within(self.path, name);
        self.walk.enter(self.path, name);
        // The first pass already visited the prefix as individual files.
        let bytes = disk
            .size()
            .saturating_mul(1 + rewinds)
            .saturating_add(prefix.saturating_mul(rewinds));
        if depth > self.walk.limits.depth
            || self.walk.files_left() == 0
            || self.walk.left.take(bytes).is_none()
        {
            self.walk.unread(&path, PAST_LIMIT);
            return false;
        }
        self.walk.count_file();
        self.walk.guarded(&path, DAMAGED, |walk| {
            walk.budget.unpack(DISK).ok_or_else(over)?;
            unpack::sevenz::read(disk, &mut Files::new(walk, &path, depth))
        });
        true
    }

    fn remnants(&mut self, name: &str, content: &mut dyn Read) {
        // A file inside the unused space still gets its own reason.
        let before = self.walk.remnants.replace(self.depth + 1);
        self.file(name, content);
        self.walk.remnants = before;
    }

    fn missed(&mut self, name: &str, reason: &'static str) {
        let none = &mut io::empty();
        self.walk
            .inner(self.path, name, Some(reason), none, self.depth);
    }

    fn empty(&mut self, name: &str) {
        self.walk.there(self.path, name);
    }

    fn link(&mut self, name: &str, to: &str) {
        self.walk.link(self.path, name, to);
    }

    /// Nothing more is read once there were too many files, so nothing more is done.
    fn pay(&mut self, work: usize) -> io::Result<()> {
        if self.walk.files_left() == 0 {
            return Err(io::Error::other(PAST_LIMIT));
        }
        self.meter().pay(work)
    }

    fn same(&mut self, content: &mut dyn Read) -> io::Result<()> {
        self.walk.stream(self.path, content, self.depth + 1)
    }

    fn disk(&mut self, name: &str, disk: &dyn Disk) {
        self.read_disk(name, disk, self.depth + 1, self.depth + 1);
    }

    fn attached(&mut self, name: &str, bytes: &[u8]) {
        // Only a recognized archive shares the program's depth. In particular
        // another program in the trailing bytes must still cost a level.
        let head = &bytes[..bytes.len().min(archive::BLOCK)];
        let archive = is_stream(head) || head.starts_with(b"PK\x03\x04");
        let fallback = self.depth + usize::from(!archive);
        self.read_disk(name, &bytes, self.depth, fallback);
    }

    fn meter(&self) -> Meter {
        Meter::new(&self.walk.budget)
    }

    fn hold(&mut self, bytes: u64) -> io::Result<()> {
        if bytes > self.memory() {
            return Err(io::Error::other(compress::TOO_MUCH));
        }
        self.walk.hold(bytes)
    }

    fn memory(&self) -> u64 {
        self.walk.limits.held.saturating_sub(self.walk.held.get())
    }

    fn doubt(&mut self, bits: u64) -> bool {
        self.walk.doubts = self.walk.doubts.saturating_add(bits);
        if let Some(counts) = &self.walk.counts {
            let before = counts.doubts.fetch_add(bits, Ordering::Relaxed);
            if before.saturating_add(bits) > MAX_DOUBTS {
                self.walk.retry.hit();
                return false;
            }
        }
        self.walk.doubts <= MAX_DOUBTS
    }
}

impl Walk<'_, '_> {
    fn stop(&self) {
        self.retry.start_again();
    }

    fn stopped(&self) -> bool {
        self.retry.is_over()
    }

    fn files_left(&self) -> usize {
        let files = self.counts.as_ref().map_or(self.files, |counts| {
            usize::try_from(counts.files.load(Ordering::Relaxed)).unwrap_or(usize::MAX)
        });
        let left = self.limits.files.saturating_sub(files);
        if left == 0 && self.counts.is_some() {
            self.retry.hit();
        }
        left
    }

    fn count_file(&mut self) {
        self.files += 1;
        if let Some(counts) = &self.counts {
            if counts.files.fetch_add(1, Ordering::Relaxed) >= self.limits.files as u64 {
                self.retry.hit();
            }
        }
    }

    fn hold(&mut self, bytes: u64) -> io::Result<()> {
        self.held.take(bytes).ok_or_else(|| {
            self.stop();
            io::Error::other(compress::TOO_MUCH)
        })
    }

    /// Something is in an archive, which links can lead to.
    fn there(&mut self, archive: &str, name: &str) {
        if self.pay_for(archive, name) {
            self.links.there(archive, name);
        }
    }

    fn link(&mut self, archive: &str, name: &str, to: &str) {
        if self.pay_for(archive, name) {
            self.note_link(&within(archive, name));
            self.links.link(archive, name, to);
        }
    }

    fn note_link(&mut self, path: &str) {
        self.detectors
            .each(|detector| detector.unscanned_link(path));
    }

    /// The first time that there is nothing left for it, that is said.
    fn pay_for(&mut self, archive: &str, name: &str) -> bool {
        let was_over = self.budget.is_over();
        let is_paid = self.budget.unpack(links::work(archive, name)).is_some();
        if !is_paid && !was_over {
            self.unread(archive, SPENT);
        }
        is_paid
    }

    /// Links can lead to what comes after them, so this is done at the end.
    fn follow(&mut self) {
        let budget = &self.budget;
        let out = self.links.leading_out(|work| budget.unpack(work).is_some());
        for (archive, count) in out {
            let reason = match count {
                1 => Cow::Borrowed("has a link to something that is not in the artifact"),
                _ => Cow::Owned(format!("has {count} links {LEADS_OUT}")),
            };
            self.unread(&archive, reason);
        }
    }

    /// More of the artifact is opened, so more may be done, up to the limits.
    fn allow(&mut self, size: u64) {
        let all = |size: u64, first: u64, each: u64, most: u64| {
            most.min(size.saturating_mul(each).saturating_add(first))
        };
        let bytes = |size| all(size, FIRST_BYTES, BYTES_PER_BYTE, self.limits.total);
        let work = |size| all(size, FIRST_WORK, WORK_PER_BYTE, self.limits.work);
        let (before, now) = (self.size, self.size.saturating_add(size));
        self.left.allow(bytes(now) - bytes(before));
        self.budget.allow(work(now) - work(before));
        self.size = now;
    }

    fn answer(&mut self, artifact: &str) -> Value {
        let (mut detectors, mut findings) = (Vec::new(), json!({}));
        let mut images = std::mem::take(&mut self.images);
        for (path, reason) in images.resolve(&self.contents) {
            self.unread(&path, reason);
        }
        let files = self.files;
        self.detectors.each(|detector| {
            let outcome = detector.finish();
            let mut state = outcome.state;
            let mut reason = outcome.reason;
            if files == 0 && state == State::Covered {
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
            let details = detector.details();
            if !details.is_null() {
                record["details"] = details;
            }
            detectors.push(record);
            findings[detector.name()] = json!(outcome.findings);
        });
        let containers = self.contents.answer(artifact, &findings);
        let images = images.answer(&findings);
        let mut answer =
            json!({"detectors": detectors, "findings": findings, "containers": containers});
        if let Some((digest, _)) = self.contents.digests(artifact) {
            answer["artifact_sha256"] = json!(digest);
        }
        if !images.is_empty() {
            answer["images"] = json!(images);
        }
        answer
    }

    fn unread(&mut self, path: &str, reason: impl Into<Cow<'static, str>>) {
        self.detectors.each(unread_at(path, reason.into()));
    }

    /// Why reading failed: the limit, or else this.
    fn why(&self, otherwise: &'static str) -> &'static str {
        if self.left.get() == 0 || self.files_left() == 0 {
            PAST_LIMIT
        } else if self.budget.is_over() {
            SPENT
        } else {
            otherwise
        }
    }

    /// Read something, and report it if that fails, in whatever way.
    fn guarded(
        &mut self,
        path: &str,
        otherwise: &'static str,
        read: impl FnOnce(&mut Self) -> io::Result<()>,
    ) {
        let held = self.held.get();
        match catch_unwind(AssertUnwindSafe(|| read(self))) {
            Ok(Ok(())) => {}
            Ok(Err(_)) => self.unread(path, self.why(otherwise)),
            Err(_) => self.unread(path, BROKE),
        }
        self.held.restore(held);
    }

    /// An artifact is a file or a folder. A link isn't followed: what it leads
    /// to is either a file of the artifact too or not part of it.
    fn top(&mut self, path: &Path, name: &str, root: &Path) -> io::Result<()> {
        let mut pending = Vec::new();
        self.top_entry(path, name, root, true, &mut pending)?;
        while let Some((path, name)) = pending.pop() {
            self.guarded(&name, "could not be read", |walk| {
                walk.top_entry(&path, &name, root, false, &mut pending)
            });
        }
        Ok(())
    }

    fn top_entry(
        &mut self,
        path: &Path,
        name: &str,
        root: &Path,
        single: bool,
        pending: &mut Vec<(PathBuf, String)>,
    ) -> io::Result<()> {
        let kind = std::fs::symlink_metadata(path)?.file_type();
        if kind.is_dir() {
            let entries = std::fs::read_dir(path)?.map(|entry| {
                let entry = entry?;
                let name = path_text(Path::new(&entry.file_name()));
                Ok((name, entry))
            });
            let mut entries: Vec<_> = entries.collect::<io::Result<_>>()?;
            entries.sort_by(|(left, a), (right, b)| {
                left.cmp(right)
                    .then_with(|| a.file_name().cmp(&b.file_name()))
            });
            let slash = if name.ends_with('/') {
                ""
            } else if single {
                // The artifact root is already known. SARIF replaces this prefix.
                "/"
            } else {
                directory_separator(name)
            };
            for (entry_name, entry) in entries.into_iter().rev() {
                let inner = format!("{name}{slash}{entry_name}");
                pending.push((entry.path(), inner));
            }
        } else if kind.is_file() {
            self.read_file(&open(path)?, path, name, single)?;
        } else if kind.is_symlink() {
            self.note_link(name);
            if !path.canonicalize().is_ok_and(|to| to.starts_with(root)) {
                self.unread(name, "is a link to something that is not in the artifact");
            }
        } else {
            self.unread(name, "is not a file or folder");
        }
        Ok(())
    }

    fn read_file(
        &mut self,
        mut file: &std::fs::File,
        path: &Path,
        name: &str,
        single: bool,
    ) -> io::Result<()> {
        let metadata = file.metadata()?;
        let before = state(&metadata)?;
        self.allow(metadata.len());
        self.guarded(name, DAMAGED, |walk| {
            let mut head = Vec::new();
            (&mut file).take(HEAD).read_to_end(&mut head)?;
            let inside = walk.contents.inside;
            // The image of a disk can be larger than memory.
            let disk = OnDisk::new(file.try_clone()?)?;
            let is_image = !is_stream(&head) || dmg::is_dmg(&disk);
            if is_image && walk.image(name, &disk, 0)? {
                let mut digest = None;
                if single || walk.contents.inside > inside {
                    file.seek(io::SeekFrom::Start(0))?;
                    digest = Hashed::new(&mut file).finish();
                }
                // Both have to be about the same bytes.
                if state(&file.metadata()?)? != before {
                    walk.unread(name, CHANGED);
                } else if let Some(digest) = digest {
                    walk.contents.add(name, Content::new(digest, false));
                }
                return Ok(());
            }
            file.seek(io::SeekFrom::Start(0))?;
            if let Some(detector) = walk.layer_detector(name) {
                let layer = walk.layer_job().read(name, &mut file, 0, detector);
                if walk.absorb_layer(layer).is_none() {
                    walk.stop();
                }
                Ok(())
            } else {
                walk.stream_from(name, &mut file, 0, Some(path))
            }
        });
        Ok(())
    }

    /// If this is a disk or a file system, what is on it. `false` if it isn't.
    fn image(&mut self, path: &str, disk: &dyn Disk, depth: usize) -> io::Result<bool> {
        let Some(read) = unpack::image(disk) else {
            return Ok(false);
        };
        if self.files_left() == 0 || depth > self.limits.depth {
            self.unread(path, PAST_LIMIT);
            return Ok(true);
        }
        self.count_file();
        read(disk, &mut Files::new(self, path, depth))?;
        Ok(true)
    }

    /// Read a file, and keep its digest if there are others in it.
    fn stream(&mut self, path: &str, input: &mut dyn Read, depth: usize) -> io::Result<()> {
        self.stream_from(path, input, depth, None)
    }

    fn stream_from(
        &mut self,
        path: &str,
        input: &mut dyn Read,
        depth: usize,
        disk_file: Option<&Path>,
    ) -> io::Result<()> {
        if self.files_left() == 0 || depth > self.limits.depth {
            self.unread(path, PAST_LIMIT);
            return Ok(());
        }
        let mut input = Metered {
            input,
            left: self.left,
            retry: self.retry,
        };
        let mut head = Vec::new();
        input
            .by_ref()
            .take(archive::BLOCK as u64)
            .read_to_end(&mut head)?;
        let before = self.contents.take(path);
        let mut hashed = Hashed::new(Cursor::new(&head).chain(input));
        if !is_stream(&head) {
            hashed.stop();
        }
        let read = self.open(path, &head, &mut hashed, depth, disk_file);
        // What stands behind the end of an archive belongs to its digest too.
        let is_container = compress::kind(&head).is_none()
            || self.contents.digests(path).is_some()
            || self.images.has_layer_or_document(path);
        let digest = if read.is_ok() && is_container {
            hashed.finish()
        } else {
            None
        };
        self.contents.read(path, digest, before);
        read
    }

    /// Tars and compressed files are read as they come, since an image can be
    /// larger than memory. Everything else is read whole.
    fn open(
        &mut self,
        path: &str,
        head: &[u8],
        mut whole: impl Read,
        depth: usize,
        disk_file: Option<&Path>,
    ) -> io::Result<()> {
        if dmg::may_begin(head) {
            let most = self.room();
            let bytes = if self.counts.is_some() {
                self.read_whole(&mut whole, most)?
            } else {
                let mut bytes = Vec::new();
                (&mut whole).take(most).read_to_end(&mut bytes)?;
                self.hold(bytes.len() as u64)?;
                bytes
            };
            let read = if dmg::is_dmg(&&bytes[..]) {
                self.count_file();
                let read = self.image(path, &&bytes[..], depth).map(|_| ());
                if !is_stream(head) {
                    let digest = contents::sha256(&bytes);
                    self.contents.add(path, Content::new(digest, false));
                }
                read
            } else if archive::ends(&bytes)
                .last()
                .is_some_and(|end| archive::is_last(&bytes, *end))
            {
                self.count_file();
                self.whole(path, &bytes, depth, disk_file);
                Ok(())
            } else {
                self.sequence(
                    path,
                    head,
                    Cursor::new(&bytes).chain(whole),
                    depth,
                    disk_file,
                )
            };
            self.held.release(bytes.len() as u64);
            return read;
        }
        self.sequence(path, head, whole, depth, disk_file)
    }

    /// How much more can be read at once.
    fn room(&self) -> u64 {
        let held = self.limits.held.saturating_sub(self.held.get());
        self.limits.file.min(held)
    }

    /// What begins like this, from one end to the other if it can be.
    fn sequence(
        &mut self,
        path: &str,
        head: &[u8],
        mut whole: impl Read,
        depth: usize,
        disk_file: Option<&Path>,
    ) -> io::Result<()> {
        if let Some(kind) = compress::kind(head) {
            let memory = self.limits.held.saturating_sub(self.held.get());
            let meter = Meter::new(&self.budget);
            let needs = compress::reservation(kind, head, memory);
            let reserved = self.counts.is_some() && needs <= memory;
            if reserved {
                self.hold(needs)?;
            }
            let Some(mut inner) = compress::open(kind, head, whole, memory, &meter) else {
                if reserved {
                    self.held.release(needs);
                }
                self.unread(path, compress::TOO_MUCH);
                return Ok(());
            };
            inner = inner.with_aside();
            self.budget.unpack(COMPRESSED).ok_or_else(over)?;
            if !reserved {
                self.hold(needs)?;
            }
            let read = self.stream(path, &mut inner, depth + 1);
            let aside = inner.aside();
            let rest = inner.rest();
            self.held.release(needs);
            unpack::aside(&aside, path, &mut Files::new(self, path, depth));
            read?;
            if let Some(mut rest) = rest? {
                self.inner(path, unpack::BEHIND, None, &mut rest, depth);
            }
            return Ok(());
        }
        if let Some(reason) = unpack::unknown(head) {
            self.unread(path, reason);
            return Ok(());
        }
        let reads = [
            (rpm::is_rpm(head), rpm::read as Unpack),
            (cpio::is_cpio(head), cpio::read),
        ];
        if let Some((_, read)) = reads.iter().find(|(is, _)| *is) {
            self.count_file();
            return read(&mut whole, &mut Files::new(self, path, depth));
        }
        if archive::is_tar(head) {
            self.count_file();
            self.images.archive(path);
            return self.tar(path, &mut whole, depth);
        }
        if head.starts_with(archive::AR) {
            self.count_file();
            return archive::ar(&mut whole, &mut |name, entry| {
                self.inner(path, name, None, entry, depth);
            });
        }
        let most = self.room();
        let bytes = self.read_whole(&mut whole, most + 1)?;
        self.count_file();
        if bytes.len() as u64 > most {
            self.held.release(bytes.len() as u64);
            self.unread(path, "is too large to be read whole");
            return Ok(());
        }
        if bytes.len() >= archive::BLOCK && bytes.iter().all(|byte| *byte == 0) {
            // A tar with nothing in it, such as a layer that only has settings.
            self.images.empty(path, &bytes);
            self.held.release(bytes.len() as u64);
            return Ok(());
        }
        self.images.file(path, &bytes);
        let before = self.contents.inside;
        if !self.image(path, &&bytes[..], depth)? {
            self.whole(path, &bytes, depth, disk_file);
        }
        let is_program = contents::is_program(&bytes);
        if is_program || self.contents.inside > before {
            // What is behind a program was read by the same path.
            self.contents.take(path);
            let digest = contents::sha256(&bytes);
            self.contents.add(path, Content::new(digest, is_program));
        }
        self.held.release(bytes.len() as u64);
        Ok(())
    }

    fn whole(&mut self, path: &str, bytes: &[u8], depth: usize, disk_file: Option<&Path>) {
        let starts = [&b"PK\x03\x04"[..], b"PK\x05\x06"];
        if let Some((_, zip)) = archive::crx(bytes) {
            if starts.iter().any(|start| zip.starts_with(start)) {
                let header = within(path, "(signature)");
                self.show(&header, &bytes[..bytes.len() - zip.len()], false, None);
                self.whole(path, zip, depth, None);
                return;
            }
            self.unread(path, "has a CRX payload that could not be opened as a ZIP");
        }
        let ends = archive::ends(bytes);
        let is_zip = starts.iter().any(|start| bytes.starts_with(start))
            || ends.last().is_some_and(|end| archive::is_last(bytes, *end));
        if is_zip {
            // What stands before the first file is a file by itself.
            match self.zip(path, bytes, ends.last().copied(), depth) {
                0 => {}
                _ if bytes.starts_with(b"PK\x03\x04") => self.unread(path, UNLISTED),
                _ if depth >= self.limits.depth => self.unread(path, PAST_LIMIT),
                start => self.whole(path, &bytes[..start], depth + 1, None),
            }
            return;
        }
        if let Some(libraries) = archive::libraries(bytes) {
            for (processor, library) in libraries.iter().flatten() {
                self.inner(path, processor, None, &mut Cursor::new(library), depth);
            }
            if libraries.iter().all(Option::is_some) {
                return;
            }
        }
        // The files that an Electron archive leaves out are in a folder beside it.
        let is_alone = !path.contains('/');
        let mut each =
            |name: &str, file: Result<&[u8], &'static str>| self.packed(path, name, file, depth);
        if let Some(wrong) = packed::asar(bytes, is_alone, &mut each) {
            if let Some(wrong) = wrong {
                self.unread(path, wrong);
            }
            return;
        }
        if !ends.is_empty() {
            self.unread(path, "has an archive in it that was not opened");
        }
        let before = self.contents.inside;
        // The program that starts it is a file by itself, so it is shown too.
        for (packed, wrong) in [bundle::files(bytes), phar::files(bytes)] {
            for file in packed {
                let mut content: Box<dyn Read> = match file.compressed {
                    true => Box::new(flate2::read::DeflateDecoder::new(file.bytes)),
                    false => Box::new(Cursor::new(file.bytes)),
                };
                self.inner(path, &file.name, file.skipped, &mut *content, depth);
            }
            if let Some(wrong) = wrong {
                self.unread(path, wrong);
            }
        }
        let wrong = packed::program(bytes, &mut |name, file| {
            self.packed(path, name, file, depth)
        });
        let has_files = self.contents.inside > before || !wrong.is_empty();
        for wrong in wrong {
            self.unread(path, wrong);
        }
        // An AppImage has its files behind the program that starts it.
        let end = program::with_image(bytes).unwrap_or(bytes.len());
        let disk_file = disk_file.filter(|_| end == bytes.len() && !has_files);
        self.show(path, &bytes[..end], self.remnants == Some(depth), disk_file);
        if end < bytes.len() {
            let mut files = Files::new(self, path, depth);
            unpack::Out::attached(&mut files, "", &bytes[end..]);
        }
        program::attached(
            bytes,
            has_files || end < bytes.len(),
            &mut Files::new(self, path, depth),
        );
    }

    /// Returns whether more files may follow.
    fn packed(
        &mut self,
        path: &str,
        name: &str,
        file: Result<&[u8], &'static str>,
        depth: usize,
    ) -> bool {
        let skipped = file.err();
        let mut bytes = Cursor::new(file.unwrap_or_default());
        self.inner(path, name, skipped, &mut bytes, depth);
        if self.files_left() > 0 && self.left.get() > 0 {
            return true;
        }
        self.unread(path, PAST_LIMIT);
        false
    }

    /// A file for the detectors. None of them has read it unless it says so.
    fn show(&mut self, path: &str, bytes: &[u8], remnants: bool, disk_file: Option<&Path>) {
        let budget = &self.budget;
        budget.disk_file.replace(disk_file.map(Path::to_owned));
        self.detectors.each(|detector| {
            budget.begin(bytes.len());
            let file = File {
                path,
                bytes,
                budget,
            };
            let look = catch_unwind(AssertUnwindSafe(|| detector.file(&file)));
            let look = look.unwrap_or_else(|_| Err(BROKE.into()));
            let spent = budget.is_spent().then(|| SPENT.into());
            if let Some(reason) = spent.or(look.err()) {
                let reason = if remnants && reason == crate::UNKNOWN {
                    "may contain what is left of entries that were moved or deleted".into()
                } else {
                    reason
                };
                unread_at(path, reason)(detector);
            }
        });
        budget.disk_file.take();
    }

    fn encryption(&mut self, path: &str, format: &str, header: &[u8]) {
        if self
            .budget
            .unpack(PACKED + path.len() + header.len())
            .is_none()
        {
            return self.unread(path, SPENT);
        }
        self.detectors.each(|detector| {
            if catch_unwind(AssertUnwindSafe(|| {
                detector.encryption(path, format, header)
            }))
            .is_err()
            {
                detector.unread_fixed(path, BROKE);
            }
        });
    }

    /// Returns where the first file in it starts.
    fn zip(&mut self, path: &str, bytes: &[u8], end: Option<usize>, depth: usize) -> usize {
        // The list of files is kept in memory, so it is counted before.
        let listed = memchr_count(bytes, b"PK\x01\x02");
        if listed > self.files_left() {
            if self.counts.is_some() {
                self.retry.hit();
            }
            self.unread(path, PAST_LIMIT);
            return 0;
        }
        let Ok(mut archive) = zip::ZipArchive::new(Cursor::new(bytes)) else {
            self.unread(path, "is an archive that could not be opened");
            return 0;
        };
        let list = usize::try_from(archive.central_directory_start()).unwrap_or(usize::MAX);
        let (count, length) = archive::listed(bytes.get(list..).unwrap_or_default());
        if count != archive.len() {
            self.unread(path, TWICE);
        }
        let mut start = list.min(bytes.len());
        // Where each file is, and the list, and what ends it.
        let mut known = vec![(start, start.saturating_add(length))];
        known.extend(end.map(|end| (end, archive::behind(bytes, end))));
        let is_xpi = path
            .as_bytes()
            .last_chunk::<4>()
            .is_some_and(|end| end.eq_ignore_ascii_case(b".xpi"));
        for index in 0..archive.len() {
            let name = match archive.name_for_index(index) {
                Some(Ok(name)) => name.into_owned(),
                _ => format!("(file {index})"),
            };
            if let Ok(mut entry) = archive.by_index(index) {
                let at = usize::try_from(entry.header_start());
                let at = at.unwrap_or(usize::MAX);
                start = start.min(at);
                let behind = entry.data_start().unwrap_or(0) + entry.compressed_size();
                known.push((at, usize::try_from(behind).unwrap_or(usize::MAX)));
                // A folder has no contents, whatever its name.
                let empty = entry.size() == 0 && entry.compressed_size() <= 2;
                if empty && entry.is_dir() {
                    self.there(path, &name);
                    continue;
                }
                if !entry.is_symlink() {
                    if is_xpi && name.eq_ignore_ascii_case("META-INF/cose.manifest") {
                        let previous = self.budget.xpi_manifest.replace(Some(within(path, &name)));
                        self.inner(path, &name, None, &mut entry, depth);
                        self.budget.xpi_manifest.replace(previous);
                        continue;
                    }
                    self.inner(path, &name, None, &mut entry, depth);
                    continue;
                }
                let mut leads = Vec::new();
                let read = (&mut entry).take(MAX_LINK).read_to_end(&mut leads);
                // Not every program that opens it knows links, and one that
                // doesn't takes whatever is in this for a file.
                let is_path = |to: &str| !to.contains(char::is_control);
                if read.is_err() || !std::str::from_utf8(&leads).is_ok_and(is_path) {
                    let mut whole = Cursor::new(leads).chain(entry);
                    self.inner(path, &name, None, &mut whole, depth);
                } else {
                    self.note_link(&within(path, &name));
                    self.links
                        .link(path, &name, &String::from_utf8_lossy(&leads));
                }
                continue;
            }
            if let Ok(entry) = archive.by_index_raw(index) {
                if entry.encrypted() {
                    if let Ok(at) = usize::try_from(entry.central_header_start()) {
                        if let Some(head) = bytes.get(at..).filter(|v| v.len() >= 46) {
                            let size = 46
                                + usize::from(u16::from_le_bytes([head[28], head[29]]))
                                + usize::from(u16::from_le_bytes([head[30], head[31]]));
                            if let Some(header) = head.get(..size) {
                                self.encryption(&within(path, &name), "ZIP", header);
                            }
                        }
                    }
                    if let (Ok(at), Some(end)) = (
                        usize::try_from(entry.header_start()),
                        entry
                            .data_start()
                            .and_then(|n| n.checked_add(entry.compressed_size()))
                            .and_then(|n| usize::try_from(n).ok())
                            .filter(|&n| n <= list),
                    ) {
                        start = start.min(at);
                        known.push((at, end));
                    }
                }
            }
            let reason = "is encrypted or packed in a way that is not known";
            self.inner(path, &name, Some(reason), &mut io::empty(), depth);
        }
        if let Some(signature) = archive::signature(bytes, list) {
            known.push((signature.start, signature.end));
            self.show(
                &format!("{path}!/(signature)"),
                &bytes[signature],
                false,
                None,
            );
        }
        if archive::has_more(bytes, start, known) {
            self.unread(path, MORE);
        }
        start
    }

    fn tar(&mut self, archive: &str, input: &mut dyn Read, depth: usize) -> io::Result<()> {
        let mut pending = Pending::default();
        let read = archive::tar(input, &mut |name, entry| {
            if self.stopped() {
                return;
            }
            if let Entry::File(content, size) = entry {
                if !self.queue_layer(&mut pending, archive, name, content, size, depth) {
                    self.drain_layers(&mut pending);
                    if !self.stopped() {
                        self.inner(archive, name, None, content, depth);
                    }
                }
                return;
            }
            self.drain_layers(&mut pending);
            if self.stopped() {
                return;
            }
            match entry {
                Entry::File(_, _) => unreachable!(),
                Entry::Attribute(key, Some(value)) => {
                    let mut files = Files::new(self, archive, depth);
                    unpack::show_attribute(name, key, value, &mut files);
                }
                Entry::Attribute(key, None) => {
                    let path = unpack::attribute_name(name, key);
                    self.inner(archive, &path, Some(DAMAGED), &mut io::empty(), depth);
                }
                Entry::Missed(reason) => {
                    self.inner(archive, name, Some(reason), &mut io::empty(), depth);
                }
                Entry::Empty => self.there(archive, name),
                Entry::Link(to) => {
                    self.images.entry(archive, name);
                    self.link(archive, name, to);
                }
            }
        });
        self.drain_layers(&mut pending);
        read
    }

    fn queue_layer(
        &mut self,
        pending: &mut Pending,
        archive: &str,
        name: &str,
        input: &mut dyn Read,
        size: u64,
        depth: usize,
    ) -> bool {
        if !matches!(self.detectors, Readers::Layered(_))
            || self.threads < 2 && self.cache.is_none()
            || size > self.room() / 2
        {
            return false;
        }
        let path = within(archive, name);
        let Some(detector) = self.layer_detector(&path) else {
            return false;
        };
        if pending.len() >= self.threads {
            self.join_layer(pending);
        }
        let reserved = self.held.reserve(size).or_else(|| {
            self.drain_layers(pending);
            self.held.reserve(size)
        });
        let Some(reserved) = reserved else {
            return false;
        };
        if self.stopped() {
            return true;
        }
        self.enter(archive, name);
        self.images.part(&path);
        let mut bytes = Vec::new();
        let Ok(size) = usize::try_from(size) else {
            self.stop();
            return true;
        };
        if bytes.try_reserve_exact(size).is_err() {
            self.stop();
            return true;
        }
        bytes.resize(size, 0);
        if input.read_exact(&mut bytes).is_err() {
            self.stop();
            return true;
        }
        let job = self.layer_job();
        let task = move || {
            let layer = job.read_buffered(&path, &bytes, depth + 1, detector);
            drop(bytes);
            drop(reserved);
            layer
        };
        match std::thread::Builder::new().spawn(task) {
            Ok(worker) => pending.push(worker),
            Err(_) => self.stop(),
        }
        true
    }

    fn join_layer(&mut self, pending: &mut Pending) {
        if let Some(joined) = pending.pop() {
            let absorbed = catch_unwind(AssertUnwindSafe(|| {
                joined.ok().and_then(|layer| self.absorb_layer(layer))
            }));
            if self.stopped() || absorbed.ok().flatten().is_none() {
                self.stop();
            }
        }
    }

    fn drain_layers(&mut self, pending: &mut Pending) {
        while pending.len() != 0 {
            self.join_layer(pending);
        }
    }

    fn enter(&mut self, archive: &str, name: &str) {
        self.contents.inside += 1;
        self.images.entry(archive, name);
        self.there(archive, name);
    }

    fn layer_detector(&self, path: &str) -> Option<Cryptography> {
        match &self.detectors {
            Readers::Layered(detector) if image::is_blob(path) => {
                let apart = detector.for_layer()?;
                self.retry.split().then_some(apart)
            }
            _ => None,
        }
    }

    /// One file of an archive. A broken one says nothing about the others.
    fn inner(
        &mut self,
        archive: &str,
        name: &str,
        skipped: Option<&'static str>,
        input: &mut dyn Read,
        depth: usize,
    ) {
        self.enter(archive, name);
        // Whoever reads it could take it for a file even if it's called a folder.
        let path = within(archive, name);
        if let Some(reason) = skipped {
            return self.unread(&path, reason);
        }
        if image::is_blob(&path) {
            self.images.part(&path);
        }
        if let Some(detector) = self.layer_detector(&path) {
            let layer = self.layer_job().read(&path, input, depth + 1, detector);
            if self.absorb_layer(layer).is_none() {
                self.stop();
            }
            return;
        }
        self.guarded(&path, DAMAGED, |walk| walk.stream(&path, input, depth + 1));
    }

    fn layer_job(&self) -> LayerJob {
        LayerJob {
            limits: self.limits,
            left: self.left.fork(),
            retry: self.retry.clone(),
            held: self.held.child(),
            budget: self.budget.fork(),
            counts: self.counts.clone(),
            links: self.links.for_layer(self.cache.is_some()),
            cache: self.cache.clone(),
        }
    }

    fn absorb_layer(&mut self, layer: Layer) -> Option<()> {
        let Layer {
            detector,
            contents,
            images,
            links,
            files,
            doubts,
            bytes,
            work,
            aot_work,
            memory,
            reused,
        } = layer;
        if self.stopped()
            || self.files.checked_add(files)? > self.limits.files
            || self.doubts.checked_add(doubts)? > MAX_DOUBTS
            || bytes > self.limits.total
            || work > self.limits.work
            || aot_work > self.limits.work
            || memory > self.limits.held
        {
            return None;
        }
        let Readers::Layered(into) = &mut self.detectors else {
            return None;
        };
        self.contents.absorb(contents)?;
        self.images.absorb(images)?;
        self.links.absorb(links)?;
        into.absorb(detector)?;
        self.files += files;
        self.doubts += doubts;
        self.reused += usize::from(reused);
        Some(())
    }

    /// Reserve before growing a buffer, and release room that wasn't used.
    fn read_whole(&mut self, input: &mut dyn Read, most: u64) -> io::Result<Vec<u8>> {
        let pooled = self.counts.is_some();
        let mut bytes = Vec::new();
        loop {
            let room = most.saturating_sub(bytes.len() as u64);
            let next = room.min((bytes.len() as u64).max(64 << 10));
            if pooled {
                self.hold(next)?;
            }
            bytes.reserve_exact(next as usize);
            let count = (&mut *input).take(next).read_to_end(&mut bytes)? as u64;
            if pooled {
                self.held.release(next - count);
            }
            if count != next || next == 0 {
                bytes.shrink_to_fit();
                if !pooled {
                    self.hold(bytes.len() as u64)?;
                }
                return Ok(bytes);
            }
        }
    }
}

struct LayerJob {
    limits: Limits,
    left: Remaining,
    retry: Arc<Reached>,
    held: Held,
    budget: Budget,
    counts: Option<Arc<Counts>>,
    links: Links,
    cache: Option<Arc<Kept>>,
}

impl LayerJob {
    fn read_buffered(
        mut self,
        path: &str,
        bytes: &[u8],
        depth: usize,
        mut detector: Cryptography,
    ) -> Layer {
        let Some(cache) = self.cache.take() else {
            return self.read(path, &mut Cursor::new(bytes), depth, detector);
        };
        let key = cache.key(
            bytes,
            detector.version(),
            self.limits,
            depth,
            path,
            detector.context(),
        );
        let cached = cache
            .read::<layers::Snapshot>(&key, path, &self.held)
            .and_then(|(layer, file)| {
                catch_unwind(AssertUnwindSafe(|| layer.open(&self.links)))
                    .ok()
                    .flatten()
                    .map(|layer| (layer, file))
            });
        if let Some((layer, file)) = cached {
            self.charge(&layer);
            if !self.retry.is_over() {
                kept::used(&file);
            }
            return layer;
        }
        detector.prepare_cache();
        let retry = self.retry.clone();
        let layer = self.read(path, &mut Cursor::new(bytes), depth, detector);
        if !retry.is_over() && layer.images.is_layer(path) {
            if let Some(snapshot) = layer.snapshot() {
                let _ = cache.write(&key, path, &snapshot);
            }
        }
        layer
    }

    fn charge(&self, layer: &Layer) {
        let bytes = self.left.take(layer.bytes);
        let work = self.budget.scan.take(layer.work);
        let aot_work = self.budget.charge_aot(layer.aot_work);
        let files = self.counts.as_ref().map_or(0, |counts| {
            let previous = counts
                .files
                .fetch_add(layer.files as u64, Ordering::Relaxed);
            counts.doubts.fetch_add(layer.doubts, Ordering::Relaxed);
            previous.saturating_add(layer.files as u64)
        });
        if bytes.is_none()
            || work.is_none()
            || aot_work.is_none()
            || files > self.limits.files as u64
            || layer.memory > self.limits.held
        {
            self.retry.start_again();
        }
    }

    fn read(
        self,
        path: &str,
        input: &mut dyn Read,
        depth: usize,
        mut detector: Cryptography,
    ) -> Layer {
        let Self {
            limits,
            left,
            retry,
            held,
            budget,
            counts,
            links,
            cache: _,
        } = self;
        let mut readers: [&mut dyn Detector; 1] = [&mut detector];
        let mut layer = Walk {
            detectors: Readers::All(&mut readers),
            limits,
            left: &left,
            retry: &retry,
            held,
            doubts: 0,
            remnants: None,
            files: 0,
            budget: Rc::new(budget),
            size: 0,
            contents: Contents::default(),
            images: Images::default(),
            links,
            counts,
            threads: 1,
            cache: None,
            reused: 0,
        };
        layer.guarded(path, DAMAGED, |walk| walk.stream(path, input, depth));
        let Walk {
            files,
            doubts,
            contents,
            images,
            links,
            held,
            budget,
            ..
        } = layer;
        Layer {
            detector,
            contents,
            images,
            links,
            files,
            doubts,
            bytes: left.spent(),
            work: budget.scan.spent(),
            aot_work: budget.aot_spent(),
            memory: held.peak,
            reused: false,
        }
    }
}

/// Windows keeps no time that nobody can set back, but it can keep others from writing.
pub fn open(path: &Path) -> io::Result<std::fs::File> {
    let mut options = std::fs::OpenOptions::new();
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ: u32 = 1;
        options.share_mode(FILE_SHARE_READ);
    }
    options.read(true).open(path)
}

/// What changes with the contents of a file. Unix also has the time of the last
/// change that nobody can set back.
pub fn state(about: &std::fs::Metadata) -> io::Result<impl PartialEq> {
    #[cfg(unix)]
    let changed = {
        use std::os::unix::fs::MetadataExt;
        (about.dev(), about.ino(), about.ctime(), about.ctime_nsec())
    };
    #[cfg(not(unix))]
    let changed = ();
    Ok((about.len(), about.modified()?, changed))
}

fn memchr_count(bytes: &[u8], wanted: &[u8]) -> usize {
    aho_corasick::AhoCorasick::new([wanted])
        .map_or(usize::MAX, |search| search.find_iter(bytes).count())
}
