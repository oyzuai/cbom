//! Opens an artifact, and every archive inside it, and shows each file to the
//! detectors. Nothing is ever run or written to disk.
//!
//! What it opens is untrusted. All limits count bytes and files, never time, so
//! the same artifact always gives the same answer, and reaching one is reported
//! as something that wasn't read.

use crate::{
    archive::{self, Entry},
    bundle,
    contents::{self, Content, Contents, Hashed},
    crypto::Cryptography,
    image::{self, Images},
    links::{self, Links},
    packed, phar, shortened,
    unpack::{
        self, compress, cpio,
        disk::{Disk, OnDisk, Pieces},
        dmg, program, rpm, Meter,
    },
    Budget, Detector, File, State, SPENT,
};
use serde_json::{json, Value};
use std::{
    cell::Cell,
    io::{self, Cursor, Read, Seek},
    panic::{catch_unwind, AssertUnwindSafe},
    path::Path,
    rc::Rc,
};

/// How much of one artifact is read.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// The largest single file. Archives other than tars count as one.
    pub file: u64,
    /// Everything read. A file in an archive counts again for each archive it
    /// is in, since it is read out of each. A small artifact may take less, see
    /// [`Walk::allow`].
    pub total: u64,
    /// What is in memory at one time, with archives in archives.
    pub held: u64,
    pub files: usize,
    /// Archives in archives, such as a class in a jar in a jar in an image
    /// layer. A compressed file counts as an archive.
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
    let read = |walk: &mut Walk| {
        let root = path.canonicalize()?;
        walk.top(path, name, &root)
    };
    run_mode(name, Readers::Layered(detector), limits, read)
        .unwrap_or_else(|| artifact(path, name, &mut [detector], limits))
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
    run_mode(name, Readers::Layered(detector), limits, read)
        .unwrap_or_else(|| self::bytes(bytes, name, &mut [detector], limits))
}

fn run(
    name: &str,
    detectors: &mut [&mut dyn Detector],
    limits: Limits,
    read: impl FnOnce(&mut Walk) -> io::Result<()>,
) -> Value {
    run_mode(name, Readers::All(detectors), limits, read).expect("the serial walk has no retry")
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

fn run_mode(
    name: &str,
    detectors: Readers<'_, '_>,
    limits: Limits,
    read: impl FnOnce(&mut Walk) -> io::Result<()>,
) -> Option<Value> {
    let left = Cell::new(limits.total.min(FIRST_BYTES));
    let retry = Cell::new(false);
    let mut walk = Walk {
        detectors,
        limits,
        left: &left,
        retry: &retry,
        held: 0,
        doubts: 0,
        files: 0,
        budget: Rc::new(Budget::new(limits.work.min(FIRST_WORK))),
        size: 0,
        contents: Contents::default(),
        images: Images::default(),
        links: Links::default(),
    };
    walk.detectors.each(|detector| detector.begin());
    walk.guarded(name, "could not be read", read);
    if retry.get() {
        return None;
    }
    walk.follow();
    Some(walk.answer(name))
}

struct Walk<'a, 'b> {
    detectors: Readers<'a, 'b>,
    limits: Limits,
    /// How many more bytes may be read.
    left: &'a Cell<u64>,
    retry: &'a Cell<bool>,
    held: u64,
    /// The bits of what nothing can check, in all of it.
    doubts: u64,
    files: usize,
    budget: Rc<Budget>,
    /// Of the artifact, as far as it was opened.
    size: u64,
    contents: Contents,
    /// What it says about the layers of container images.
    images: Images,
    links: Links,
}

/// Counts what comes through against what may still be read. It fails at the
/// limit: ending there would look like the end of the file.
/// A private key in a file takes 48 bytes or more.
const MAX_DOUBTS: u64 = 32 * 8;

struct Metered<'a, R> {
    input: R,
    left: &'a Cell<u64>,
    retry: &'a Cell<bool>,
}

impl<R: Read> Read for Metered<'_, R> {
    fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
        if self.retry.get() || self.left.get() == 0 && !into.is_empty() {
            return Err(io::Error::other(PAST_LIMIT));
        }
        let most = usize::try_from(self.left.get()).map_or(into.len(), |left| left.min(into.len()));
        let count = self.input.read(&mut into[..most])?;
        self.left.set(self.left.get() - count as u64);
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

fn within(archive: &str, name: &str) -> String {
    let path = format!("{archive}!/{}", name.trim_end_matches('/'));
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
}

impl unpack::Out for Files<'_, '_, '_> {
    fn file(&mut self, name: &str, content: &mut dyn Read) {
        let work = PACKED + self.path.len() + name.len();
        match self.walk.budget.unpack(work) {
            Some(()) => self.walk.inner(self.path, name, None, content, self.depth),
            None => self.missed(name, SPENT),
        }
    }

    fn missed(&mut self, name: &str, reason: &str) {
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
        if self.walk.files >= self.walk.limits.files {
            return Err(io::Error::other(PAST_LIMIT));
        }
        self.meter().pay(work)
    }

    fn same(&mut self, content: &mut dyn Read) -> io::Result<()> {
        self.walk.stream(self.path, content, self.depth + 1)
    }

    fn disk(&mut self, name: &str, disk: &dyn Disk) {
        let path = match name {
            "" => self.path.to_owned(),
            _ => within(self.path, name),
        };
        let depth = self.depth + 1;
        self.walk.guarded(&path, DAMAGED, |walk| {
            walk.budget.unpack(DISK).ok_or_else(over)?;
            match walk.image(&path, disk, depth)? {
                true => Ok(()),
                false => walk.stream(&path, &mut Pieces::whole(disk), depth),
            }
        });
    }

    fn meter(&self) -> Meter {
        Meter::new(&self.walk.budget)
    }

    fn hold(&mut self, bytes: u64) -> io::Result<()> {
        let held = self.walk.held.checked_add(bytes);
        let held = held.filter(|held| *held <= self.walk.limits.held);
        self.walk.held = held.ok_or_else(|| io::Error::other(compress::TOO_MUCH))?;
        Ok(())
    }

    fn memory(&self) -> u64 {
        self.walk.limits.held.saturating_sub(self.walk.held)
    }

    fn doubt(&mut self, bits: u64) -> bool {
        self.walk.doubts = self.walk.doubts.saturating_add(bits);
        self.walk.doubts <= MAX_DOUBTS
    }
}

impl Walk<'_, '_> {
    /// Something is in an archive, which links can lead to.
    fn there(&mut self, archive: &str, name: &str) {
        if self.pay_for(archive, name) {
            self.links.there(archive, name);
        }
    }

    fn link(&mut self, archive: &str, name: &str, to: &str) {
        if self.pay_for(archive, name) {
            self.links.link(archive, name, to);
        }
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
                1 => "has a link to something that is not in the artifact".to_owned(),
                _ => format!("has {count} links to something that is not in the artifact"),
            };
            self.unread(&archive, &reason);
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
        self.left
            .set(self.left.get() + (bytes(now) - bytes(before)));
        self.budget.allow(work(now) - work(before));
        self.size = now;
    }

    fn answer(&mut self, artifact: &str) -> Value {
        let (mut detectors, mut findings) = (Vec::new(), json!({}));
        let mut images = std::mem::take(&mut self.images);
        for (path, reason) in images.resolve(&self.contents) {
            self.unread(&path, &reason);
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
            detectors.push(record);
            findings[detector.name()] = json!(outcome.findings);
        });
        let containers = self.contents.answer(artifact, &findings);
        let images = images.answer(&findings);
        let mut answer =
            json!({"detectors": detectors, "findings": findings, "containers": containers});
        if !images.is_empty() {
            answer["images"] = json!(images);
        }
        answer
    }

    fn unread(&mut self, path: &str, reason: &str) {
        self.detectors
            .each(|detector| detector.unread(path, reason));
    }

    /// Why reading failed: the limit, or else this.
    fn why(&self, otherwise: &'static str) -> &'static str {
        if self.left.get() == 0 || self.files >= self.limits.files {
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
        let held = self.held;
        match catch_unwind(AssertUnwindSafe(|| read(self))) {
            Ok(Ok(())) => {}
            Ok(Err(_)) => self.unread(path, self.why(otherwise)),
            Err(_) => self.unread(path, BROKE),
        }
        self.held = held;
    }

    /// An artifact is a file or a folder. A link isn't followed: what it leads
    /// to is either a file of the artifact too or not part of it.
    fn top(&mut self, path: &Path, name: &str, root: &Path) -> io::Result<()> {
        let kind = std::fs::symlink_metadata(path)?.file_type();
        if kind.is_dir() {
            let mut entries: Vec<_> = std::fs::read_dir(path)?.collect::<io::Result<Vec<_>>>()?;
            entries.sort_by_key(std::fs::DirEntry::file_name);
            for entry in entries {
                let inner = format!("{name}/{}", entry.file_name().to_string_lossy());
                let read = |walk: &mut Self| walk.top(&entry.path(), &inner, root);
                self.guarded(&inner, "could not be read", read);
            }
        } else if kind.is_file() {
            let mut file = open(path)?;
            let before = state(&file.metadata()?)?;
            self.allow(file.metadata()?.len());
            self.guarded(name, DAMAGED, |walk| {
                let mut head = Vec::new();
                (&mut file).take(HEAD).read_to_end(&mut head)?;
                let inside = walk.contents.inside;
                // The image of a disk can be larger than memory.
                let disk = OnDisk::new(file.try_clone()?)?;
                let is_image = !is_stream(&head) || dmg::is_dmg(&disk);
                if is_image && walk.image(name, &disk, 0)? {
                    // The digest of the artifact itself is known already.
                    let mut digest = None;
                    if walk.contents.inside > inside && !root.is_file() {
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
                walk.stream(name, &mut file, 0)
            });
        } else if kind.is_symlink() {
            if !path.canonicalize().is_ok_and(|to| to.starts_with(root)) {
                self.unread(name, "is a link to something that is not in the artifact");
            }
        } else {
            self.unread(name, "is not a file or folder");
        }
        Ok(())
    }

    /// If this is a disk or a file system, what is on it. `false` if it isn't.
    fn image(&mut self, path: &str, disk: &dyn Disk, depth: usize) -> io::Result<bool> {
        let Some(read) = unpack::image(disk) else {
            return Ok(false);
        };
        if self.files >= self.limits.files || depth > self.limits.depth {
            self.unread(path, PAST_LIMIT);
            return Ok(true);
        }
        self.files += 1;
        read(disk, &mut Files::new(self, path, depth))?;
        Ok(true)
    }

    /// Read a file, and keep its digest if there are others in it.
    fn stream(&mut self, path: &str, input: &mut dyn Read, depth: usize) -> io::Result<()> {
        if self.files >= self.limits.files || depth > self.limits.depth {
            self.unread(path, PAST_LIMIT);
            return Ok(());
        }
        let before = self.contents.take(path);
        let mut input = Hashed::new(Metered {
            input,
            left: self.left,
            retry: self.retry,
        });
        let read = self.open(path, &mut input, depth);
        // What stands behind the end of an archive belongs to its digest too.
        let digest = if read.is_ok() { input.finish() } else { None };
        self.contents.read(path, digest, before);
        read
    }

    /// Tars and compressed files are read as they come, since an image can be
    /// larger than memory. Everything else is read whole.
    fn open<R: Read>(&mut self, path: &str, input: &mut Hashed<R>, depth: usize) -> io::Result<()> {
        let mut head = Vec::new();
        input
            .by_ref()
            .take(archive::BLOCK as u64)
            .read_to_end(&mut head)?;
        if !is_stream(&head) {
            // Few of them need a digest, and it can still be made of the bytes.
            input.stop();
        }
        let mut whole = Cursor::new(head.clone()).chain(input);
        if dmg::may_begin(&head) {
            let mut bytes = Vec::new();
            let most = self.room();
            (&mut whole).take(most).read_to_end(&mut bytes)?;
            self.held += bytes.len() as u64;
            let read = if dmg::is_dmg(&&bytes[..]) {
                self.files += 1;
                let read = self.image(path, &&bytes[..], depth).map(|_| ());
                if !is_stream(&head) {
                    let digest = contents::sha256(&bytes);
                    self.contents.add(path, Content::new(digest, false));
                }
                read
            } else if archive::ends(&bytes)
                .last()
                .is_some_and(|end| archive::is_last(&bytes, *end))
            {
                self.files += 1;
                self.whole(path, &bytes, depth);
                Ok(())
            } else {
                self.sequence(path, &head, Cursor::new(&bytes).chain(whole), depth)
            };
            self.held -= bytes.len() as u64;
            return read;
        }
        self.sequence(path, &head, whole, depth)
    }

    /// How much more can be read at once.
    fn room(&self) -> u64 {
        let held = self.limits.held.saturating_sub(self.held);
        self.limits.file.min(held)
    }

    /// What begins like this, from one end to the other if it can be.
    fn sequence(
        &mut self,
        path: &str,
        head: &[u8],
        mut whole: impl Read,
        depth: usize,
    ) -> io::Result<()> {
        if let Some(kind) = compress::kind(head) {
            let memory = self.limits.held.saturating_sub(self.held);
            let meter = Meter::new(&self.budget);
            let Some(mut inner) = compress::open(kind, head, whole, memory, &meter) else {
                self.unread(path, compress::TOO_MUCH);
                return Ok(());
            };
            inner = inner.with_aside();
            let needs = compress::needs(kind, head);
            self.budget.unpack(COMPRESSED).ok_or_else(over)?;
            self.held += needs;
            let read = self.stream(path, &mut inner, depth + 1);
            let aside = inner.aside();
            let rest = inner.rest();
            self.held -= needs;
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
            self.files += 1;
            return read(&mut whole, &mut Files::new(self, path, depth));
        }
        if archive::is_tar(head) {
            self.files += 1;
            self.images.archive(path);
            return archive::tar(&mut whole, &mut |name, entry| match entry {
                Entry::File(content) => self.inner(path, name, None, content, depth),
                Entry::Missed(reason) => {
                    self.inner(path, name, Some(reason), &mut io::empty(), depth);
                }
                Entry::Empty => self.there(path, name),
                Entry::Link(to) => {
                    self.images.entry(path, name);
                    self.link(path, name, to);
                }
            });
        }
        if head.starts_with(archive::AR) {
            self.files += 1;
            return archive::ar(&mut whole, &mut |name, entry| {
                self.inner(path, name, None, entry, depth);
            });
        }
        let most = self.room();
        let bytes = read_whole(&mut whole, most + 1)?;
        self.files += 1;
        if bytes.len() as u64 > most {
            self.unread(path, "is too large to be read whole");
            return Ok(());
        }
        if bytes.len() >= archive::BLOCK && bytes.iter().all(|byte| *byte == 0) {
            // A tar with nothing in it, such as a layer that only has settings.
            self.images.empty(path, &bytes);
            return Ok(());
        }
        self.images.file(path, &bytes);
        self.held += bytes.len() as u64;
        let before = self.contents.inside;
        if !self.image(path, &&bytes[..], depth)? {
            self.whole(path, &bytes, depth);
        }
        let is_program = contents::is_program(&bytes);
        if is_program || self.contents.inside > before {
            // What is behind a program was read by the same path.
            self.contents.take(path);
            let digest = contents::sha256(&bytes);
            self.contents.add(path, Content::new(digest, is_program));
        }
        self.held -= bytes.len() as u64;
        Ok(())
    }

    fn whole(&mut self, path: &str, bytes: &[u8], depth: usize) {
        let ends = archive::ends(bytes);
        let starts = [&b"PK\x03\x04"[..], b"PK\x05\x06"];
        let is_zip = starts.iter().any(|start| bytes.starts_with(start))
            || ends.last().is_some_and(|end| archive::is_last(bytes, *end));
        if is_zip {
            // What stands before the first file is a file by itself.
            match self.zip(path, bytes, ends.last().copied(), depth) {
                0 => {}
                _ if bytes.starts_with(b"PK\x03\x04") => self.unread(path, UNLISTED),
                _ if depth >= self.limits.depth => self.unread(path, PAST_LIMIT),
                start => self.whole(path, &bytes[..start], depth + 1),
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
        let mut each = |name: &str, file: Result<&[u8], &str>| self.packed(path, name, file, depth);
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
        self.show(path, &bytes[..end]);
        if end < bytes.len() {
            let mut files = Files::new(self, path, depth);
            unpack::Out::disk(&mut files, "", &&bytes[end..]);
        }
        program::attached(bytes, has_files, &mut Files::new(self, path, depth));
    }

    /// Returns whether more files may follow.
    fn packed(&mut self, path: &str, name: &str, file: Result<&[u8], &str>, depth: usize) -> bool {
        let skipped = file.err();
        let mut bytes = Cursor::new(file.unwrap_or_default());
        self.inner(path, name, skipped, &mut bytes, depth);
        if self.files < self.limits.files && self.left.get() > 0 {
            return true;
        }
        self.unread(path, PAST_LIMIT);
        false
    }

    /// A file for the detectors. None of them has read it unless it says so.
    fn show(&mut self, path: &str, bytes: &[u8]) {
        let budget = &self.budget;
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
                detector.unread(path, &reason);
            }
        });
    }

    /// Returns where the first file in it starts.
    fn zip(&mut self, path: &str, bytes: &[u8], end: Option<usize>, depth: usize) -> usize {
        // The list of files is kept in memory, so it is counted before.
        let listed = memchr_count(bytes, b"PK\x01\x02");
        if listed > self.limits.files.saturating_sub(self.files) {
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
        for index in 0..archive.len() {
            let name = match archive.name_for_index(index) {
                Some(Ok(name)) => name.into_owned(),
                _ => format!("(file {index})"),
            };
            match archive.by_index(index) {
                Ok(mut entry) => {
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
                        self.links
                            .link(path, &name, &String::from_utf8_lossy(&leads));
                    }
                }
                Err(_) => {
                    let reason = "is encrypted or packed in a way that is not known";
                    self.inner(path, &name, Some(reason), &mut io::empty(), depth);
                }
            }
        }
        if let Some(signature) = archive::signature(bytes, list) {
            known.push((signature.start, signature.end));
            self.show(&format!("{path}!/(signature)"), &bytes[signature]);
        }
        if archive::has_more(bytes, start, known) {
            self.unread(path, MORE);
        }
        start
    }

    /// One file of an archive. A broken one says nothing about the others.
    fn inner(
        &mut self,
        archive: &str,
        name: &str,
        skipped: Option<&str>,
        input: &mut dyn Read,
        depth: usize,
    ) {
        self.contents.inside += 1;
        self.images.entry(archive, name);
        self.there(archive, name);
        // Whoever reads it could take it for a file even if it's called a folder.
        let path = within(archive, name);
        if let Some(reason) = skipped {
            return self.unread(&path, reason);
        }
        if image::is_blob(&path) {
            self.images.part(&path);
            if let Readers::Layered(detector) = &self.detectors {
                if let Some(layer) = detector.for_layer() {
                    if self.layer(&path, input, depth + 1, layer).is_none() {
                        self.retry.set(true);
                    }
                    return;
                }
            }
        }
        self.guarded(&path, DAMAGED, |walk| walk.stream(&path, input, depth + 1));
    }

    fn layer(
        &mut self,
        path: &str,
        input: &mut dyn Read,
        depth: usize,
        mut detector: Cryptography,
    ) -> Option<()> {
        let mut readers: [&mut dyn Detector; 1] = [&mut detector];
        let mut layer = Walk {
            detectors: Readers::All(&mut readers),
            limits: self.limits,
            left: self.left,
            retry: self.retry,
            held: self.held,
            doubts: self.doubts,
            files: self.files,
            budget: self.budget.clone(),
            size: self.size,
            contents: Contents::default(),
            images: Images::default(),
            links: self.links.for_layer(),
        };
        layer.guarded(path, DAMAGED, |walk| walk.stream(path, input, depth));
        let Walk {
            files,
            doubts,
            contents,
            images,
            links,
            ..
        } = layer;
        let Readers::Layered(into) = &mut self.detectors else {
            return None;
        };
        self.contents.absorb(contents)?;
        self.images.absorb(images)?;
        self.links.absorb(links)?;
        into.absorb(detector)?;
        self.files = files;
        self.doubts = doubts;
        Some(())
    }
}

/// Windows keeps no time that nobody can set back, but it can keep others from writing.
fn open(path: &Path) -> io::Result<std::fs::File> {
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

/// All of it, without taking twice the memory for something that is very large.
fn read_whole(input: &mut dyn Read, most: u64) -> io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    loop {
        let room = most.saturating_sub(bytes.len() as u64);
        let next = room.min((bytes.len() as u64).max(64 << 10));
        bytes.reserve_exact(next as usize);
        if (&mut *input).take(next).read_to_end(&mut bytes)? as u64 != next || next == 0 {
            bytes.shrink_to_fit();
            return Ok(bytes);
        }
    }
}

fn memchr_count(bytes: &[u8], wanted: &[u8]) -> usize {
    aho_corasick::AhoCorasick::new([wanted])
        .map_or(usize::MAX, |search| search.find_iter(bytes).count())
}
