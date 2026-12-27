//! Trusted-user storage for finished layer reads, before artifact-wide analysis.

use super::Limits;
use crate::{contents, wire, WALKER};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, FileTimes, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
    time::SystemTime,
};

const FORMAT: u32 = 1;
const MAX_ENTRY: u64 = 32 << 20;
const DIGEST: usize = 32;
static TEMP: AtomicU64 = AtomicU64::new(0);

pub(super) struct Kept {
    folder: PathBuf,
    program: String,
    disabled: AtomicBool,
    #[cfg(unix)]
    owner: u32,
}

#[derive(Serialize, Deserialize, PartialEq, Eq)]
pub(super) struct Key {
    layer: String,
    walker: String,
    detector: String,
    limits: Limits,
    format: u32,
    version: String,
    program: String,
    depth: usize,
    path_bytes: usize,
    context: serde_json::Value,
}

impl Kept {
    pub(super) fn open(folder: &Path) -> io::Result<Self> {
        #[cfg(unix)]
        let owner = owner()?;
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            builder.mode(0o700);
        }
        match builder.create(folder) {
            Ok(()) => {}
            Err(why) if why.kind() == io::ErrorKind::AlreadyExists => {}
            Err(why) => return Err(why),
        }
        let meta = folder.symlink_metadata()?;
        if !meta.is_dir() {
            return Err(io::Error::other("the folder is not a plain directory"));
        }
        #[cfg(unix)]
        if !private(&meta, owner) {
            return Err(io::Error::other(
                "the folder must be owned by the scanner's user and writable only by that user",
            ));
        }
        let program = program_digest(File::open(std::env::current_exe()?)?)?;
        Ok(Self {
            folder: folder.canonicalize()?,
            program,
            disabled: AtomicBool::new(false),
            #[cfg(unix)]
            owner,
        })
    }

    pub(super) fn key(
        &self,
        bytes: &[u8],
        detector: &str,
        limits: Limits,
        depth: usize,
        path: &str,
        context: serde_json::Value,
    ) -> Key {
        Key {
            layer: contents::sha256(bytes),
            walker: WALKER.to_owned(),
            detector: detector.to_owned(),
            limits,
            format: FORMAT,
            version: env!("CARGO_PKG_VERSION").to_owned(),
            program: self.program.clone(),
            depth,
            path_bytes: path.len(),
            context,
        }
    }

    fn entry(&self, key: &Key) -> Option<PathBuf> {
        if self.disabled.load(Ordering::Relaxed) {
            return None;
        }
        let Ok(folder) = self.folder.symlink_metadata() else {
            return self.disable("the folder is unavailable");
        };
        if !folder.is_dir() {
            return self.disable("the folder is no longer a plain directory");
        }
        #[cfg(unix)]
        if !private(&folder, self.owner) {
            return self.disable("the folder no longer has private ownership and permissions");
        }
        let key = serde_json::to_vec(key).ok()?;
        Some(self.folder.join(contents::sha256(&key)))
    }

    fn disable<T>(&self, reason: &str) -> Option<T> {
        if !self.disabled.swap(true, Ordering::Relaxed) {
            eprintln!("oyzu-cbom: ignoring --kept: {reason}");
        }
        None
    }

    fn plain(&self, meta: &fs::Metadata) -> Option<()> {
        if !meta.is_file() {
            return self.disable("an entry is not a plain file");
        }
        #[cfg(unix)]
        if !private(meta, self.owner) {
            return self.disable("an entry does not have private ownership and permissions");
        }
        Some(())
    }

    pub(super) fn read<T: DeserializeOwned>(&self, key: &Key, prefix: &str) -> Option<T> {
        let path = self.entry(key)?;
        self.plain(&path.symlink_metadata().ok()?)?;
        let mut open = OpenOptions::new();
        open.read(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            open.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }
        let mut file = open.open(path).ok()?;
        let meta = file.metadata().ok()?;
        self.plain(&meta)?;
        if meta.len() > MAX_ENTRY || meta.len() <= DIGEST as u64 {
            return None;
        }
        let mut bytes = Vec::new();
        bytes.try_reserve_exact(meta.len() as usize + 1).ok()?;
        (&mut file)
            .take(meta.len() + 1)
            .read_to_end(&mut bytes)
            .ok()?;
        if bytes.len() as u64 != meta.len() {
            return None;
        }
        let (digest, body) = bytes.split_at_checked(DIGEST)?;
        if Sha256::digest(body).as_slice() != digest {
            return None;
        }
        let (found, layer): (Key, &serde_json::value::RawValue) =
            serde_json::from_slice(body).ok()?;
        if found != *key {
            return None;
        }
        let layer = wire::within(prefix, || serde_json::from_str(layer.get())).ok()?;
        let _ = file.set_times(FileTimes::new().set_modified(SystemTime::now()));
        Some(layer)
    }

    pub(super) fn write(&self, key: &Key, prefix: &str, layer: &impl Serialize) -> Option<()> {
        let path = self.entry(key)?;
        if let Ok(meta) = path.symlink_metadata() {
            self.plain(&meta)?;
        }
        let mut body = Bounded(Vec::new());
        wire::within(prefix, || serde_json::to_writer(&mut body, &(key, layer))).ok()?;
        let Bounded(body) = body;
        let digest = Sha256::digest(&body);
        let suffix = TEMP.fetch_add(1, Ordering::Relaxed);
        let temp = self
            .folder
            .join(format!(".kept-{}-{suffix}", std::process::id()));
        let mut open = OpenOptions::new();
        open.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            open.mode(0o600);
        }
        let mut file = open.open(&temp).ok()?;
        let written = file.write_all(&digest).and_then(|()| file.write_all(&body));
        drop(file);
        let wrote = written.and_then(|()| fs::rename(&temp, path));
        if wrote.is_err() {
            let _ = fs::remove_file(temp);
        }
        wrote.ok()
    }
}

struct Bounded(Vec<u8>);

impl Write for Bounded {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if self
            .0
            .len()
            .saturating_add(bytes.len())
            .saturating_add(DIGEST) as u64
            > MAX_ENTRY
        {
            return Err(io::Error::other("layer entry is too large"));
        }
        self.0.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn program_digest(mut file: File) -> io::Result<String> {
    let mut hash = Sha256::new();
    let mut bytes = vec![0; 64 << 10];
    loop {
        let read = file.read(&mut bytes)?;
        if read == 0 {
            return Ok(contents::hex(&hash.finalize()));
        }
        hash.update(&bytes[..read]);
    }
}

#[cfg(unix)]
fn private(meta: &fs::Metadata, owner: u32) -> bool {
    use std::os::unix::fs::MetadataExt;
    meta.uid() == owner && meta.mode() & 0o022 == 0
}

#[cfg(unix)]
fn owner() -> io::Result<u32> {
    // std exposes file ownership, but has no safe effective-user-ID API.
    use std::process::Command;
    for program in ["/usr/bin/id", "/bin/id"] {
        if let Ok(output) = Command::new(program).arg("-u").output() {
            if output.status.success() {
                if let Ok(owner) = String::from_utf8_lossy(&output.stdout).trim().parse() {
                    return Ok(owner);
                }
            }
        }
    }
    Err(io::Error::other(
        "could not check the scanner's effective user ID",
    ))
}
