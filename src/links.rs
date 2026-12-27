//! Links in archives and packages. One that leads to something in the artifact says
//! nothing new, since that is read where it is. One that leads out of it is reported:
//! what is there takes part in what the artifact does, and nobody has seen it.

use std::{
    collections::{hash_map::RandomState, BTreeMap, HashMap, HashSet},
    hash::BuildHasher,
    sync::Arc,
};

/// How many paths and how much text of links are kept. Links that can't be told
/// apart any more count as leading out.
const MAX_PATHS: usize = 4 << 20;
const MAX_TEXT: usize = 32 << 20;
/// Longer paths than Linux opens, and deeper ones than anybody has, are not kept
/// either. Each step of a path takes time, and an archive can have a million paths.
const MAX_NAME: usize = 4096;
const MAX_DEEP: usize = 128;
/// What a step of a path costs, and a byte.
const STEP: usize = 192;
const BYTE: usize = 2;
/// As many as Linux follows.
const MAX_STEPS: usize = 40;
/// What is in these is made while the system runs, so there is no file to read.
const MADE: [&[&str]; 6] = [
    &["dev"],
    &["proc"],
    &["sys"],
    // Most of what is in `/run` comes from whoever starts the system, such as the keys
    // of a container. These never hold any.
    &["run", "lock"],
    &["run", "systemd", "resolve"],
    &["run", "utmp"],
];
/// But not what these lead to: for each program that runs they are files and
/// folders of the machine.
const OUTSIDE: [&str; 4] = ["root", "cwd", "exe", "map_files"];

/// The paths of all archives, as sums that begin with what the archive is in: the
/// layers of an image have their files at the same place, and so do the two parts of
/// a Debian package.
#[derive(Default)]
pub struct Links {
    keys: RandomState,
    there: HashSet<u64>,
    /// The layers of an image can have several of one name.
    links: HashMap<u64, Vec<Link>>,
    /// Those that there was no room for, by archive.
    lost: BTreeMap<Arc<str>, usize>,
    text: usize,
    archive: Option<Arc<str>>,
    trace: Option<Trace>,
}

#[derive(Default, serde::Serialize, serde::Deserialize)]
pub(crate) struct Trace {
    entries: Vec<Tracing>,
    size: usize,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Tracing {
    #[serde(with = "crate::wire::path")]
    archive: String,
    name: String,
    to: Option<String>,
}

struct Link {
    archive: Arc<str>,
    name: Box<str>,
    to: Box<str>,
}

fn steps(path: &str) -> impl DoubleEndedIterator<Item = &str> {
    path.split('/').filter(|step| !matches!(*step, "" | "."))
}

fn is_kept(path: &str) -> bool {
    path.len() <= MAX_NAME && steps(path).nth(MAX_DEEP).is_none()
}

/// What it takes to keep a path.
pub fn work(archive: &str, name: &str) -> usize {
    archive.len() + cost(name)
}

fn cost(path: &str) -> usize {
    if path.len() > MAX_NAME {
        return STEP;
    }
    let slashes = path.bytes().filter(|byte| *byte == b'/').count();
    BYTE * path.len() + STEP * (slashes + 1)
}

/// Names that aren't text were made into it, so two of them can look the same.
fn is_known(path: &str) -> bool {
    is_kept(path) && !path.contains(char::REPLACEMENT_CHARACTER)
}

impl Links {
    pub(crate) fn for_layer(&self, trace: bool) -> Self {
        Self {
            keys: self.keys.clone(),
            trace: trace.then(Trace::default),
            ..Self::default()
        }
    }

    pub(crate) fn trace(&self) -> Option<&Trace> {
        self.trace.as_ref()
    }

    pub(crate) fn restore(&mut self, trace: Trace) -> Option<()> {
        if trace.size > MAX_TEXT || trace.entries.len() > MAX_PATHS {
            return None;
        }
        self.trace = None;
        for Tracing { archive, name, to } in trace.entries {
            if let Some(to) = to {
                self.link(&archive, &name, &to);
            } else {
                self.there(&archive, &name);
            }
        }
        Some(())
    }

    fn remember(&mut self, archive: &str, name: &str, to: Option<&str>) {
        let Some(trace) = &mut self.trace else {
            return;
        };
        trace.size += archive.len() + name.len() + to.map_or(0, str::len) + size_of::<Tracing>();
        if trace.size > MAX_TEXT {
            self.trace = None;
        } else {
            trace.entries.push(Tracing {
                archive: archive.to_owned(),
                name: name.to_owned(),
                to: to.map(str::to_owned),
            });
        }
    }

    pub(crate) fn absorb(&mut self, other: Self) -> Option<()> {
        let Self {
            keys: _,
            there,
            links,
            lost,
            text,
            archive,
            trace: _,
        } = other;
        if self.there.len() + there.len() > MAX_PATHS || self.text + text > MAX_TEXT {
            return None;
        }
        self.there.extend(there);
        for (place, links) in links {
            self.links.entry(place).or_default().extend(links);
        }
        for (archive, count) in lost {
            *self.lost.entry(archive).or_default() += count;
        }
        self.text += text;
        if archive.is_some() {
            self.archive = archive;
        }
        Some(())
    }

    fn top(&self, archive: &str) -> u64 {
        let around = archive.rsplit_once("!/").map_or("", |(around, _)| around);
        self.keys.hash_one(around)
    }

    fn below(&self, folder: u64, name: &str) -> u64 {
        self.keys.hash_one((folder, name))
    }

    /// A file or a folder is here, and so is every folder that it is in.
    pub fn there(&mut self, archive: &str, name: &str) {
        self.remember(archive, name, None);
        if !is_kept(name) {
            return;
        }
        let mut path = vec![self.top(archive)];
        for step in steps(name) {
            if step == ".." {
                path.truncate((path.len() - 1).max(1));
                continue;
            }
            let next = self.below(path[path.len() - 1], step);
            path.push(next);
            if self.there.len() < MAX_PATHS {
                self.there.insert(next);
            }
        }
    }

    pub fn link(&mut self, archive: &str, name: &str, to: &str) {
        self.remember(archive, name, Some(to));
        let archive = match &self.archive {
            Some(known) if **known == *archive => known.clone(),
            _ => self.archive.insert(archive.into()).clone(),
        };
        let size = name.len() + to.len() + size_of::<(u64, Link)>();
        if self.text + size > MAX_TEXT || !is_known(name) || !is_known(to) {
            *self.lost.entry(archive).or_default() += 1;
            return;
        }
        self.text += size;
        let mut path = vec![self.top(&archive)];
        for step in steps(name) {
            if step == ".." {
                path.truncate((path.len() - 1).max(1));
            } else {
                path.push(self.below(path[path.len() - 1], step));
            }
        }
        let link = Link {
            archive,
            name: name.into(),
            to: to.into(),
        };
        let place = path[path.len() - 1];
        self.links.entry(place).or_default().push(link);
    }

    /// How many links of each archive lead to nothing that is known. `pay` says
    /// whether that much more may be done.
    pub fn leading_out(&self, mut pay: impl FnMut(usize) -> bool) -> BTreeMap<Arc<str>, usize> {
        let mut out = self.lost.clone();
        // Where it ends must not depend on the sums, which are others each time.
        let mut links: Vec<_> = self.links.values().flatten().collect();
        links.sort_unstable_by_key(|link| (&link.archive, &link.name, &link.to));
        for link in links {
            if !self.is_there(link, &mut pay) {
                *out.entry(link.archive.clone()).or_default() += 1;
            }
        }
        out
    }

    /// Whether this step goes from what Linux makes to a file of the machine. No
    /// step after it comes back.
    fn is_outside(&self, path: &[u64], step: &str) -> bool {
        let is = |at: usize, name: &str| path.get(at) == Some(&self.below(path[at - 1], name));
        let last = path.len() - 1;
        let is_open = last > 1 && is(last, "fd") && !matches!(step, "0" | "1" | "2");
        is(1, "proc") && (OUTSIDE.contains(&step) || is_open) || is(1, "dev") && is_open
    }

    fn is_there(&self, link: &Link, pay: &mut impl FnMut(usize) -> bool) -> bool {
        let mut path = vec![self.top(&link.archive)];
        let mut left: Vec<&str> = steps(&link.to).rev().collect();
        if !link.to.starts_with('/') {
            left.extend(steps(&link.name).rev().skip(1));
        }
        let mut followed = 0;
        if !pay(cost(&link.to) + cost(&link.name)) {
            return false;
        }
        while let Some(step) = left.pop() {
            if step == ".." {
                // The top is above itself.
                path.truncate((path.len() - 1).max(1));
                continue;
            }
            if self.is_outside(&path, step) {
                return false;
            }
            let next = self.below(path[path.len() - 1], step);
            let Some(link) = self.links.get(&next).and_then(|links| links.last()) else {
                path.push(next);
                continue;
            };
            followed += 1;
            if followed > MAX_STEPS || !pay(cost(&link.to)) {
                return false;
            }
            if link.to.starts_with('/') {
                path.truncate(1);
            }
            left.extend(steps(&link.to).rev());
        }
        let is_made = |made: &&[&str]| {
            path.len() > made.len()
                && (1..=made.len()).all(|at| path[at] == self.below(path[at - 1], made[at - 1]))
        };
        // A disk image for a Mac has this link, to drop the app on.
        let is_apps = path.len() == 2 && path[1] == self.below(path[0], "Applications");
        path.len() == 1
            || is_apps
            || self.there.contains(&path[path.len() - 1])
            || MADE.iter().any(is_made)
    }
}
