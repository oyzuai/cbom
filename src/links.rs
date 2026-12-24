//! Links in archives and packages. One that leads to something in the artifact says
//! nothing new, since that is read where it is. One that leads out of it is reported:
//! what is there takes part in what the artifact does, and nobody has seen it.

use std::{
    collections::{hash_map::RandomState, BTreeMap, HashMap, HashSet},
    hash::BuildHasher,
    rc::Rc,
};

/// How many paths and how much text of links are kept. Links that can't be told
/// apart any more count as leading out.
const MAX_PATHS: usize = 4 << 20;
const MAX_TEXT: usize = 32 << 20;
/// As many as Linux follows.
const MAX_STEPS: usize = 40;
/// What is in these is made while the system runs, so there is no file to read.
const MADE: [&str; 4] = ["dev", "proc", "run", "sys"];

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
    lost: BTreeMap<Rc<str>, usize>,
    text: usize,
    archive: Option<Rc<str>>,
}

struct Link {
    archive: Rc<str>,
    name: Box<str>,
    to: Box<str>,
}

fn steps(path: &str) -> impl DoubleEndedIterator<Item = &str> {
    path.split('/').filter(|step| !matches!(*step, "" | "."))
}

impl Links {
    fn top(&self, archive: &str) -> u64 {
        let around = archive.rsplit_once("!/").map_or("", |(around, _)| around);
        self.keys.hash_one(around)
    }

    fn below(&self, folder: u64, name: &str) -> u64 {
        self.keys.hash_one((folder, name))
    }

    /// A file or a folder is here, and so is every folder that it is in.
    pub fn there(&mut self, archive: &str, name: &str) {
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
        let archive = match &self.archive {
            Some(known) if **known == *archive => known.clone(),
            _ => self.archive.insert(archive.into()).clone(),
        };
        let size = name.len() + to.len() + size_of::<(u64, Link)>();
        if self.text + size > MAX_TEXT {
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
    pub fn leading_out(&self, mut pay: impl FnMut(usize) -> bool) -> BTreeMap<Rc<str>, usize> {
        let mut out = self.lost.clone();
        for link in self.links.values().flatten() {
            if !self.is_there(link, &mut pay) {
                *out.entry(link.archive.clone()).or_default() += 1;
            }
        }
        out
    }

    fn is_there(&self, link: &Link, pay: &mut impl FnMut(usize) -> bool) -> bool {
        let mut path = vec![self.top(&link.archive)];
        let mut left: Vec<&str> = steps(&link.to).rev().collect();
        if !link.to.starts_with('/') {
            left.extend(steps(&link.name).rev().skip(1));
        }
        let mut followed = 0;
        if !pay(link.to.len() + link.name.len() + 64) {
            return false;
        }
        while let Some(step) = left.pop() {
            if step == ".." {
                // The top is above itself.
                path.truncate((path.len() - 1).max(1));
                continue;
            }
            let next = self.below(path[path.len() - 1], step);
            let Some(link) = self.links.get(&next).and_then(|links| links.last()) else {
                path.push(next);
                continue;
            };
            followed += 1;
            if followed > MAX_STEPS || !pay(link.to.len() + 64) {
                return false;
            }
            if link.to.starts_with('/') {
                path.truncate(1);
            }
            left.extend(steps(&link.to).rev());
        }
        let is_made = |first: &u64| MADE.iter().any(|name| self.below(path[0], name) == *first);
        // A disk image for a Mac has this link, to drop the app on.
        let is_apps = path.len() == 2 && path[1] == self.below(path[0], "Applications");
        path.len() == 1
            || is_apps
            || self.there.contains(&path[path.len() - 1])
            || path.get(1).is_some_and(is_made)
    }
}
