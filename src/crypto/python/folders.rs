//! The folders of all files as one tree, since files that lie deep share most of
//! their paths. A folder is told by its number, and has a larger one than the
//! folder around it.

use super::{Names, Sym};
use std::collections::HashMap;

#[derive(serde::Serialize, serde::Deserialize)]
struct Folder {
    around: u32,
    depth: u32,
    name: Sym,
}

#[derive(serde::Serialize, serde::Deserialize)]
pub(super) struct Folders {
    all: Vec<Folder>,
    #[serde(with = "crate::wire::pairs")]
    inner: HashMap<(u32, Sym), u32>,
    /// The folders that the last path went through. The next one is mostly near.
    last: Vec<u32>,
}

/// The memory for one of them, in bytes.
pub(super) const SIZE: usize = 64;

impl Folders {
    pub(super) fn new(names: &mut Names) -> Self {
        let top = Folder {
            around: 0,
            depth: 0,
            name: names.of(""),
        };
        Self {
            all: vec![top],
            inner: HashMap::new(),
            last: Vec::new(),
        }
    }

    pub(super) fn absorb(&mut self, other: Self, symbol: impl Fn(Sym) -> Sym) -> Vec<u32> {
        let Self {
            all,
            inner: _,
            last,
        } = other;
        let mut folders = vec![0];
        for Folder {
            around,
            depth,
            name,
        } in all.into_iter().skip(1)
        {
            let around = folders[around as usize];
            let name = symbol(name);
            let next = self.all.len() as u32;
            let known = *self.inner.entry((around, name)).or_insert(next);
            if known == next {
                self.all.push(Folder {
                    around,
                    depth,
                    name,
                });
            }
            folders.push(known);
        }
        self.last = last.into_iter().map(|at| folders[at as usize]).collect();
        folders
    }

    /// The number of the last of these, and how many of them are new.
    pub(super) fn add<'t>(
        &mut self,
        parts: impl Iterator<Item = &'t str>,
        names: &mut Names,
    ) -> (u32, usize) {
        let before = self.all.len();
        let mut at = 0;
        for (depth, part) in parts.enumerate() {
            let same = self.last.get(depth).copied();
            let same = same.filter(|same| names.text(self.all[*same as usize].name) == part);
            if let Some(same) = same {
                at = same;
                continue;
            }
            self.last.truncate(depth);
            let name = names.of(part);
            let next = self.all.len() as u32;
            let known = *self.inner.entry((at, name)).or_insert(next);
            if known == next {
                self.all.push(Folder {
                    around: at,
                    depth: depth as u32 + 1,
                    name,
                });
            }
            self.last.push(known);
            at = known;
        }
        (at, self.all.len() - before)
    }

    pub(super) fn count(&self) -> u32 {
        self.all.len() as u32
    }

    pub(super) fn around(&self, folder: u32) -> u32 {
        self.all[folder as usize].around
    }

    pub(super) fn depth(&self, folder: u32) -> u32 {
        self.all[folder as usize].depth
    }

    pub(super) fn name(&self, folder: u32) -> Sym {
        self.all[folder as usize].name
    }

    pub(super) fn inner(&self, folder: u32, name: Sym) -> Option<u32> {
        self.inner.get(&(folder, name)).copied()
    }

    /// The one that is so many folders up.
    pub(super) fn up(&self, mut folder: u32, count: usize) -> u32 {
        for _ in 0..count.min(self.depth(folder) as usize) {
            folder = self.around(folder);
        }
        folder
    }

    /// How many folders both paths begin with, and how many had to be looked at.
    pub(super) fn shared(&self, mut one: u32, mut other: u32) -> (u32, u64) {
        let mut steps = 1;
        while one != other {
            // The inner one has the larger number.
            if one > other {
                one = self.around(one);
            } else {
                other = self.around(other);
            }
            steps += 1;
        }
        (self.depth(one), steps)
    }
}
