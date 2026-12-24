//! Goes through the folders of a file system, whatever kind it is.

use super::Out;
use std::{
    collections::HashSet,
    io::{self, Read},
};

pub enum Node<F> {
    /// With a number that is its own.
    Folder(u64, F),
    File(F),
    /// With the path that it leads to.
    Link(Vec<u8>),
    /// Devices and the like: there is nothing in them to read.
    Nothing,
    Unread(&'static str),
}

pub trait Tree {
    type Place;
    fn list(&mut self, folder: &Self::Place) -> io::Result<Vec<(String, Node<Self::Place>)>>;
    fn open<'a>(&'a mut self, file: &Self::Place) -> io::Result<Box<dyn Read + 'a>>;
}

/// Longer than Linux and most others allow.
const MAX_PATH: usize = 4 << 10;
/// What one entry costs.
const ENTRY: usize = 512;

/// What a reader pays for each entry it puts into a list, which takes memory.
pub const LISTED: usize = 4 << 10;

pub const BROKEN: &str = "is damaged, so it could not be read";
const LOOP: &str = "is a folder that is inside itself, or in two places";
const LONG: &str = "is a folder whose path is longer than can be";

/// One that is broken says nothing about the others.
pub fn walk<T: Tree>(
    tree: &mut T,
    root: u64,
    place: T::Place,
    out: &mut dyn Out,
) -> io::Result<()> {
    let mut seen = HashSet::from([root]);
    let mut waiting = vec![(String::new(), place)];
    while let Some((path, folder)) = waiting.pop() {
        let entries = match tree.list(&folder) {
            Ok(entries) => entries,
            Err(error) => {
                // Unless there is no more work to be done at all.
                out.pay(ENTRY)?;
                if path.is_empty() {
                    return Err(error);
                }
                out.missed(&path, BROKEN);
                continue;
            }
        };
        for (name, node) in entries {
            out.pay(ENTRY)?;
            let name = match path.is_empty() {
                true => name,
                false => format!("{path}/{name}"),
            };
            match node {
                Node::Nothing => out.empty(&name),
                Node::Link(to) => super::link(&name, &mut &to[..], out)?,
                Node::Unread(reason) => out.missed(&name, reason),
                Node::Folder(..) if name.len() > MAX_PATH => out.missed(&name, LONG),
                Node::Folder(number, _) if !seen.insert(number) => out.missed(&name, LOOP),
                Node::Folder(_, place) => {
                    out.empty(&name);
                    out.hold(2 * name.len() as u64 + 64)?;
                    waiting.push((name, place));
                }
                Node::File(place) => match tree.open(&place) {
                    Ok(mut content) => out.file(&name, &mut content),
                    Err(_) => out.missed(&name, BROKEN),
                },
            }
        }
    }
    Ok(())
}
