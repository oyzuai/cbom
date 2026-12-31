//! Goes through the folders of a file system, whatever kind it is.

use super::{damaged, Out};
use std::{
    collections::HashSet,
    io::{self, Read},
};

pub enum Node<F> {
    /// With a number that is its own.
    Folder(u64, F),
    /// The same, but it is in another place than it says. It's read at the end, unless
    /// something led to it before.
    Moved(u64, F),
    File(F),
    /// A file that is small enough to be here.
    Bytes(Vec<u8>),
    Checksum(&'static str, &'static str),
    /// What the file of this name, or this folder if there is none, has besides its
    /// contents. It is only read once it is its turn, since many can share one value.
    Besides(F),
    /// With the path that it leads to.
    Link(Vec<u8>),
    /// Devices and the like: there is nothing in them to read.
    Nothing,
    Unread(&'static str),
}

pub trait Tree {
    type Place;
    fn list(&mut self, folder: &Self::Place) -> io::Result<Vec<(String, Node<Self::Place>)>>;
    /// Extended attributes, by their names.
    fn besides(&mut self, _file: &Self::Place) -> io::Result<Vec<(String, Node<Self::Place>)>> {
        Ok(Vec::new())
    }
    fn open<'a>(&'a mut self, file: &Self::Place) -> io::Result<Box<dyn Read + 'a>>;
}

/// Longer than Linux and most others allow.
const MAX_PATH: usize = 4 << 10;
/// What one entry costs.
const ENTRY: usize = 512;

/// What a reader pays for each entry it puts into a list, which takes memory.
pub const LISTED: usize = 4 << 10;

pub const BROKEN: &str = "is damaged, so it could not be read";
/// Entries of one folder that are kept. An artifact can't have more files than this.
const MAX_LISTED: usize = 1 << 20;

/// Put an entry into the list of a folder.
pub fn add<F>(entries: &mut Vec<(String, Node<F>)>, name: String, node: Node<F>) -> io::Result<()> {
    if entries.len() >= MAX_LISTED {
        return Err(damaged());
    }
    entries.push((name, node));
    Ok(())
}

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
    let mut moved = Vec::new();
    loop {
        let Some((path, folder)) = waiting.pop() else {
            let Some((number, name, place)) = moved.pop() else {
                return Ok(());
            };
            if seen.insert(number) {
                waiting.push((name, place));
            }
            continue;
        };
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
            let below = |name: String| match path.is_empty() {
                true => name,
                false => format!("{path}/{name}"),
            };
            if let Node::Besides(place) = &node {
                match tree.besides(place) {
                    Ok(all) => {
                        for (attribute, value) in all {
                            out.pay(ENTRY)?;
                            let name = below(super::attribute_name(&name, &attribute));
                            simple(&name, value, out)?;
                        }
                    }
                    Err(_) => out.missed(&below(super::attribute_name(&name, "")), BROKEN),
                }
                continue;
            }
            let name = below(name);
            match node {
                Node::Folder(..) | Node::Moved(..) if name.len() > MAX_PATH => {
                    out.missed(&name, LONG);
                }
                Node::Moved(number, place) => {
                    out.empty(&name);
                    out.hold(2 * name.len() as u64 + 128)?;
                    moved.push((number, name, place));
                }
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
                node => simple(&name, node, out)?,
            }
        }
    }
}

/// Give out something that is all here.
fn simple<F>(name: &str, node: Node<F>, out: &mut dyn Out) -> io::Result<()> {
    match node {
        Node::Link(to) => super::link(name, &mut &to[..], out)?,
        Node::Bytes(bytes) => out.file(name, &mut &bytes[..]),
        Node::Checksum(algorithm, purpose) => out.checksum(name, algorithm, purpose),
        Node::Unread(reason) => out.missed(name, reason),
        _ => out.empty(name),
    }
    Ok(())
}
