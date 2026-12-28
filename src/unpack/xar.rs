//! xar, which the installers of macOS (pkg) are: a list in XML, and behind it the
//! files, each compressed for itself.

use super::{
    attribute_name,
    cab::Exactly,
    compress::{self, TOO_MUCH},
    damaged,
    disk::{self, array, bytes, has, Disk, Pieces, Runs},
    link, parts, signature,
    tree::BROKEN,
    used::outside,
    xml::{value, Part, Xml},
    zlib, Out, BEHIND, SHORT,
};
use crate::{crypto::base64, shortened};
use flate2::bufread::ZlibDecoder;
use sha2::Digest;
use std::{
    collections::HashMap,
    io::{self, BufRead, Read},
};

/// Of the list, once it is unpacked.
const MAX_LIST: u64 = 64 << 20;
const MAX_DEPTH: usize = 128;
const MAX_PATH: usize = 4 << 10;
/// What it costs to read one tag.
const TAG: usize = 64;

pub fn is_xar(disk: &dyn Disk) -> bool {
    has(disk, 0, b"xar!")
}

/// A file, or something else that the list describes in the same way.
#[derive(Default)]
struct File {
    name: String,
    at: Option<u64>,
    /// How much of the file it takes, and how much it is when it is unpacked.
    packed: u64,
    size: Option<u64>,
    how: String,
    /// Whether it is a file, a folder or a link, and to what.
    kind: String,
    to: String,
}

/// Nothing that the list says of a file is longer, but for the tags that are `LONG`.
const MAX_WORD: usize = 128;
const LONG: [&str; 4] = ["name", "link", "X509Certificate", "SignatureValue"];

pub fn read(disk: &dyn Disk, out: &mut dyn Out) -> io::Result<()> {
    let head: [u8; 28] = array(disk, 0)?;
    let start = u64::from(u16::from_be_bytes([head[4], head[5]]));
    let number = |at: usize| u64::from_be_bytes(std::array::from_fn(|index| head[at + index]));
    let (packed, size) = (number(8), number(16));
    if size > MAX_LIST {
        return Err(io::Error::other(TOO_MUCH));
    }
    out.hold(size)?;
    let meter = out.meter();
    meter.pay(size as usize)?;
    let list = bytes(disk, start, packed, &meter)?;
    let text = zlib(&list, size)?;
    // Not all that can stand in there is known below.
    out.file("(list)", &mut &text[..]);
    let text = String::from_utf8_lossy(&text);
    let mut used = vec![(0, 28), (start, start + packed)];
    let start = start + packed;

    let mut files: Vec<File> = Vec::new();
    // What the tags are in that are open now.
    let mut open: Vec<&str> = Vec::new();
    let (mut signatures, mut others) = (0, 0);
    // Of the list. There is one.
    let (mut has_digest, mut digests) = (false, compress::Aside::default());
    let mut known = HashMap::new();
    let mut words = String::new();
    let mut encoded = false;
    for part in Xml::new(&text) {
        out.pay(TAG)?;
        match part {
            Part::Open(name, about) => {
                if open.len() >= MAX_DEPTH {
                    return Err(damaged());
                }
                open.push(name);
                words.clear();
                match name {
                    // The second is an extended attribute of the file that it is in.
                    "file" | "ea" => files.push(File::default()),
                    "checksum" | "signature" | "x-signature" if open.len() == 3 => {
                        files.push(File {
                            name: match name {
                                "checksum" => String::new(),
                                _ => format!(
                                    "(signature)/{}",
                                    value(about, "style").unwrap_or("unknown")
                                ),
                            },
                            how: match name {
                                "checksum" => value(about, "style").unwrap_or_default().to_owned(),
                                _ => String::new(),
                            },
                            ..File::default()
                        });
                    }
                    "name" => encoded = value(about, "enctype") == Some("base64"),
                    "encoding" => {
                        if let (Some(file), Some(how)) = (files.last_mut(), value(about, "style")) {
                            file.how = how.to_owned();
                        }
                    }
                    _ => {}
                }
            }
            Part::Text(text) => words.push_str(&text),
            Part::Close(name) => {
                if open.pop() != Some(name) {
                    return Err(damaged());
                }
                let above = open.last().copied().unwrap_or_default();
                let word = std::mem::take(&mut words);
                if word.len() > MAX_WORD && !LONG.contains(&name) {
                    others += 1;
                    out.file(&format!("(list)/{others}"), &mut word.as_bytes());
                }
                if name == "X509Certificate" {
                    signatures += 1;
                    let der = base64(word.as_bytes()).ok_or_else(damaged)?;
                    out.file(
                        &format!("(signature)/certificate {signatures}.cer"),
                        &mut &der[..],
                    );
                    continue;
                }
                if matches!(name, "file" | "ea")
                    || matches!(name, "checksum" | "signature" | "x-signature") && open.len() == 2
                {
                    let mut file = files.pop().ok_or_else(damaged)?;
                    if let Some(at) = file.at {
                        let at = start.checked_add(at).ok_or_else(damaged)?;
                        out.hold(32)?;
                        used.push((at, at.saturating_add(file.packed)));
                        // The digest of the list is no file, if it is that.
                        let is_digest = name == "checksum" && {
                            let digest =
                                digest(&file.how, &list, &mut known).filter(|_| !has_digest);
                            file.how.clear();
                            digest.is_some_and(|digest| {
                                file.packed == digest.len() as u64 && has(disk, at, digest)
                            })
                        };
                        has_digest |= is_digest;
                        if name == "checksum" && !is_digest && file.packed < SHORT as u64 {
                            digests.add(&bytes(disk, at, file.packed, &meter)?);
                        } else if !is_digest {
                            let path = match name {
                                "ea" => {
                                    let (of, above) = files.split_last().ok_or_else(damaged)?;
                                    attribute_name(&path(above, of, out)?, &file.name)
                                }
                                "checksum" => "(checksum)".to_owned(),
                                _ => path(&files, &file, out)?,
                            };
                            let part = disk::Part::new(disk, at, file.packed);
                            // Others than PKCS #7 are only a number.
                            let is_signature = matches!(name, "signature" | "x-signature")
                                && part.size() == file.packed
                                && has(&part, 0, &[0x30]);
                            match is_signature {
                                true => signature::file(&path, &part, true, out)?,
                                false => content(disk, (at, file.packed), &file, &path, out),
                            }
                        }
                    } else if name == "file" {
                        let path = path(&files, &file, out)?;
                        // Another name of a file has its size too.
                        let is_name = file.kind == "hardlink";
                        match file.size {
                            _ if file.kind == "symlink" => {
                                link(&path, &mut file.to.as_bytes(), out)?;
                            }
                            Some(1..) if !is_name => out.missed(&path, "is not in this file"),
                            _ => out.empty(&path),
                        }
                    }
                    continue;
                }
                let Some(file) = files.last_mut() else {
                    continue;
                };
                let number = || word.trim().parse::<u64>().map_err(|_| damaged());
                match (above, name) {
                    ("file" | "ea", "name") => {
                        file.name = match encoded {
                            true => {
                                let name = base64(word.as_bytes()).ok_or_else(damaged)?;
                                String::from_utf8_lossy(&name).into_owned()
                            }
                            false => word,
                        };
                    }
                    ("data" | "ea" | "checksum" | "signature" | "x-signature", "offset") => {
                        file.at = Some(number()?);
                    }
                    ("data" | "ea", "length")
                    | ("checksum" | "signature" | "x-signature", "size") => {
                        file.packed = number()?;
                    }
                    ("data" | "ea", "size") => file.size = Some(number()?),
                    ("file", "type") => file.kind = word,
                    ("file", "link") => file.to = word,
                    _ => {}
                }
            }
        }
    }
    if !open.is_empty() {
        return Err(damaged());
    }
    parts(&digests, "(checksum)", out);
    outside(disk, used, "unused", out)
}

/// Of the packed list, in one of the ways that macOS knows. It can be asked for many times,
/// and is only made once for each way.
fn digest<'a>(
    how: &str,
    list: &[u8],
    known: &'a mut HashMap<&'static str, Vec<u8>>,
) -> Option<&'a [u8]> {
    let how = ["sha1", "sha256", "sha512"]
        .into_iter()
        .find(|known| *known == how)?;
    Some(known.entry(how).or_insert_with(|| match how {
        "sha1" => sha1::Sha1::digest(list).to_vec(),
        "sha256" => sha2::Sha256::digest(list).to_vec(),
        _ => sha2::Sha512::digest(list).to_vec(),
    }))
}

fn path(above: &[File], file: &File, out: &mut dyn Out) -> io::Result<String> {
    let names: Vec<&str> = above
        .iter()
        .chain([file])
        .map(|file| &file.name[..])
        .collect();
    out.pay(names.iter().map(|name| name.len()).sum())?;
    Ok(shortened(&names.join("/"), MAX_PATH).into_owned())
}

/// One file, and what stands behind the end of its packed bytes.
fn content(disk: &dyn Disk, (at, size): (u64, u64), file: &File, path: &str, out: &mut dyn Out) {
    let packed = Pieces::new(disk, Runs::one(at, size), size);
    let mut head = vec![0; size.min(512) as usize];
    if disk.read_at(at, &mut head).is_err() {
        return out.missed(path, "is not all there");
    }
    // What it says is only believed for what has no mark.
    match &file.how[..] {
        "application/x-gzip" => {
            let mut content = ZlibDecoder::new(io::BufReader::new(packed));
            if give(&mut content, file.size, path, out) {
                behind(content.into_inner(), path, out);
            }
        }
        "application/x-bzip2" | "application/x-lzma" | "application/x-xz" => {
            let Some(kind) = compress::kind(&head) else {
                return out.missed(path, BROKEN);
            };
            let opened = compress::open(kind, &head, packed, out.memory(), &out.meter());
            let Some(mut content) = opened else {
                return out.missed(path, TOO_MUCH);
            };
            if give(&mut content, file.size, path, out) {
                match content.rest() {
                    Ok(Some(rest)) => behind(rest, path, out),
                    Ok(None) => {}
                    Err(_) => out.missed(path, BROKEN),
                }
            }
        }
        "" | "application/octet-stream" => {
            let mut content = packed;
            give(&mut content, file.size, path, out);
        }
        _ => out.missed(path, "is compressed in a way that is not read yet"),
    }
}

/// Whether it was read up to its end.
fn give(content: &mut dyn Read, size: Option<u64>, path: &str, out: &mut dyn Out) -> bool {
    let is_whole = match size {
        Some(size) => {
            let mut content = Exactly(&mut *content, size);
            out.file(path, &mut content);
            content.1 == 0
        }
        None => {
            out.file(path, content);
            true
        }
    };
    // Whoever got it may have had enough of it.
    let ends = is_whole && content.read(&mut [0]).is_ok_and(|more| more == 0);
    if !ends && size.is_some() {
        out.missed(path, "is longer than its archive says");
    }
    ends
}

fn behind(mut rest: impl BufRead, path: &str, out: &mut dyn Out) {
    if rest.fill_buf().is_ok_and(|rest| !rest.is_empty()) {
        out.file(&format!("{path} {BEHIND}"), &mut rest);
    }
}
