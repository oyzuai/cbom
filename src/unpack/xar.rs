//! xar, which the installers of macOS (pkg) are: a list in XML, and behind it the
//! files, each compressed for itself.

use super::{
    cab::Exactly,
    compress::{self, TOO_MUCH},
    damaged,
    disk::{array, bytes, has, Disk, Pieces},
    link,
    xml::{value, Part, Xml},
    Out,
};
use crate::{crypto::base64, shortened};
use std::io::{self, Read};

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

/// It returns where the last file ends.
pub fn read(disk: &dyn Disk, out: &mut dyn Out) -> io::Result<u64> {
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
    let mut text = Vec::new();
    Exactly(flate2::read::ZlibDecoder::new(&list[..]), size).read_to_end(&mut text)?;
    let text = String::from_utf8_lossy(&text);
    let start = start + packed;
    let mut end = start;

    let mut files: Vec<File> = Vec::new();
    // What the tags are in that are open now.
    let mut open: Vec<&str> = Vec::new();
    let mut signatures = 0;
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
                    "file" => files.push(File::default()),
                    "checksum" | "signature" | "x-signature" if open.len() == 3 => {
                        files.push(File {
                            name: match name {
                                "checksum" => String::new(),
                                _ => format!(
                                    "(signature)/{}",
                                    value(about, "style").unwrap_or("unknown")
                                ),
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
                if name == "X509Certificate" {
                    signatures += 1;
                    let der = base64(word.as_bytes()).ok_or_else(damaged)?;
                    out.file(
                        &format!("(signature)/certificate {signatures}.cer"),
                        &mut &der[..],
                    );
                    continue;
                }
                if matches!(name, "file" | "checksum" | "signature" | "x-signature")
                    && (name == "file" || open.len() == 2)
                {
                    let file = files.pop().ok_or_else(damaged)?;
                    if let Some(at) = file.at {
                        let at = start.checked_add(at).ok_or_else(damaged)?;
                        end = end.max(at.saturating_add(file.packed));
                        // The digest of the list, which is no file.
                        if name != "checksum" {
                            let path = path(&files, &file, out)?;
                            content(disk, (at, file.packed), &file, &path, out);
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
                    ("file", "name") => {
                        file.name = match encoded {
                            true => {
                                let name = base64(word.as_bytes()).ok_or_else(damaged)?;
                                String::from_utf8_lossy(&name).into_owned()
                            }
                            false => word,
                        };
                    }
                    ("data" | "checksum" | "signature" | "x-signature", "offset") => {
                        file.at = Some(number()?);
                    }
                    ("data", "length") | ("checksum" | "signature" | "x-signature", "size") => {
                        file.packed = number()?;
                    }
                    ("data", "size") => file.size = Some(number()?),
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
    Ok(end)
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

fn content(disk: &dyn Disk, (at, size): (u64, u64), file: &File, path: &str, out: &mut dyn Out) {
    let packed = Pieces::new(disk, vec![(Some(at), size)], size);
    let mut head = vec![0; size.min(512) as usize];
    if disk.read_at(at, &mut head).is_err() {
        return out.missed(path, "is not all there");
    }
    // What it says is only believed for what has no mark.
    let mut content: Box<dyn Read> = match &file.how[..] {
        "application/x-gzip" => Box::new(flate2::read::ZlibDecoder::new(packed)),
        "application/x-bzip2" | "application/x-lzma" | "application/x-xz" => {
            let Some(kind) = compress::kind(&head) else {
                return out.missed(path, "is damaged, so it could not be read");
            };
            match compress::open(kind, &head, packed, out.memory(), &out.meter()) {
                Some(content) => Box::new(content),
                None => return out.missed(path, TOO_MUCH),
            }
        }
        "" | "application/octet-stream" => Box::new(packed),
        _ => return out.missed(path, "is compressed in a way that is not read yet"),
    };
    let Some(size) = file.size else {
        return out.file(path, &mut content);
    };
    let mut content = Exactly(content, size);
    out.file(path, &mut content);
    // Whoever got it may have had enough of it.
    let is_whole = content.1 == 0 && content.0.read(&mut [0]).is_ok_and(|more| more == 0);
    if !is_whole {
        out.missed(path, "is longer than its archive says");
    }
}
