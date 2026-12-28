//! What a container image says about its layers: in which order they lie on each
//! other, what made each, and what a later one hides of those below it.
//!
//! An image is an archive or folder of blobs, with documents that name them by
//! their digests: `index.json` as OCI has it, or `manifest.json` of
//! `docker save`. They can come before the layers or after them, so the walk
//! gives everything to [`Images`] and asks at the end.

use crate::{
    contents::{self, Contents},
    shortened,
};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet, HashSet},
};

/// Real documents have a few kilobytes.
const MAX_DOCUMENT: usize = 4 << 20;
const MAX_DOCUMENTS: usize = 32 << 20;
/// An index can name the same document again and again.
const MAX_PARSED: usize = 256 << 20;
const MAX_IMAGES: usize = 256;
/// Docker itself has no more than 127.
const MAX_LAYERS: usize = 1_000;
/// Of all images together.
const MAX_ALL_LAYERS: usize = 4_000;
/// How many ways a file is in the layers of images are told.
const MAX_WAYS: usize = 8;
/// An index can lead to another one.
const MAX_DEPTH: usize = 4;
/// Each is remembered by a digest. All files of an artifact are fewer.
const MAX_PATHS: usize = 2_000_000;

/// How often it is looked up whether a layer hides a file. A real image needs a
/// few thousand.
const MAX_LOOKUPS: usize = 20_000_000;

const TOO_LARGE: &str = "describes images in more than is read, so not every layer is told";
const TOO_MANY: &str =
    "has so many files in its layers that what later ones hide of the others isn't told";
const UNCLEAR: &str = "describes an image in a way that could not be read";
const NO_SETTINGS: &str =
    "is named as the settings of an image, and nothing with such a name was read as that";
const CHANGED: &str = "is a part of an image whose digest is not the one that the image gives";
const UNCHECKED: &str = "is a part of an image whose digest could not be checked";
const DISAGREE: &str =
    "describes other layers than the index.json beside it, and which are used depends on the program";

/// Files that delete others: one, or everything that was in their folder.
const DELETES: &str = ".wh.";
const DELETES_ALL: &str = ".wh..wh..opq";

/// Half of a SHA-256 digest: nobody can make two paths with the same one.
type Path = u128;

fn hashed(path: &str) -> Path {
    half(Sha256::new_with_prefix(path))
}

fn half(hash: Sha256) -> Path {
    let digest = hash.finalize();
    u128::from_le_bytes(*digest.first_chunk().expect("it has 32 bytes"))
}

/// The files of one layer.
#[derive(Default, serde::Serialize, serde::Deserialize)]
struct Layer {
    #[serde(serialize_with = "crate::wire::set")]
    has: HashSet<Path>,
    #[serde(serialize_with = "crate::wire::set")]
    deletes: HashSet<Path>,
    /// Folders that start empty, whatever the layers below have in them.
    #[serde(serialize_with = "crate::wire::set")]
    empties: HashSet<Path>,
}

impl Layer {
    /// What this one does to a file of a layer below it.
    fn hides(&self, file: &Place) -> Option<&'static str> {
        // A link or file can also be put where one of its folders was.
        let has = |path: &Path| self.has.contains(path);
        if has(&file.path) || file.folders[1..].iter().any(has) {
            return Some("replaced");
        }
        let deletes = |path: &Path| self.deletes.contains(path);
        let empties = |path: &Path| self.empties.contains(path);
        let gone = deletes(&file.path)
            || file.folders.iter().any(empties)
            || file.folders[1..].iter().any(deletes);
        gone.then_some("deleted")
    }
}

/// A file, and the folders it is in, from the outermost.
struct Place {
    path: Path,
    folders: Vec<Path>,
}

impl Place {
    fn of(path: &str) -> Self {
        let mut so_far = Sha256::new();
        let mut folders = vec![hashed("")];
        for (index, part) in path.split('/').enumerate() {
            if index > 0 {
                folders.push(half(so_far.clone()));
                so_far.update("/");
            }
            so_far.update(part);
        }
        Self {
            path: half(so_far),
            folders,
        }
    }
}

/// The digest of a part of an image, and that of what is in it, which is another
/// one if it is compressed.
#[derive(serde::Serialize, serde::Deserialize)]
struct Blob {
    itself: String,
    unpacked: String,
}

#[derive(Clone, Copy)]
enum Of {
    Itself,
    Unpacked,
}

/// Everything about images that one artifact has shown.
#[derive(Default, serde::Serialize, serde::Deserialize)]
pub(crate) struct Images {
    #[serde(with = "crate::wire::path_keys")]
    documents: BTreeMap<String, Vec<u8>>,
    kept: usize,
    /// By the path of the archive that each is.
    #[serde(with = "crate::wire::path_keys")]
    layers: BTreeMap<String, Layer>,
    paths: usize,
    /// Files that aren't archives, and could have been meant as layers.
    #[serde(with = "crate::wire::paths")]
    others: BTreeSet<String>,
    /// The digests of parts that aren't archives, once they are unpacked.
    #[serde(with = "crate::wire::path_keys")]
    whole: BTreeMap<String, String>,
    /// The parts that are there, and those that are there more than once.
    #[serde(with = "crate::wire::paths")]
    parts: BTreeSet<String>,
    #[serde(with = "crate::wire::paths")]
    twice: BTreeSet<String>,
    /// The digests of all parts, when everything was read.
    #[serde(with = "crate::wire::path_keys")]
    blobs: BTreeMap<String, Blob>,
    /// Documents that are too large to be kept.
    #[serde(with = "crate::wire::paths")]
    large: BTreeSet<String>,
    /// How much was parsed.
    parsed: usize,
    /// How many layers the images have.
    count: usize,
    unread: BTreeSet<(String, Cow<'static, str>)>,
    images: Vec<Value>,
}

/// One image, as its documents have it.
struct Described {
    platform: Option<String>,
    config: Option<String>,
    /// Their paths in the archive.
    layers: Vec<String>,
    /// Whether a digest is part of each path, as OCI has it.
    by_digest: bool,
}

/// Where the blobs of an image are, for a path that is one: `a.tar!/` of
/// `a.tar!/blobs/sha256/12ab`.
pub(crate) fn is_blob(path: &str) -> bool {
    let mut parts = path.rsplit('/');
    let is_hex = |text: &str| text.len() >= 32 && text.bytes().all(|b| b.is_ascii_hexdigit());
    let name = parts.next().unwrap_or_default();
    // Some name the settings by the whole digest.
    let name =
        name.strip_prefix("sha256:").map_or(
            name,
            |digest| {
                if is_hex(digest) {
                    "layer.tar"
                } else {
                    name
                }
            },
        );
    let folder = parts.next().unwrap_or_default();
    let above = parts.next().unwrap_or_default().trim_end_matches('!');
    let above = above.rsplit('!').next().unwrap_or(above);
    is_hex(name) && above == "blobs"
        || name == "layer.tar"
        || is_hex(folder) && matches!(name, "layer.tar")
        || [".tar", ".tar.gz", ".json"]
            .iter()
            .any(|end| name.strip_suffix(end).is_some_and(is_hex))
}

impl Images {
    pub(crate) fn is_layer(&self, path: &str) -> bool {
        self.layers.contains_key(path)
    }

    pub(crate) fn absorb(&mut self, other: Self) -> Option<()> {
        let Self {
            documents,
            kept,
            layers,
            paths,
            others,
            whole,
            parts,
            twice,
            blobs,
            large,
            parsed,
            count,
            unread,
            images,
        } = other;
        if self.kept + kept > MAX_DOCUMENTS
            || self.paths + paths >= MAX_PATHS
            || self
                .documents
                .keys()
                .any(|path| documents.contains_key(path))
            || self.layers.keys().any(|path| layers.contains_key(path))
            || self.whole.keys().any(|path| whole.contains_key(path))
        {
            return None;
        }
        self.kept += kept;
        self.paths += paths;
        self.parsed += parsed;
        self.count += count;
        self.twice.extend(parts.intersection(&self.parts).cloned());
        self.documents.extend(documents);
        self.layers.extend(layers);
        self.others.extend(others);
        self.whole.extend(whole);
        self.parts.extend(parts);
        self.twice.extend(twice);
        self.blobs.extend(blobs);
        self.large.extend(large);
        self.unread.extend(unread);
        self.images.extend(images);
        Some(())
    }

    /// A file or link of an archive.
    pub(crate) fn entry(&mut self, archive: &str, name: &str) {
        if !is_blob(archive) {
            return;
        }
        self.archive(archive);
        if self.paths >= MAX_PATHS {
            return;
        }
        self.paths += 1;
        let name = name.trim_start_matches("./").trim_matches('/');
        let (folder, file) = name.rsplit_once('/').unwrap_or(("", name));
        let layer = self.layers.entry(archive.to_owned()).or_default();
        if file == DELETES_ALL {
            layer.empties.insert(hashed(folder));
        } else if let Some(deleted) = file.strip_prefix(DELETES) {
            let path = match folder {
                "" => deleted.to_owned(),
                _ => format!("{folder}/{deleted}"),
            };
            layer.deletes.insert(hashed(&path));
        } else {
            layer.has.insert(hashed(name));
        }
    }

    /// An archive that was opened, also if nothing is in it.
    pub(crate) fn archive(&mut self, path: &str) {
        if is_blob(path) && !self.layers.contains_key(path) {
            self.layers.insert(path.to_owned(), Layer::default());
        }
    }

    /// A file that is no archive.
    pub(crate) fn file(&mut self, path: &str, bytes: &[u8]) {
        let name = path.rsplit('/').next().unwrap_or(path);
        let blob = is_blob(path);
        if !blob && !matches!(name, "index.json" | "manifest.json") {
            return;
        }
        let is_document = bytes.trim_ascii_start().starts_with(b"{")
            || bytes.trim_ascii_start().starts_with(b"[");
        if !is_document {
            if blob {
                self.others.insert(path.to_owned());
            }
            return;
        }
        if bytes.len() > MAX_DOCUMENT || self.kept + bytes.len() > MAX_DOCUMENTS {
            // Any large file can begin like this, and not be about an image.
            if blob {
                self.missed(path, TOO_LARGE);
            } else {
                self.large.insert(path.to_owned());
            }
            return;
        }
        if blob {
            self.whole.insert(path.to_owned(), contents::sha256(bytes));
        }
        self.kept += bytes.len();
        self.documents.insert(path.to_owned(), bytes.to_vec());
    }

    pub(crate) fn has_layer_or_document(&self, path: &str) -> bool {
        self.layers.contains_key(path) || self.whole.contains_key(path)
    }

    /// A tar with nothing in it.
    pub(crate) fn empty(&mut self, path: &str, bytes: &[u8]) {
        if is_blob(path) {
            self.archive(path);
            self.whole.insert(path.to_owned(), contents::sha256(bytes));
        }
    }

    /// A part of an image is about to be read.
    pub(crate) fn part(&mut self, path: &str) {
        if !self.parts.insert(path.to_owned()) {
            self.twice.insert(path.to_owned());
        }
    }

    /// Put the digests together that were made while everything was read.
    fn digests(&mut self, contents: &Contents) {
        let mut whole = std::mem::take(&mut self.whole);
        let archives = self.layers.keys().cloned();
        let all: BTreeSet<String> = archives.chain(whole.keys().cloned()).collect();
        for path in all {
            if self.twice.contains(&path) {
                continue;
            }
            let whole = whole.remove(&path);
            let blob = match (contents.digests(&path), whole) {
                (Some((itself, unpacked)), whole) => Blob {
                    itself: itself.to_owned(),
                    unpacked: whole.unwrap_or_else(|| unpacked.unwrap_or(itself).to_owned()),
                },
                (None, Some(whole)) => Blob {
                    itself: whole.clone(),
                    unpacked: whole,
                },
                (None, None) => continue,
            };
            self.blobs.insert(path, blob);
        }
    }

    /// Whether this was read, whatever it is.
    fn is_there(&self, path: &str) -> bool {
        self.layers.contains_key(path)
            || self.others.contains(path)
            || self.documents.contains_key(path)
            || self.blobs.contains_key(path)
    }

    fn missed(&mut self, path: impl Into<String>, reason: &'static str) {
        self.unread.insert((path.into(), reason.into()));
    }

    /// Whether this is what the image says it is, by a digest in hexadecimal
    /// digits. If not, it is reported.
    fn is_right(&mut self, path: &str, of: Of, digest: Option<&str>) -> bool {
        if !self.is_there(path) {
            // That is reported by itself.
            return false;
        }
        let blob = self.blobs.get(path).map(|blob| match of {
            Of::Itself => &blob.itself,
            Of::Unpacked => &blob.unpacked,
        });
        let reason = match (blob, digest) {
            (Some(blob), Some(digest)) if blob.eq_ignore_ascii_case(digest) => return true,
            (Some(_), Some(_)) => CHANGED,
            _ => UNCHECKED,
        };
        self.missed(path, reason);
        false
    }

    fn document(&mut self, path: &str) -> Option<Value> {
        let bytes = self.documents.get(path)?;
        self.parsed += bytes.len();
        if self.parsed > MAX_PARSED {
            self.missed(path, TOO_LARGE);
            return None;
        }
        serde_json::from_slice(bytes).ok()
    }

    /// Put together what the documents say. Returns what of it wasn't read.
    pub(crate) fn resolve(&mut self, contents: &Contents) -> Vec<(String, Cow<'static, str>)> {
        self.digests(contents);
        let mut images: Vec<(String, Described)> = Vec::new();
        let indexes: Vec<_> = self
            .documents
            .keys()
            .filter_map(|path| {
                let name = path.rsplit('/').next()?;
                let root = path.strip_suffix(name)?;
                matches!(name, "index.json" | "manifest.json")
                    .then(|| (path.clone(), root.to_owned(), name == "index.json"))
            })
            .collect();
        for path in std::mem::take(&mut self.large) {
            let root = path.strip_suffix("index.json");
            let root = root.or(path.strip_suffix("manifest.json"));
            if root.is_some_and(|root| self.has_parts(root)) {
                self.missed(path, TOO_LARGE);
            }
        }
        for (path, root, is_index) in indexes {
            let mut found = Vec::new();
            let document = self.document(&path);
            if is_index {
                match document {
                    Some(index) => self.index(&root, &index, None, 0, &mut found),
                    None if self.has_parts(&root) => self.missed(&*path, UNCLEAR),
                    None => {}
                }
            } else if let Some(Value::Array(all)) = document {
                for one in &all {
                    if !self.has_room(found.len(), one["Layers"].as_array().map_or(0, Vec::len)) {
                        self.missed(&*path, TOO_LARGE);
                        break;
                    }
                    found.extend(saved(&root, one));
                }
                // `docker save` writes both, about the same blobs.
                let of_index: Vec<_> = images.iter().filter(|(of, _)| *of == root).collect();
                let is_known =
                    |one: &Described| of_index.iter().any(|(_, known)| known.layers == one.layers);
                if !of_index.is_empty() && !found.iter().all(is_known) {
                    self.missed(&*path, DISAGREE);
                }
            }
            for image in found {
                let known = images.iter().any(|(_, known)| known.layers == image.layers);
                if !known {
                    if images.len() >= MAX_IMAGES {
                        self.missed(&*path, TOO_LARGE);
                        break;
                    }
                    images.push((root.clone(), image));
                }
            }
        }
        for (root, image) in images {
            let described = self.describe(&root, image);
            self.images.push(described);
        }
        if let Some(image) = self.images.first().filter(|_| self.paths >= MAX_PATHS) {
            let path = image["path"].as_str().unwrap_or_default().to_owned();
            self.missed(path, TOO_MANY);
        }
        std::mem::take(&mut self.unread).into_iter().collect()
    }

    /// The images. The findings say which files matter: only for those it is
    /// looked up whether a later layer hides them.
    pub(crate) fn answer(mut self, findings: &Value) -> Vec<Value> {
        let locations = locations(findings);
        let mut images = std::mem::take(&mut self.images);
        let mut lookups = 0;
        for image in &mut images {
            let (hidden, duplicates) = self.hidden(image, &locations, &mut lookups);
            if lookups > MAX_LOOKUPS {
                image["hidden_in_part"] = json!(true);
            }
            if !hidden.is_empty() {
                image["hidden"] = hidden.into();
            }
            if !duplicates.is_empty() {
                image["duplicates"] = json!(duplicates);
            }
        }
        images
    }

    /// Whether there are parts of images in this folder.
    fn has_parts(&self, root: &str) -> bool {
        let start = format!("{root}blobs/");
        let first = self.parts.range(start.clone()..).next();
        let first = first.or_else(|| Some(self.blobs.range(start.clone()..).next()?.0));
        first.is_some_and(|path| path.starts_with(&start))
    }

    /// Whether one more image with so many layers is read. They count.
    fn has_room(&mut self, images: usize, layers: usize) -> bool {
        self.count += layers;
        images < MAX_IMAGES && layers <= MAX_LAYERS && self.count <= MAX_ALL_LAYERS
    }

    /// The images that an index leads to.
    fn index(
        &mut self,
        root: &str,
        index: &Value,
        platform: Option<String>,
        depth: usize,
        found: &mut Vec<Described>,
    ) {
        if found.len() >= MAX_IMAGES || depth > MAX_DEPTH {
            self.missed(format!("{root}index.json"), TOO_LARGE);
            return;
        }
        if let Some(layers) = index["layers"].as_array() {
            // What is said about how an image was built has this form too.
            let is_statement = |layer: &Value| {
                let kind = layer["mediaType"].as_str().unwrap_or_default();
                kind.contains("in-toto")
            };
            if !layers.is_empty() && layers.iter().all(is_statement) {
                return;
            }
            if !self.has_room(found.len(), layers.len()) {
                self.missed(format!("{root}index.json"), TOO_LARGE);
                return;
            }
            let named = layers.iter().map(|layer| layer["digest"].as_str());
            let named: Option<Vec<_>> = named.map(|digest| blob(root, digest?)).collect();
            let Some(layers) = named else {
                self.missed(format!("{root}index.json"), UNCLEAR);
                return;
            };
            let config = index["config"]["digest"].as_str();
            found.push(Described {
                platform,
                config: config.and_then(|digest| blob(root, digest)),
                layers,
                by_digest: true,
            });
            return;
        }
        for one in index["manifests"].as_array().into_iter().flatten() {
            if found.len() >= MAX_IMAGES {
                self.missed(format!("{root}index.json"), TOO_LARGE);
                return;
            }
            let Some(path) = one["digest"].as_str().and_then(|digest| blob(root, digest)) else {
                self.missed(format!("{root}index.json"), UNCLEAR);
                continue;
            };
            let word = |key: &str| one["platform"][key].as_str();
            let platform = match (word("os"), word("architecture")) {
                (Some(os), Some(processor)) => Some(format!("{os}/{processor}")),
                _ => platform.clone(),
            };
            // An image for one processor can name the others, and not have them.
            self.is_right(&path, Of::Itself, by_name(&path));
            match self.document(&path) {
                Some(next) => self.index(root, &next, platform, depth + 1, found),
                None if platform.as_deref() == Some("unknown/unknown") => {}
                None => {
                    self.missed(path, "is part of an image and is not in it");
                }
            }
        }
    }

    fn describe(&mut self, root: &str, image: Described) -> Value {
        let path = root.trim_end_matches('/').trim_end_matches('!');
        // Another history than its own says nothing about an image.
        let config = image.config.filter(|path| {
            if !self.documents.contains_key(path) {
                self.missed(&**path, NO_SETTINGS);
                return false;
            }
            self.is_right(path, Of::Itself, by_name(path))
        });
        let config = config.and_then(|path| self.document(&path));
        let config = config.unwrap_or_default();
        let made = made(&config, image.layers.len());
        let count = image.layers.len();
        let mut layers = Vec::new();
        let mut missing: Option<(&str, usize)> = None;
        for (index, location) in image.layers.iter().enumerate() {
            if !self.layers.contains_key(location) && !self.others.contains(location) {
                missing.get_or_insert((location, 0)).1 += 1;
            }
            // The digest of a layer in the settings is that of its files, before
            // it was compressed.
            let of_files = config["rootfs"]["diff_ids"][index].as_str();
            let of_files = of_files.and_then(|digest| digest.strip_prefix("sha256:"));
            let (of, digest) = match by_name(location) {
                Some(digest) => (Of::Itself, Some(digest)),
                None => (Of::Unpacked, of_files),
            };
            // Neither Docker nor containerd takes an image where only one is right.
            let differs = self.blobs.get(location).zip(of_files);
            if differs.is_some_and(|(blob, of)| !blob.unpacked.eq_ignore_ascii_case(of)) {
                self.missed(&**location, CHANGED);
            }
            let mut layer = json!({"location": location, "number": index + 1, "of": count});
            // `docker save` can have layers that nothing says a digest of.
            if (image.by_digest || digest.is_some()) && self.is_right(location, of, digest) {
                let digest = digest.unwrap_or_default().to_ascii_lowercase();
                layer["digest"] = json!(format!("sha256:{digest}"));
            }
            if let Some((by, base)) = made.get(index) {
                if let Some(by) = by {
                    layer["made_by"] = json!(by);
                }
                if let Some(base) = base {
                    layer["base"] = json!(base);
                }
            }
            layers.push(layer);
        }
        if let Some((first, count)) = missing {
            let more = match count {
                1 => String::new(),
                _ => format!(", like {} more", count - 1),
            };
            self.unread.insert((
                first.to_owned(),
                format!("is a layer of an image and is not in it{more}").into(),
            ));
        }
        let mut out = json!({"path": path, "layers": layers});
        let word = |key: &str| config[key].as_str();
        let own = word("os").and_then(|os| Some(format!("{os}/{}", word("architecture")?)));
        if let Some(platform) = image.platform.or(own) {
            out["platform"] = json!(shortened(&plain(&platform), 64));
        }
        out
    }

    /// What later layers do to the files at these places.
    fn hidden(
        &self,
        image: &Value,
        locations: &BTreeSet<&str>,
        lookups: &mut usize,
    ) -> (Map<String, Value>, Vec<String>) {
        let layers: Vec<_> = image["layers"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|layer| layer["location"].as_str())
            .collect();
        let mut hidden = Map::new();
        let mut duplicates = Vec::new();
        for (index, location) in layers.iter().enumerate() {
            // One that comes again puts its files back.
            if layers[index + 1..].contains(location) {
                continue;
            }
            let start = format!("{location}!/");
            let inside = locations
                .range(&*start..)
                .take_while(|at| at.starts_with(&start));
            for at in inside {
                // A file in an archive goes where the archive goes.
                let file = at[start.len()..].split("!/").next().unwrap_or_default();
                let file = file.trim_start_matches("./").trim_start_matches('/');
                let file = Place::of(file);
                // Each answer is kept, too.
                *lookups += (layers.len() - index) * file.folders.len() + layers.len() + at.len();
                if *lookups > MAX_LOOKUPS {
                    return (hidden, duplicates);
                }
                let duplicated = layers.iter().enumerate().any(|(other, layer)| {
                    other != index
                        && self
                            .layers
                            .get(*layer)
                            .is_some_and(|layer| layer.has.contains(&file.path))
                });
                if duplicated {
                    duplicates.push((*at).to_owned());
                }
                let mut above = layers.iter().enumerate().skip(index + 1);
                let found = above.find_map(|(later, location)| {
                    let how = self.layers.get(*location)?.hides(&file)?;
                    Some(json!({"layer": later + 1, "how": how}))
                });
                hidden.extend(found.map(|found| ((*at).to_owned(), found)));
            }
        }
        (hidden, duplicates)
    }
}

/// Where the blob with this digest is.
fn blob(root: &str, digest: &str) -> Option<String> {
    let (algorithm, value) = digest.split_once(':')?;
    let is_plain = |text: &str| {
        !text.is_empty() && text.len() <= 128 && text.bytes().all(|b| b.is_ascii_alphanumeric())
    };
    (is_plain(algorithm) && is_plain(value)).then(|| format!("{root}blobs/{algorithm}/{value}"))
}

/// The digest that a part of an image has for its name.
fn by_name(path: &str) -> Option<&str> {
    let mut parts = path.rsplit('/');
    let name = parts.next()?;
    let is_digest = |text: &str| text.len() == 64 && text.bytes().all(|b| b.is_ascii_hexdigit());
    if let Some(digest) = name.strip_prefix("sha256:").filter(|name| is_digest(name)) {
        return Some(digest);
    }
    if is_digest(name) {
        return (parts.next() == Some("sha256")).then_some(name);
    }
    // What a tar is called can be the digest of it, or of what it was made from,
    // and that of the settings is always theirs.
    name.strip_suffix(".json").filter(|name| is_digest(name))
}

/// Words of an image that aren't text, with nothing that could be taken for some.
fn plain(text: &str) -> String {
    let known = |letter: &char| letter.is_ascii_alphanumeric() || "._/:+-".contains(*letter);
    text.chars().filter(known).collect()
}

/// An image in the list that `docker save` writes.
fn saved(root: &str, one: &Value) -> Option<Described> {
    let all = one["Layers"].as_array()?.iter();
    let layers = all.map(|layer| Some(format!("{root}{}", layer.as_str()?)));
    Some(Described {
        platform: None,
        config: one["Config"].as_str().map(|path| format!("{root}{path}")),
        layers: layers.collect::<Option<_>>()?,
        by_digest: false,
    })
}

/// What made each layer, and whether it came with the base image, as far as the
/// history tells. Empty if that doesn't fit the layers.
fn made(config: &Value, layers: usize) -> Vec<(Option<String>, Option<bool>)> {
    let history = config["history"].as_array().into_iter().flatten();
    let steps: Vec<(&str, bool)> = history
        .take(MAX_LAYERS * 4)
        .map(|step| {
            let by = step["created_by"].as_str().unwrap_or_default();
            (by, step["empty_layer"] == true)
        })
        .collect();
    if steps.iter().filter(|(_, empty)| !empty).count() != layers {
        return Vec::new();
    }
    // A base image ends by saying what to run, and what is built on it follows.
    let last = steps.iter().rposition(|(_, empty)| !empty).unwrap_or(0);
    let ends = |by: &str| {
        let by = by.trim_start_matches("/bin/sh -c #(nop)").trim_start();
        by.starts_with("CMD ") || by.starts_with("ENTRYPOINT ")
    };
    let base = steps[..last.min(steps.len())]
        .iter()
        .rposition(|(by, empty)| *empty && ends(by));
    let all = steps.iter().enumerate().filter(|(_, (_, empty))| !empty);
    all.map(|(at, (by, _))| (instruction(by), base.map(|base| at < base)))
        .collect()
}

/// What an instruction does, without what it was given: build arguments, options
/// and addresses can have passwords in them, and this goes into reports.
fn instruction(by: &str) -> Option<String> {
    let by = by.trim();
    let (word, rest) = match by.strip_prefix("/bin/sh -c ") {
        Some(rest) => match rest.trim_start().strip_prefix("#(nop)") {
            Some(rest) => rest.trim().split_once(' ').unwrap_or((rest.trim(), "")),
            None => ("RUN", rest),
        },
        None => by.split_once(' ').unwrap_or((by, "")),
    };
    let known = ["RUN", "COPY", "ADD", "WORKDIR"].contains(&word);
    if !known {
        return None;
    }
    let rest = rest.trim_end_matches("# buildkit").trim();
    if word != "RUN" {
        // Names of files, too: a key can be a part of one.
        return Some(format!("{word} (cut)"));
    }
    // `|1 NAME=value /bin/sh -c command`: the arguments of the build come first.
    let command = match rest.strip_prefix('|') {
        Some(_) => rest
            .split_once("/bin/sh -c ")
            .map_or("", |(_, command)| command),
        None => rest.strip_prefix("/bin/sh -c ").unwrap_or(rest),
    };
    let is_word = |part: &&str| {
        let letters = |b: u8| b.is_ascii_alphabetic() || b == b'-' || b == b'_';
        part.len() <= 32 && !part.starts_with('-') && part.bytes().all(letters)
    };
    // Shells are told how to go on before the first program.
    let mut parts = command.split_whitespace();
    if let Some(rest) = command.strip_prefix("set -") {
        let end = rest.find(['&', ';']).unwrap_or(rest.len());
        parts = rest[end..]
            .trim_start_matches(['&', ';'])
            .split_whitespace();
    }
    // Only the program: everything behind it is what it was given.
    Some(match parts.next().filter(is_word) {
        None => "RUN a command".to_owned(),
        Some(program) => format!("RUN {program} (cut)"),
    })
}

/// Every place that a finding is at.
fn locations(findings: &Value) -> BTreeSet<&str> {
    let all = findings
        .as_object()
        .into_iter()
        .flat_map(|all| all.values());
    all.filter_map(Value::as_array)
        .flatten()
        .filter_map(|finding| finding["occurrences"].as_array())
        .flatten()
        .filter_map(|place| place["location"].as_str())
        .collect()
}

/// The layers of an answer, to say where a finding is.
pub(crate) struct Layers<'a>(BTreeMap<&'a str, Vec<(&'a Value, &'a Value)>>);

impl<'a> Layers<'a> {
    pub(crate) fn of(answer: &'a Value) -> Self {
        let mut all: BTreeMap<&str, Vec<_>> = BTreeMap::new();
        for image in answer["images"].as_array().into_iter().flatten() {
            for layer in image["layers"].as_array().into_iter().flatten() {
                let location = layer["location"].as_str().unwrap_or_default();
                all.entry(location).or_default().push((image, layer));
            }
        }
        Self(all)
    }

    /// Such as `in layer 2 of 5 (base image), replaced in layer 4`. Images can
    /// have the same layer, and not the same above it. Then each is told, and
    /// first those in which the file can be seen.
    pub(crate) fn place(&self, location: &str) -> Option<String> {
        let mut layers = location
            .match_indices("!/")
            .find_map(|(at, _)| self.0.get(&location[..at]))?
            .iter()
            .peekable();
        let mut ways: BTreeMap<(bool, String), BTreeSet<&str>> = BTreeMap::new();
        while let Some((image, layer)) = layers.next() {
            let mut numbers = vec![layer["number"].to_string()];
            // The same layer again.
            while let Some((_, more)) = layers.next_if(|(next, _)| std::ptr::eq(*next, *image)) {
                numbers.push(more["number"].to_string());
            }
            let last = numbers.pop().unwrap_or_default();
            let mut out = match numbers.len() {
                0 => format!("in layer {last} of {}", layer["of"]),
                _ => {
                    let first = shortened(&numbers.join(", "), 64).into_owned();
                    format!("in layers {first} and {last} of {}", layer["of"])
                }
            };
            if layer["base"] == true {
                out.push_str(" (base image)");
            }
            let hidden = &image["hidden"][location];
            if let Some(how) = hidden["how"].as_str() {
                out = format!("{out}, {how} in layer {}", hidden["layer"]);
            } else if image["hidden_in_part"] == true {
                out.push_str(", and whether a later one hides it isn't known");
            }
            let platform = image["platform"].as_str().unwrap_or("an unknown platform");
            ways.entry((!hidden.is_null(), out))
                .or_default()
                .insert(platform);
        }
        if ways.len() == 1 {
            return ways.into_keys().next().map(|(_, way)| way);
        }
        let more = ways.len().saturating_sub(MAX_WAYS);
        let all = ways
            .into_iter()
            .take(MAX_WAYS)
            .map(|((_, way), platforms)| {
                let platforms: Vec<_> = platforms.into_iter().take(MAX_WAYS).collect();
                format!("{way} for {}", platforms.join(" and "))
            });
        let mut all: Vec<_> = all.collect();
        if more > 0 {
            all.push(format!("and {more} other ways"));
        }
        Some(all.join("; "))
    }

    pub(crate) fn duplicates(answer: &Value) -> impl Iterator<Item = &str> {
        answer["images"]
            .as_array()
            .into_iter()
            .flatten()
            .flat_map(|image| image["duplicates"].as_array().into_iter().flatten())
            .filter_map(Value::as_str)
    }

    /// Each layer in a line of words.
    pub(crate) fn lines(answer: &Value) -> Vec<String> {
        let images = answer["images"].as_array().into_iter().flatten();
        let mut out = Vec::new();
        for image in images {
            let platform = image["platform"].as_str();
            for layer in image["layers"].as_array().into_iter().flatten() {
                let text = |key: &str| layer[key].as_str().unwrap_or_default();
                let mut line = format!("{} of {}", layer["number"], layer["of"]);
                if let Some(platform) = platform {
                    line = format!("{line} for {platform}");
                }
                let digest = match text("digest") {
                    "" => "with a digest that isn't known",
                    digest => digest,
                };
                line = format!("{line}: {digest}");
                if layer["base"] == true {
                    line.push_str(", base image");
                }
                if !text("made_by").is_empty() {
                    line = format!("{line}, {}", text("made_by"));
                }
                out.push(line);
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_instruction_is_told_without_what_it_was_given() {
        for (by, expected) in [
            (
                "RUN /bin/sh -c apt-get update && apt-get install -y curl # buildkit",
                "RUN apt-get (cut)",
            ),
            (
                "/bin/sh -c pip install --index-url https://me:secret@host/ x",
                "RUN pip (cut)",
            ),
            (
                "RUN |1 TOKEN=secret /bin/sh -c ./fetch $TOKEN # buildkit",
                "RUN a command",
            ),
            ("RUN |1 TOKEN=secret npm ci", "RUN a command"),
            ("/bin/sh -c #(nop) ADD file:0a1b in / ", "ADD (cut)"),
            ("COPY --chown=me . /app # buildkit", "COPY (cut)"),
            (
                "ADD https://me:secret@host/file /file # buildkit",
                "ADD (cut)",
            ),
            (
                "ADD https://host/ghp_secret/file.tgz /x # buildkit",
                "ADD (cut)",
            ),
            (
                "RUN /bin/sh -c echo correcthorse | login admin # buildkit",
                "RUN echo (cut)",
            ),
            ("/bin/sh -c set -eux; apk add curl", "RUN apk (cut)"),
            ("/bin/sh -c set -x && adduser me", "RUN adduser (cut)"),
            ("/bin/sh -c set correcthorse; apk add", "RUN set (cut)"),
            ("COPY /tok_SECRET_IN_PATH /x # buildkit", "COPY (cut)"),
        ] {
            assert_eq!(instruction(by).as_deref(), Some(expected), "{by}");
        }
        assert_eq!(instruction("bazel build ..."), None);
    }

    #[test]
    fn the_base_image_ends_where_its_history_does() {
        let step = |by: &str, empty: bool| json!({"created_by": by, "empty_layer": empty});
        let history = [
            step("/bin/sh -c #(nop) ADD file:0a in / ", false),
            step("/bin/sh -c #(nop)  CMD [\"bash\"]", true),
            step("RUN /bin/sh -c make", false),
            step("CMD [\"python3\"]", true),
            step("COPY . /app # buildkit", false),
            step("CMD [\"/app/run\"]", true),
        ];
        let bases = |count: usize, layers| -> Vec<_> {
            let config = json!({"history": history[..count]});
            made(&config, layers)
                .into_iter()
                .map(|(_, base)| base)
                .collect()
        };
        assert_eq!(bases(6, 3), [Some(true), Some(true), Some(false)]);
        // Nothing is built on this one, as far as anyone can tell.
        assert_eq!(bases(2, 1), [None]);
        // The history of other layers.
        assert_eq!(bases(6, 2), []);
    }

    #[test]
    fn a_layer_hides_files_below_it() {
        let mut images = Images::default();
        let archive = format!("a.tar!/blobs/sha256/{}", "0a".repeat(32));
        for name in [
            "./usr/bin/new",
            "usr/lib/.wh.old",
            "opt/.wh..wh..opq",
            "opt/app",
        ] {
            images.entry(&archive, name);
        }
        let layer = &images.layers[&archive];
        for (path, expected) in [
            ("usr/bin/new", Some("replaced")),
            ("usr/lib/old", Some("deleted")),
            ("usr/lib/old/deep/file", Some("deleted")),
            ("usr/lib/older", None),
            ("opt/app", Some("replaced")),
            ("opt/other/file", Some("deleted")),
            ("usr/bin/other", None),
            ("usr/bin/new/file", Some("replaced")),
        ] {
            assert_eq!(layer.hides(&Place::of(path)), expected, "{path}");
        }
    }
}
