//! What a container image says about its layers: in which order they lie on each
//! other, what made each, and what a later one hides of those below it.
//!
//! An image is an archive or folder of blobs, with documents that name them by
//! their digests: `index.json` as OCI has it, or `manifest.json` of
//! `docker save`. They can come before the layers or after them, so the walk
//! gives everything to [`Images`] and asks at the end.

use crate::shortened;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashSet};

/// Real documents have a few kilobytes.
const MAX_DOCUMENT: usize = 4 << 20;
const MAX_DOCUMENTS: usize = 32 << 20;
/// An index can name the same document again and again.
const MAX_PARSED: usize = 256 << 20;
const MAX_IMAGES: usize = 256;
/// Docker itself has no more than 127.
const MAX_LAYERS: usize = 1_000;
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
#[derive(Default)]
struct Layer {
    has: HashSet<Path>,
    deletes: HashSet<Path>,
    /// Folders that start empty, whatever the layers below have in them.
    empties: HashSet<Path>,
}

impl Layer {
    /// What this one does to a file of a layer below it.
    fn hides(&self, file: &Place) -> Option<&'static str> {
        if self.has.contains(&file.path) {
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

/// Everything about images that one artifact has shown.
#[derive(Default)]
pub(crate) struct Images {
    documents: BTreeMap<String, Vec<u8>>,
    kept: usize,
    /// By the path of the archive that each is.
    layers: BTreeMap<String, Layer>,
    paths: usize,
    /// Files that aren't archives, and could have been meant as layers.
    others: BTreeSet<String>,
    /// How much was parsed.
    parsed: usize,
    unread: BTreeSet<(String, &'static str)>,
    images: Vec<Value>,
}

/// One image, as its documents have it.
struct Described {
    platform: Option<String>,
    config: Option<String>,
    /// Their paths in the archive, and what they are called.
    layers: Vec<(String, String)>,
}

/// Where the blobs of an image are, for a path that is one: `a.tar!/` of
/// `a.tar!/blobs/sha256/12ab`.
fn is_blob(path: &str) -> bool {
    let mut parts = path.rsplit('/');
    let is_hex = |text: &str| text.len() >= 32 && text.bytes().all(|b| b.is_ascii_hexdigit());
    let name = parts.next().unwrap_or_default();
    let folder = parts.next().unwrap_or_default();
    let above = parts.next().unwrap_or_default().trim_end_matches('!');
    let above = above.rsplit('!').next().unwrap_or(above);
    is_hex(name) && above == "blobs"
        || name == "layer.tar"
        || is_hex(folder) && matches!(name, "layer.tar")
        || [".tar", ".json"]
            .iter()
            .any(|end| name.strip_suffix(end).is_some_and(is_hex))
}

impl Images {
    /// A file of an archive.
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
                self.unread.insert((path.to_owned(), TOO_LARGE));
            }
            return;
        }
        self.kept += bytes.len();
        self.documents.insert(path.to_owned(), bytes.to_vec());
    }

    fn document(&mut self, path: &str) -> Option<Value> {
        let bytes = self.documents.get(path)?;
        self.parsed += bytes.len();
        if self.parsed > MAX_PARSED {
            self.unread.insert((path.to_owned(), TOO_LARGE));
            return None;
        }
        serde_json::from_slice(bytes).ok()
    }

    /// Put together what the documents say. Returns what of it wasn't read.
    pub(crate) fn resolve(&mut self) -> Vec<(String, &'static str)> {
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
        for (path, root, is_index) in indexes {
            let mut found = Vec::new();
            if is_index {
                if let Some(index) = self.document(&path) {
                    self.index(&root, &index, None, 0, &mut found);
                }
            } else if let Some(Value::Array(all)) = self.document(&path) {
                found.extend(
                    all.iter()
                        .take(MAX_IMAGES)
                        .filter_map(|one| saved(&root, one)),
                );
            }
            for image in found {
                // `docker save` writes both, about the same blobs.
                let known = images.iter().any(|(_, known)| known.layers == image.layers);
                if !known && images.len() < MAX_IMAGES {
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
            self.unread.insert((path, TOO_MANY));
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
            let hidden = self.hidden(image, &locations, &mut lookups);
            if lookups > MAX_LOOKUPS {
                image["hidden_in_part"] = json!(true);
            }
            if !hidden.is_empty() {
                image["hidden"] = hidden.into();
            }
        }
        images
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
            self.unread.insert((format!("{root}index.json"), TOO_LARGE));
            return;
        }
        if let Some(layers) = index["layers"].as_array() {
            let all = layers.iter().take(MAX_LAYERS);
            let named = all.map(|layer| layer["digest"].as_str());
            let named: Option<Vec<_>> = named
                .map(|digest| Some((blob(root, digest?)?, digest?.to_owned())))
                .collect();
            // What is said about how an image was built has this form too.
            let is_statement = |layer: &Value| {
                let kind = layer["mediaType"].as_str().unwrap_or_default();
                kind.contains("in-toto")
            };
            if layers.iter().any(is_statement) {
                return;
            }
            let Some(layers) = named else {
                self.unread.insert((format!("{root}index.json"), UNCLEAR));
                return;
            };
            let config = index["config"]["digest"].as_str();
            found.push(Described {
                platform,
                config: config.and_then(|digest| blob(root, digest)),
                layers,
            });
            return;
        }
        for one in index["manifests"].as_array().into_iter().flatten() {
            if found.len() >= MAX_IMAGES {
                self.unread.insert((format!("{root}index.json"), TOO_LARGE));
                return;
            }
            let Some(path) = one["digest"].as_str().and_then(|digest| blob(root, digest)) else {
                self.unread.insert((format!("{root}index.json"), UNCLEAR));
                continue;
            };
            let word = |key: &str| one["platform"][key].as_str();
            let platform = match (word("os"), word("architecture")) {
                (Some(os), Some(processor)) => Some(format!("{os}/{processor}")),
                _ => platform.clone(),
            };
            // An image for one processor can name the others, and not have them.
            match self.document(&path) {
                Some(next) => self.index(root, &next, platform, depth + 1, found),
                None if platform.as_deref() == Some("unknown/unknown") => {}
                None => {
                    self.unread
                        .insert((path, "is part of an image and is not in it"));
                }
            }
        }
    }

    fn describe(&mut self, root: &str, image: Described) -> Value {
        let path = root.trim_end_matches('/').trim_end_matches('!');
        let config = image.config.and_then(|path| self.document(&path));
        let config = config.unwrap_or_default();
        let made = made(&config, image.layers.len());
        let count = image.layers.len();
        let mut layers = Vec::new();
        for (index, (location, digest)) in image.layers.iter().enumerate() {
            if !self.layers.contains_key(location) && !self.others.contains(location) {
                self.unread
                    .insert((location.clone(), "is a layer of an image and is not in it"));
            }
            let mut layer = json!({"location": location, "number": index + 1, "of": count,
                "digest": digest});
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
        let mut out = json!({"path": path, "layers": layers});
        let word = |key: &str| config[key].as_str();
        let own = word("os").and_then(|os| Some(format!("{os}/{}", word("architecture")?)));
        if let Some(platform) = image.platform.or(own) {
            out["platform"] = json!(shortened(&platform, 64));
        }
        out
    }

    /// What later layers do to the files at these places.
    fn hidden(
        &self,
        image: &Value,
        locations: &BTreeSet<&str>,
        lookups: &mut usize,
    ) -> Map<String, Value> {
        let layers: Vec<_> = image["layers"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|layer| layer["location"].as_str())
            .collect();
        let mut hidden = Map::new();
        for (index, location) in layers.iter().enumerate() {
            let start = format!("{location}!/");
            let inside = locations
                .range(&*start..)
                .take_while(|at| at.starts_with(&start));
            for at in inside {
                // A file in an archive goes where the archive goes.
                let file = at[start.len()..].split("!/").next().unwrap_or_default();
                let file = file.trim_start_matches("./").trim_start_matches('/');
                let file = Place::of(file);
                *lookups += (layers.len() - index) * file.folders.len();
                if *lookups > MAX_LOOKUPS {
                    return hidden;
                }
                let mut above = layers.iter().enumerate().skip(index + 1);
                let found = above.find_map(|(later, location)| {
                    let how = self.layers.get(*location)?.hides(&file)?;
                    Some(json!({"layer": later + 1, "how": how}))
                });
                hidden.extend(found.map(|found| ((*at).to_owned(), found)));
            }
        }
        hidden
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

/// An image in the list that `docker save` writes.
fn saved(root: &str, one: &Value) -> Option<Described> {
    let all = one["Layers"].as_array()?.iter().take(MAX_LAYERS);
    let layers = all.map(|layer| {
        let path = layer.as_str()?;
        let name = path.trim_end_matches("/layer.tar").trim_end_matches(".tar");
        let digest = name.rsplit('/').next()?;
        Some((format!("{root}{path}"), shortened(digest, 128).into_owned()))
    });
    Some(Described {
        platform: None,
        config: one["Config"].as_str().map(|path| format!("{root}{path}")),
        layers: layers.collect::<Option<_>>()?,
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
        let plain = |part: &&str| !part.contains(['@', '=', '?']) && !part.starts_with("--");
        let parts: Vec<_> = rest.split_whitespace().filter(plain).take(8).collect();
        let whole = format!("{word} {}", parts.join(" "));
        return Some(shortened(&whole, 160).into_owned());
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
    let mut parts = command
        .split_whitespace()
        .filter(|part| *part != "set" && *part != "-eux;");
    let words: Vec<_> = parts.by_ref().take_while(is_word).take(2).collect();
    Some(match words[..] {
        [] => "RUN a command".to_owned(),
        _ => format!("RUN {} (cut)", words.join(" ")),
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

    /// Such as `in layer 2 of 5 (base image), replaced in layer 4`. A layer can
    /// be in several images, and then it is the first of them.
    pub(crate) fn place(&self, location: &str) -> Option<String> {
        let layers = location
            .match_indices("!/")
            .find_map(|(at, _)| self.0.get(&location[..at]));
        let (image, layer) = layers?.first()?;
        let mut out = format!("in layer {} of {}", layer["number"], layer["of"]);
        if layer["base"] == true {
            out.push_str(" (base image)");
        }
        let hidden = &image["hidden"][location];
        if let Some(how) = hidden["how"].as_str() {
            out = format!("{out}, {how} in layer {}", hidden["layer"]);
        } else if image["hidden_in_part"] == true {
            out.push_str(", and whether a later one hides it isn't known");
        }
        Some(out)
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
                line = format!("{line}: {}", text("digest"));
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
                "RUN apt-get update (cut)",
            ),
            (
                "/bin/sh -c pip install --index-url https://me:secret@host/ x",
                "RUN pip install (cut)",
            ),
            (
                "RUN |1 TOKEN=secret /bin/sh -c ./fetch $TOKEN # buildkit",
                "RUN a command",
            ),
            ("RUN |1 TOKEN=secret npm ci", "RUN a command"),
            (
                "/bin/sh -c #(nop) ADD file:0a1b in / ",
                "ADD file:0a1b in /",
            ),
            ("COPY --chown=me . /app # buildkit", "COPY . /app"),
            (
                "ADD https://me:secret@host/file /file # buildkit",
                "ADD /file",
            ),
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
            ("usr/bin/new/file", None),
        ] {
            assert_eq!(layer.hides(&Place::of(path)), expected, "{path}");
        }
    }
}
