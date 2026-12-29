//! What a target begins with: the artifacts of the tests, and every file in them.

use oyzu_cbom::{
    crypto::Cryptography,
    cyclonedx::{self, Artifact},
    walk, Detector, File, Look, Outcome, State,
};
use serde_json::Value;
use std::{collections::BTreeSet, fs, path::Path};

/// Larger ones are read too slowly to learn from. One Go program is as small as they get.
const MAX_SEED: usize = 1 << 20;
const MAX_GO: usize = 3 << 20;

fn targets() -> Vec<Value> {
    serde_json::from_str(include_str!("../targets.json")).unwrap()
}

pub fn target() -> Value {
    let name = std::env::var("FUZZ_TARGET").expect("FUZZ_TARGET is one of targets.json");
    let found = targets().into_iter().find(|target| target["name"] == *name);
    found.unwrap_or_else(|| panic!("there is no target {name}"))
}

pub fn texts(list: &Value) -> Vec<String> {
    let texts = list.as_array().into_iter().flatten();
    texts
        .map(|text| text.as_str().unwrap().to_owned())
        .collect()
}

/// `targets.json` has bytes as the letters with the same numbers.
fn bytes_of(text: &str) -> Vec<u8> {
    text.chars()
        .map(|letter| u8::try_from(letter).unwrap())
        .collect()
}

/// Takes every file that the walk comes to, however deep.
#[derive(Default)]
struct Keep(Vec<(String, Vec<u8>)>);

impl Detector for Keep {
    fn name(&self) -> &'static str {
        "keep"
    }
    fn version(&self) -> &'static str {
        ""
    }
    fn covers(&self) -> &'static [&'static str] {
        &[]
    }
    fn begin(&mut self) {}
    fn file(&mut self, file: &File) -> Look {
        self.0.push((file.path.to_owned(), file.bytes.to_vec()));
        Ok(())
    }
    fn unread(&mut self, _: &str, _: &str) {}
    fn finish(&mut self) -> Outcome {
        Outcome {
            state: State::Covered,
            reason: None,
            parts: Vec::new(),
            findings: Vec::new(),
        }
    }
}

/// `*` stands for anything, once or twice.
fn is_like(name: &str, pattern: &str) -> bool {
    match pattern.split_once('*') {
        None => name == pattern,
        Some((start, rest)) => name.strip_prefix(start).is_some_and(|name| {
            (0..=name.len()).any(|at| name.is_char_boundary(at) && is_like(&name[at..], rest))
        }),
    }
}

fn all_files(folder: &Path, out: &mut Vec<String>) {
    let mut entries: Vec<_> = fs::read_dir(folder)
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    entries.sort();
    for path in entries {
        match path.is_dir() {
            true => all_files(&path, out),
            false => out.push(path.to_str().unwrap().replace('\\', "/")),
        }
    }
}

fn end(name: &str) -> &str {
    let name = name.rsplit('/').next().unwrap_or(name);
    name.rsplit_once('.').map_or("", |(_, end)| end)
}

/// The name that is most like this one: the same, or with the same end.
fn best(names: &[String], path: &str) -> Option<usize> {
    let name = path.rsplit('/').next().unwrap_or(path);
    let same = |other: &String| other.rsplit('/').next() == Some(name);
    let alike = |other: &String| !end(name).is_empty() && end(other) == end(name);
    let same = names.iter().position(same);
    same.or_else(|| names.iter().position(alike))
}

pub fn write(folder: &Path) {
    let target = target();
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let mut files = Vec::new();
    all_files(&root.join("tests/corpus"), &mut files);
    all_files(&root.join("tests/images"), &mut files);
    let root = format!("{}/", root.to_str().unwrap().replace('\\', "/"));
    let files: Vec<_> = files
        .iter()
        .map(|file| file.strip_prefix(&root).unwrap())
        .collect();

    let (built, source) = (texts(&target["names"]), texts(&target["source"]));
    let names: Vec<String> = built.iter().chain(&source).cloned().collect();
    let starts: Vec<_> = texts(&target["starts"])
        .iter()
        .map(|text| bytes_of(text))
        .collect();
    let mut seeds = BTreeSet::new();
    let mut add = |head: &[u8], bytes: &[u8]| {
        let most = match target["name"] == "go" {
            true => MAX_GO,
            false => MAX_SEED,
        };
        if bytes.len() <= most {
            seeds.insert([head, bytes].concat());
        }
    };

    for pattern in texts(&target["seeds"]) {
        for file in files.iter().filter(|file| is_like(file, &pattern)) {
            let bytes = fs::read(format!("{root}{file}")).unwrap();
            if target["name"] == "compare" {
                let name = file.rsplit('/').next().unwrap();
                let mut reader = Cryptography::new([]).tracking_paths();
                let mut answer =
                    walk::bytes(&bytes, name, &mut [&mut reader], walk::Limits::default());
                answer["unread_paths"] = reader.unread_paths();
                let bill = cyclonedx::bill(&[Artifact {
                    name,
                    sha256: None,
                    answer: &answer,
                    is_source: false,
                }]);
                add(&[0], bill.to_string().as_bytes());
                continue;
            }
            let mut keep = Keep::default();
            walk::bytes(&bytes, file, &mut [&mut keep], walk::Limits::default());
            // It is there as a whole too, without the compression that is only ours.
            let name = file.strip_suffix(".zst").unwrap_or(file);
            let at = best(&names, name).unwrap_or(0);
            match keep.0.iter().find(|(path, _)| path == file) {
                Some((_, inner)) if name != *file => add(&[at as u8], inner),
                _ => add(&[at as u8], &bytes),
            }
            for (path, bytes) in &keep.0 {
                let begins = starts.iter().any(|start| bytes.starts_with(start));
                if let Some(at) = best(&names, path).or(begins.then_some(0)) {
                    add(&[at as u8], bytes);
                }
            }
        }
    }
    // Source has no archive around it.
    for file in files
        .iter()
        .filter(|file| file.starts_with("tests/corpus/src/"))
    {
        if target["pairs"].is_array() {
            continue;
        }
        let bytes = fs::read(format!("{root}{file}")).unwrap();
        for (from, names) in [(0, &built), (built.len(), &source)] {
            if let Some(at) = best(names, file) {
                add(&[(from + at) as u8], &bytes);
            }
        }
    }
    for pair in target["pairs"].as_array().into_iter().flatten() {
        let [from, artifact] = &texts(pair)[..] else {
            panic!("a pair is a folder and an artifact");
        };
        let artifact_name = best(&built, artifact).unwrap_or(0) as u8;
        let artifact = fs::read(format!("{root}{artifact}")).unwrap();
        for file in files.iter().filter(|file| file.starts_with(from.as_str())) {
            let Some(at) = best(&source, file) else {
                continue;
            };
            let code = fs::read(format!("{root}{file}")).unwrap();
            let [a, b, c, _] = u32::try_from(code.len()).unwrap().to_le_bytes();
            add(
                &[artifact_name, at as u8, a, b, c],
                &[&code[..], &artifact].concat(),
            );
        }
    }

    fs::create_dir_all(folder).unwrap();
    for (count, seed) in seeds.iter().enumerate() {
        fs::write(folder.join(format!("seed-{count:04}")), seed).unwrap();
    }
    // Beside the folder, since everything in it is a file to read. A target for all
    // readers has no words of its own.
    let mut words = texts(&target["words"]);
    if words.is_empty() {
        words = targets()
            .iter()
            .flat_map(|target| texts(&target["words"]))
            .collect();
    }
    let words: BTreeSet<String> = words
        .iter()
        .map(|word| {
            let hex: String = bytes_of(word)
                .iter()
                .map(|byte| format!("\\x{byte:02x}"))
                .collect();
            format!("\"{hex}\"\n")
        })
        .collect();
    let words: String = words.into_iter().collect();
    fs::write(folder.with_extension("words"), words).unwrap();
    let size: usize = seeds.iter().map(Vec::len).sum();
    println!("{} files, {} KB", seeds.len(), size >> 10);
}
