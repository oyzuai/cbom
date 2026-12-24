//! Reads artifacts whose cryptography is known, because it was planted in
//! them, and compares. What comes out of the comparison is `COVERAGE.md`, so
//! that file can't claim more than is true: a miss and a false alarm has to be
//! written down in `corpus/cases.json` before these tests pass, and so has
//! every one that goes away.
//!
//! `UPDATE_COVERAGE=1 cargo test --test corpus` writes the file anew.

use oyzu_cbom::{
    crypto::Cryptography,
    cyclonedx::{self, Artifact},
    sarif,
    walk::{self, Limits},
};
use serde::Deserialize;
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
    fs,
    path::{Path, PathBuf},
    sync::LazyLock,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Corpus {
    planted: BTreeMap<String, Vec<Planted>>,
    cases: Vec<Case>,
}

#[derive(Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct Planted {
    name: String,
    kind: Kind,
    /// How the program uses it. By itself, unless something else is said.
    evidence: Option<String>,
    /// The file it is in, where the same thing was planted in several.
    r#in: Option<String>,
}

#[derive(Deserialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
enum Kind {
    Cipher,
    Digest,
    Signature,
    #[serde(rename = "key exchange")]
    KeyExchange,
    Password,
    Protocol,
    Certificate,
    #[serde(rename = "private key")]
    PrivateKey,
}

const KINDS: [(Kind, &str); 8] = [
    (Kind::Cipher, "Encryption"),
    (Kind::Digest, "Hashes and MACs"),
    (Kind::Signature, "Signatures and their keys"),
    (Kind::KeyExchange, "Key exchange"),
    (Kind::Password, "Password and key derivation"),
    (Kind::Protocol, "TLS"),
    (Kind::Certificate, "Certificates"),
    (Kind::PrivateKey, "Private keys"),
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Case {
    artifact: String,
    stack: String,
    shape: String,
    /// Names of the lists of what was planted, each with the file it is in
    /// where the same things are in several: `go@server`.
    planted: Vec<String>,
    coverage: String,
    /// Part of what the tool has to say it didn't read, in any order.
    #[serde(default)]
    unread: Vec<String>,
    /// What isn't found, and why.
    #[serde(default)]
    misses: BTreeMap<String, String>,
    /// What is found with something missing: how, and what.
    #[serde(default)]
    partly: BTreeMap<String, (String, String)>,
    /// What is right and wasn't planted by itself, and why it is right.
    #[serde(default)]
    also: BTreeMap<String, String>,
    /// What is reported and isn't there.
    #[serde(default)]
    wrong: BTreeMap<String, String>,
}

/// Something that is meant to be read one day.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Planned {
    name: String,
    /// What it is shipped as, or `-` when it is only ever source.
    forms: String,
    /// The stack of the cases above that show that the artifact is read.
    artifact: Option<String>,
    /// Whether it has source that is worth reading.
    source: bool,
}

/// By group.
static PLANNED: LazyLock<BTreeMap<String, Vec<Planned>>> = LazyLock::new(|| {
    let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/planned.json");
    serde_json::from_slice(&fs::read(file).unwrap()).unwrap()
});

impl Planted {
    fn title(&self) -> String {
        match &self.r#in {
            Some(file) => format!("{} in {file}", self.name),
            None => self.name.clone(),
        }
    }

    fn evidence(&self) -> &str {
        let file = matches!(self.kind, Kind::Certificate | Kind::PrivateKey);
        let default = if file { "certificate" } else { "own-call" };
        self.evidence.as_deref().unwrap_or(default)
    }
}

fn folder() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests")
}

static CORPUS: LazyLock<Corpus> = LazyLock::new(|| {
    let text = fs::read(folder().join("corpus/cases.json")).unwrap();
    serde_json::from_slice(&text).unwrap()
});
static ANSWERS: LazyLock<Vec<Value>> = LazyLock::new(|| {
    let cases = CORPUS.cases.iter();
    cases.map(|case| scan(&case.artifact)).collect()
});

fn scan(artifact: &str) -> Value {
    let path = folder().join("corpus/built").join(artifact);
    let mut detector = Cryptography::new([]);
    walk::artifact(&path, artifact, &mut [&mut detector], Limits::default())
}

fn findings(answer: &Value) -> &Vec<Value> {
    answer["findings"]["cryptography"].as_array().unwrap()
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap()
}

/// The names of what is said to be in use, each with how and where.
/// What is only there counts where just that was planted.
fn used<'a>(answer: &'a Value, all: &[Planted]) -> BTreeMap<&'a str, BTreeSet<(&'a str, &'a str)>> {
    let mut used: BTreeMap<_, BTreeSet<_>> = BTreeMap::new();
    for finding in findings(answer) {
        for place in finding["occurrences"].as_array().unwrap() {
            let evidence = text(&place["evidence"]);
            // These two say themselves that nothing shows a use.
            let is_planted = || {
                let mut all = all.iter().filter(|one| one.evidence() == evidence);
                all.any(|one| one.name == text(&finding["name"]))
            };
            if !matches!(evidence, "library-name" | "linked") || is_planted() {
                let places = used.entry(text(&finding["name"])).or_default();
                places.insert((evidence, text(&place["location"])));
            }
        }
    }
    used
}

fn planted(case: &Case) -> Vec<Planted> {
    let mut all = Vec::new();
    for list in &case.planted {
        let (list, file) = match list.split_once('@') {
            Some((list, file)) => (list, Some(file.to_owned())),
            None => (&**list, None),
        };
        all.extend(CORPUS.planted[list].iter().cloned().map(|planted| Planted {
            r#in: file.clone().or(planted.r#in),
            ..planted
        }));
    }
    all
}

/// Everything about a case that isn't as it says.
fn differences(case: &Case, answer: &Value) -> Vec<String> {
    let mut wrong = Vec::new();
    let all = planted(case);
    let used = used(answer, &all);
    let mut expected: BTreeSet<&str> = BTreeSet::new();
    let mut known: BTreeSet<String> = BTreeSet::new();
    let is_found = |name: &str, planted: &Planted, evidence: Option<&str>| {
        let mut places = used.get(name).into_iter().flatten();
        places.any(|(how, at)| {
            let file = planted.r#in.as_ref();
            evidence.is_none_or(|evidence| *how == evidence)
                && file
                    .is_none_or(|file| at.split('/').any(|part| part.trim_end_matches('!') == file))
        })
    };
    for planted in &all {
        let title = planted.title();
        let found = is_found(&planted.name, planted, Some(planted.evidence()));
        if case.misses.contains_key(&title) {
            if found {
                wrong.push(format!("{title} is found now, so it is no miss"));
            }
        } else if let Some((name, _)) = case.partly.get(&title) {
            expected.insert(name);
            if found {
                wrong.push(format!("{title} is found completely now"));
            } else if !is_found(name, planted, None) {
                wrong.push(format!("{title} is not even found as {name}"));
            }
        } else {
            expected.insert(&planted.name);
            if !found {
                wrong.push(format!("{title} is not found as {}", planted.evidence()));
            }
        }
        known.insert(title);
    }
    let unplanted = case.also.keys().chain(case.wrong.keys());
    expected.extend(unplanted.map(String::as_str));
    for name in used.keys().filter(|name| !expected.contains(*name)) {
        wrong.push(format!("{name} was not planted: {:?}", used[name]));
    }
    for name in expected.iter().filter(|name| !used.contains_key(*name)) {
        wrong.push(format!("{name} is not reported any more"));
    }
    for title in case.misses.keys().chain(case.partly.keys()) {
        if !known.contains(title) {
            wrong.push(format!("{title} was never planted"));
        }
    }
    let record = &answer["detectors"][0];
    if record["state"] != case.coverage.as_str() {
        wrong.push(format!("it is {}, not {}", record["state"], case.coverage));
    }
    let none = Vec::new();
    let parts = record["parts"].as_array().unwrap_or(&none);
    for part in parts {
        if !case.unread.iter().any(|known| text(part).contains(known)) {
            wrong.push(format!("not read: {part}"));
        }
    }
    for known in &case.unread {
        if !parts.iter().any(|part| text(part).contains(known)) {
            wrong.push(format!("it doesn't say: {known}"));
        }
    }
    wrong
}

#[test]
fn what_was_planted_is_what_is_found() {
    let mut all = String::new();
    for (case, answer) in CORPUS.cases.iter().zip(&*ANSWERS) {
        for difference in differences(case, answer) {
            writeln!(all, "{}: {difference}", case.artifact).unwrap();
        }
    }
    assert!(all.is_empty(), "\n{all}");
}

#[test]
fn every_artifact_has_a_case() {
    let cases: BTreeSet<_> = CORPUS.cases.iter().map(|case| &*case.artifact).collect();
    for file in fs::read_dir(folder().join("corpus/built")).unwrap() {
        let name = file.unwrap().file_name().into_string().unwrap();
        assert!(cases.contains(&*name), "{name} is in no case");
    }
}

#[test]
fn a_program_without_cryptography_has_none() {
    for (case, answer) in CORPUS.cases.iter().zip(&*ANSWERS) {
        if case.planted.is_empty() {
            assert!(findings(answer).is_empty(), "{}: {answer}", case.artifact);
        }
    }
}

#[test]
fn a_find_names_its_line() {
    let source = include_str!("corpus/src/java/planted/ex/Planted.java");
    let answer = scan("planted.jar");
    for (name, code) in [
        ("SHA-1", "digest(\"SHA-1\")"),
        ("RC4", "getInstance(\"RC4\")"),
    ] {
        let line = 1 + source.lines().position(|line| line.contains(code)).unwrap();
        let found = findings(&answer).iter().any(|finding| {
            text(&finding["name"]) == name
                && finding.to_string().contains(&format!("\"line\":{line}"))
        });
        assert!(found, "{name} at line {line}: {answer}");
    }
    let source = include_str!("corpus/src/go/planted/main.go");
    let line = 1 + source
        .lines()
        .position(|line| line.contains("hmac.New(sha256.New"))
        .unwrap();
    for program in ["go-linux-amd64.zst", "go-darwin-arm64.zst"] {
        let answer = scan(program);
        let at = format!("main.go:{line}\"");
        let found = findings(&answer).iter().any(|finding| {
            text(&finding["name"]) == "HMAC-SHA-256" && finding.to_string().contains(&at)
        });
        assert!(found, "{program}, {at}: {answer}");
    }
}

#[test]
fn a_native_program_and_its_source_name_the_same_line() {
    let answers = ["c-source.tar", "c-shipped.zst"].map(scan);
    let place = |answer: &Value, name: &str, key: &str| {
        let all = findings(answer).iter();
        let mut all = all.filter(|finding| finding["name"] == name);
        Some(all.next()?["occurrences"][0][key].clone())
    };
    for name in ["AES-GCM-256", "SHA-384"] {
        let file = place(&answers[0], name, "location").unwrap();
        let file = text(&file).strip_prefix("c-source.tar!/").unwrap();
        let line = place(&answers[0], name, "line").unwrap();
        let shipped = place(&answers[1], name, "source").unwrap();
        assert_eq!(shipped, format!("{file}:{line}"));
    }
    // The linker left it out.
    assert!(place(&answers[0], "MD5", "line").is_some());
    assert!(place(&answers[1], "MD5", "line").is_none());
}

#[test]
fn a_find_in_an_image_names_its_layer() {
    let artifact = "image-layers.tar.zst";
    let answer = scan(artifact);
    let bill = cyclonedx::bill(&[Artifact {
        name: artifact,
        sha256: None,
        answer: &answer,
    }]);
    let components = bill["components"].as_array().unwrap();
    for (name, expected) in [
        ("MD5", "in layer 1 of 3 (base image), deleted in layer 3"),
        ("SHA-512", "in layer 2 of 3"),
    ] {
        let found = components.iter().find(|part| part["name"] == name).unwrap();
        let place = &found["evidence"]["occurrences"][0]["additionalContext"];
        assert!(text(place).ends_with(expected), "{name}: {place}");
    }
    let properties = components[0]["properties"].as_array().unwrap().iter();
    let layers: Vec<_> = properties
        .filter(|property| property["name"] == "oyzu-cbom:layer")
        .map(|property| text(&property["value"]))
        .collect();
    assert_eq!(layers.len(), 3, "{layers:?}");
    assert!(
        layers[0].ends_with(", base image, ADD rootfs.tar.xz /"),
        "{layers:?}"
    );
    assert!(
        layers[1].ends_with(", COPY server /app/server"),
        "{layers:?}"
    );
}

#[test]
fn the_same_bytes_give_the_same_answer() {
    for (case, answer) in CORPUS.cases.iter().zip(&*ANSWERS) {
        assert_eq!(&scan(&case.artifact), answer, "{}", case.artifact);
    }
}

fn schema(name: &str) -> Value {
    let file = folder().join("schemas").join(format!("{name}.schema.json"));
    serde_json::from_slice(&fs::read(file).unwrap()).unwrap()
}

fn invalid(schema: &jsonschema::Validator, document: &Value) -> Vec<String> {
    let errors = schema.iter_errors(document).take(5);
    errors
        .map(|error| format!("{}: {error:.300}", error.instance_path()))
        .collect()
}

#[test]
fn both_formats_follow_their_official_schemas() {
    let mut registry = jsonschema::Registry::new();
    for name in ["cryptography-defs", "spdx", "jsf-0.82"] {
        let address = format!("http://cyclonedx.org/schema/{name}.schema.json");
        registry = registry.add(address, schema(name)).unwrap();
    }
    let registry = registry.prepare().unwrap();
    let cyclonedx = jsonschema::options()
        .with_registry(&registry)
        .build(&schema("bom-1.7"))
        .unwrap();
    let sarif = jsonschema::validator_for(&schema("sarif-2.1.0")).unwrap();
    let artifacts: Vec<_> = CORPUS
        .cases
        .iter()
        .zip(&*ANSWERS)
        .map(|(case, answer)| Artifact {
            name: &case.artifact,
            sha256: None,
            answer,
        })
        .collect();
    // Each by itself, and all in one document.
    let alone = artifacts.chunks(1);
    for of in alone.chain([&artifacts[..]]) {
        let bill = cyclonedx::bill(of);
        assert_eq!(invalid(&cyclonedx, &bill), [""; 0], "{}", of[0].name);
        assert_eq!(invalid(&sarif, &sarif::log(of)), [""; 0], "{}", of[0].name);
        let components = bill["components"].as_array().unwrap().iter();
        let references: Vec<_> = components.map(|part| text(&part["bom-ref"])).collect();
        let unique: BTreeSet<_> = references.iter().collect();
        assert_eq!(unique.len(), references.len(), "{}", of[0].name);
    }
    // They do refuse something.
    let mut bill = cyclonedx::bill(&artifacts[..1]);
    bill["components"][1]["cryptoProperties"]["assetType"] = "spell".into();
    assert_ne!(invalid(&cyclonedx, &bill), [""; 0]);
}

/// `found / planted`, or nothing where nothing was planted.
fn cell(case: &Case, kind: Kind) -> String {
    let of: Vec<_> = planted(case)
        .into_iter()
        .filter(|planted| planted.kind == kind)
        .map(|planted| planted.title())
        .collect();
    if of.is_empty() {
        return "–".to_owned();
    }
    let missed = of.iter().filter(|title| case.misses.contains_key(*title));
    let partly = of.iter().filter(|title| case.partly.contains_key(*title));
    let (missed, partly) = (missed.count(), partly.count());
    let whole = of.len() - missed - partly;
    match partly {
        0 => format!("{whole} of {}", of.len()),
        _ => format!("{whole} of {}, {partly} in part", of.len()),
    }
}

/// Everything that is meant to be read, and how far that is. What the cases
/// don't show isn't claimed.
fn planned(out: &mut String) {
    out.push_str(
        "\n## What is still to come\n\n\
         Everything that this tool is meant to read. *Started* means that a row in the\n\
         table at the top shows some of it. What isn't there yet is reported as not\n\
         read. How source is joined to what ships is in [docs/source.md](docs/source.md).\n",
    );
    let mut started = BTreeSet::new();
    for (group, all) in &*PLANNED {
        writeln!(
            out,
            "\n### {group}\n\n| What | Shipped as | Artifact | Source |"
        )
        .unwrap();
        out.push_str("| --- | --- | --- | --- |\n");
        for planned in all {
            let mut cases = CORPUS.cases.iter();
            let of = planned.artifact.as_deref();
            let is_read = cases.any(|case| {
                Some(&*case.stack) == of
                    && case.coverage != "not-covered"
                    && !case.planted.is_empty()
            });
            started.extend(of);
            let artifact = match (is_read, &*planned.forms) {
                (_, "-") => "–",
                (true, _) => "**Started**",
                (false, _) => "Not yet",
            };
            let has_source = CORPUS.cases.iter().any(|case| {
                let mut all = crate::planted(case).into_iter();
                Some(&*case.stack) == of && all.any(|planted| planted.evidence() == "source")
            });
            let source = match (planned.source, has_source) {
                (true, true) => "**Started**",
                (true, false) => "Not yet",
                (false, _) => "–",
            };
            let (name, forms) = (
                &planned.name,
                if planned.forms == "-" {
                    "–"
                } else {
                    &planned.forms
                },
            );
            writeln!(out, "| {name} | {forms} | {artifact} | {source} |").unwrap();
        }
    }
    for case in &CORPUS.cases {
        assert!(
            started.contains(&*case.stack),
            "{} is not planned",
            case.stack
        );
    }
}

fn coverage() -> String {
    let mut out = String::from(
        "# What this tool can find

This file is written by the tests (`UPDATE_COVERAGE=1 cargo test --test corpus`).
Each row is a real artifact in `tests/corpus/built`, with cryptography planted in
it on purpose. A cell says how much of it is found with everything that was
planted: the algorithm, its mode, its key size or curve, and whose code uses it.
A dash means that nothing of the kind was planted, so nothing is known about it.

A sample is not every program. A row says that this kind of artifact is read, and
the lists under the table say what is known to go wrong.

",
    );
    let mut row = |cells: Vec<&str>| writeln!(out, "| {} |", cells.join(" | ")).unwrap();
    let mut head = vec!["Stack", "Artifact", "Read"];
    head.extend(KINDS.map(|(_, title)| title));
    row(head);
    row(vec!["---"; KINDS.len() + 3]);
    for case in &CORPUS.cases {
        let read = match &*case.coverage {
            "covered" => "Yes",
            "partial" => "In part, and it says so",
            _ => "**No**, and it says so",
        };
        let cells = KINDS.map(|(kind, _)| cell(case, kind));
        let mut all = vec![&*case.stack, &case.shape, read];
        all.extend(cells.iter().map(String::as_str));
        row(all);
    }
    let mut section = |title: &str, lines: Vec<(String, &Case)>, none: &str| {
        writeln!(out, "\n## {title}\n").unwrap();
        let mut same: Vec<(String, Vec<String>)> = Vec::new();
        for (line, case) in lines {
            let shape = format!("{} ({})", case.stack, case.shape);
            match same.iter_mut().find(|(known, _)| *known == line) {
                Some((_, cases)) => cases.push(shape),
                None => same.push((line, vec![shape])),
            }
        }
        if same.is_empty() {
            writeln!(out, "{none}").unwrap();
        }
        for (line, cases) in same {
            writeln!(out, "- {line}\n  In: {}.", cases.join("; ")).unwrap();
        }
    };
    let cases = || CORPUS.cases.iter();
    section(
        "Not found",
        cases()
            .flat_map(|case| {
                let lines = case.misses.iter();
                lines.map(move |(what, why)| (format!("{what}. {why}."), case))
            })
            .collect(),
        "Nothing that was planted.",
    );
    section(
        "Found in part",
        cases()
            .flat_map(|case| {
                let lines = case.partly.iter();
                lines.map(move |(what, (name, why))| {
                    (format!("{what} is reported as {name}. {why}."), case)
                })
            })
            .collect(),
        "Nothing.",
    );
    section(
        "False alarms",
        cases()
            .flat_map(|case| {
                let lines = case.wrong.iter();
                lines.map(move |(what, why)| (format!("{what}. {why}."), case))
            })
            .collect(),
        "None in these artifacts. Algorithms that are only present, such as those that\n\
         Go's TLS brings with it, are marked as `linked` or `library-name`, and they are\n\
         not counted as used.",
    );
    planned(&mut out);
    out.push_str(
        "\n## Known limits\n\n\
         These go beyond single artifacts, and the answer doesn't name them each time.\n\n\
         - Files packed inside a program, such as Go's `embed` or assemblies in the\n\
         \x20 resources of a .NET assembly, are not opened. A zip in one is reported.\n\
         - A tar that ends exactly between two of its files looks like a whole one,\n\
         \x20 since some programs write them without an end.\n\
         - Libraries that a program loads when it runs, and that are not in the\n\
         \x20 artifact, are not looked for.\n\
         - An algorithm that a program has its own code for, instead of asking a known\n\
         \x20 library for it, is recognised only in native code, by the names of its\n\
         \x20 functions or by its fixed tables. RC4 and X25519 have none.\n\
         - The arguments of a call in native code are told on x86-64 and 64-bit ARM, and\n\
         \x20 only where they are put in place right before the call.\n\
         - A name that others give to a public method of a Java library is not known, and\n\
         \x20 only the names that are given inside the artifact are listed.\n\
         - The source of C and C++ is read without the headers of others and without\n\
         \x20 knowing how it is built: both sides of an `#ifdef` count, and a constant or\n\
         \x20 macro is followed only within its own file.\n\
         - A program put behind the end of a picture is taken for a part of the picture.\n\
         - The small program that starts a .NET one is known by what it says of itself.\n\
         \x20 Whether its own native code was changed is not looked at.\n",
    );
    out
}

#[test]
fn the_checklist_says_what_these_tests_show() {
    let file = Path::new(env!("CARGO_MANIFEST_DIR")).join("COVERAGE.md");
    if std::env::var_os("UPDATE_COVERAGE").is_some() {
        fs::write(&file, coverage()).unwrap();
    }
    let written = fs::read_to_string(&file).unwrap_or_default();
    assert!(
        written == coverage(),
        "COVERAGE.md is out of date: run it with UPDATE_COVERAGE=1"
    );
}
