//! Reads artifacts whose cryptography is known, because it was planted in
//! them, and compares. What comes out of the comparison is `COVERAGE.md`, so
//! that file can't claim more than is true: a miss and a false alarm has to be
//! written down in `corpus/cases.json` before these tests pass, and so has
//! every one that goes away.
//!
//! `UPDATE_COVERAGE=1 cargo test --test corpus` writes the file anew.

#[path = "corpus/dotnet_pages.rs"]
mod dotnet_pages;

use oyzu_cbom::{
    crypto::Cryptography,
    cyclonedx::{self, Artifact},
    sarif,
    walk::{self, Limits},
};
use serde::{
    de::{self, MapAccess, Visitor},
    Deserialize, Deserializer,
};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::{self, Write},
    fs,
    io::Read,
    path::{Path, PathBuf},
    sync::LazyLock,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Corpus {
    #[serde(deserialize_with = "each_once")]
    planted: BTreeMap<String, Vec<Planted>>,
    cases: Vec<Case>,
    joined: Vec<Joined>,
}

/// A program that is there both as it was written and as it was built. In its
/// source, each line that uses something ends with `ships: ` and the answer that
/// the join has to give for all that is found in it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Joined {
    stack: String,
    /// The folder in `src/joined`.
    source: String,
    artifact: String,
}

impl Joined {
    /// A partial binary leaves shipment open when there is no matching finding.
    fn tells_what_is_missing(&self) -> bool {
        !matches!(&*self.stack, "Rust" | "C and C++")
    }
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
    Generator,
}

const KINDS: [(Kind, &str); 9] = [
    (Kind::Cipher, "Encryption"),
    (Kind::Digest, "Hashes and MACs"),
    (Kind::Signature, "Signatures and their keys"),
    (Kind::KeyExchange, "Key exchange"),
    (Kind::Password, "Password and key derivation"),
    (Kind::Protocol, "TLS and SSH"),
    (Kind::Certificate, "Certificates"),
    (Kind::PrivateKey, "Private and secret keys"),
    (Kind::Generator, "Generators used for secrets"),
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
    /// It is a checkout, and not something that was built.
    #[serde(default)]
    source: bool,
    /// Whether the program has no names, so that nothing in it says who uses
    /// what. Then what is merely there counts too, and is found in part.
    #[serde(default)]
    nameless: bool,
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
    source: Source,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Source {
    /// Whether it has source that is worth reading.
    Meant(bool),
    /// The stack of the cases that show that it is read.
    Read(String),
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

/// Two that are called the same come together from two branches without a word,
/// and only the last would count.
fn each_once<'de, D: Deserializer<'de>>(
    from: D,
) -> Result<BTreeMap<String, Vec<Planted>>, D::Error> {
    struct Sets;
    impl<'de> Visitor<'de> for Sets {
        type Value = BTreeMap<String, Vec<Planted>>;
        fn expecting(&self, to: &mut fmt::Formatter) -> fmt::Result {
            to.write_str("sets of what is planted")
        }
        fn visit_map<A: MapAccess<'de>>(
            self,
            mut sets: A,
        ) -> Result<BTreeMap<String, Vec<Planted>>, A::Error> {
            let mut all = BTreeMap::new();
            while let Some((name, set)) = sets.next_entry::<String, _>()? {
                if all.insert(name.clone(), set).is_some() {
                    return Err(de::Error::custom(format!("{name} is planted twice")));
                }
            }
            Ok(all)
        }
    }
    from.deserialize_map(Sets)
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
    cases
        .map(|case| scan(&case.artifact, case.source))
        .collect()
});

fn scan(artifact: &str, is_source: bool) -> Value {
    let path = folder().join("corpus/built").join(artifact);
    let mut detector = match is_source {
        true => Cryptography::of_source([]),
        false => Cryptography::new([]),
    };
    walk::artifact(&path, artifact, &mut [&mut detector], Limits::default())
}

fn findings(answer: &Value) -> &Vec<Value> {
    answer["findings"]["cryptography"].as_array().unwrap()
}

fn text(value: &Value) -> &str {
    value.as_str().unwrap()
}

/// The names of what is said to be in use, each with how and where.
/// What is only there counts where just that was planted, and with `linked` always.
fn used<'a>(
    answer: &'a Value,
    all: &[Planted],
    linked: bool,
) -> BTreeMap<&'a str, BTreeSet<(&'a str, &'a str)>> {
    let mut used: BTreeMap<_, BTreeSet<_>> = BTreeMap::new();
    for finding in findings(answer) {
        for place in finding["occurrences"].as_array().unwrap() {
            let evidence = text(&place["evidence"]);
            // These two say themselves that nothing shows a use.
            let is_planted = || {
                let mut all = all.iter().filter(|one| one.evidence() == evidence);
                all.any(|one| one.name == text(&finding["name"]))
            };
            if linked || !matches!(evidence, "library-name" | "linked") || is_planted() {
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
            evidence: match case.source {
                true => Some("source".to_owned()),
                false => planted.evidence,
            },
            ..planted
        }));
    }
    all
}

/// Everything about a case that isn't as it says.
fn differences(case: &Case, answer: &Value) -> Vec<String> {
    let mut wrong = Vec::new();
    let all = planted(case);
    let used = used(answer, &all, case.nameless);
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
    let joined = CORPUS.joined.iter().map(|joined| &*joined.artifact);
    let cases = CORPUS.cases.iter().map(|case| &*case.artifact);
    let cases: BTreeSet<_> = cases.chain(joined).collect();
    for file in fs::read_dir(folder().join("corpus/built")).unwrap() {
        let name = file.unwrap().file_name().into_string().unwrap();
        assert!(cases.contains(&*name), "{name} is in no case");
    }
}

#[test]
fn rust_library_tls_at_its_calls() {
    let answer = scan("rust-library-tls-planted.zip", true);
    let places: BTreeSet<_> = findings(&answer)
        .iter()
        .filter(|finding| finding["name"] == "TLS")
        .flat_map(|finding| finding["occurrences"].as_array().unwrap())
        .map(|place| {
            (
                place["line"].as_u64().unwrap(),
                place["certificate_check"].as_str(),
            )
        })
        .collect();
    assert_eq!(
        places,
        BTreeSet::from([
            (9, None),
            (10, None),
            (11, None),
            (12, None),
            (13, Some("off")),
            (14, None),
            (16, Some("hostname-off")),
            (18, Some("off")),
            (20, None),
        ])
    );
}

/// The answers for a checkout and what was built from it, joined.
fn join(joined: &Joined) -> (Value, Value) {
    let read = |path: PathBuf, name: &str, detector: Cryptography| {
        let mut detector = detector.naming_all();
        walk::artifact(&path, name, &mut [&mut detector], Limits::default())
    };
    let corpus = folder().join("corpus");
    let (source, artifact) = (&joined.source, &joined.artifact);
    let checkout = corpus.join("src/joined").join(source);
    let mut source = read(checkout, source, Cryptography::of_source([]));
    let built = corpus.join("built").join(artifact);
    let mut built = read(built, artifact, Cryptography::new([]));
    oyzu_cbom::join::join(&mut source, &mut [(artifact.clone(), &mut built)]);
    (source, built)
}

fn all_files(folder: &Path, into: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(folder).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            all_files(&path, into);
        } else {
            into.push(path);
        }
    }
}

#[test]
fn source_says_what_ships() {
    for joined in &CORPUS.joined {
        let (source, built) = join(joined);
        // By file and line.
        let mut expected = BTreeMap::new();
        let corpus = folder().join("corpus/src/joined");
        let mut files = Vec::new();
        all_files(&corpus.join(&joined.source), &mut files);
        for file in files {
            let text = fs::read_to_string(&file).unwrap();
            let name = file
                .strip_prefix(&corpus)
                .unwrap()
                .iter()
                .map(|part| part.to_str().unwrap())
                .collect::<Vec<_>>()
                .join("/");
            for (index, line) in text.lines().enumerate() {
                if let Some((_, answer)) = line.split_once("ships: ") {
                    let answer = answer.split_whitespace().next().unwrap();
                    expected.insert(format!("{name}:{}", index + 1), answer.to_owned());
                }
            }
        }
        let mut found = BTreeMap::new();
        for finding in findings(&source) {
            for place in finding["occurrences"].as_array().unwrap() {
                let at = format!("{}:{}", text(&place["location"]), place["line"]);
                let answer = text(&place["ships"]).to_owned();
                let before = found.insert(at.clone(), answer.clone());
                assert!(before.is_none_or(|before| before == answer), "{at}");
            }
        }
        assert_eq!(found, expected, "{}", joined.stack);
        let not_there = if joined.tells_what_is_missing() {
            "not-found"
        } else {
            "unknown"
        };
        for words in ["yes", not_there] {
            assert!(expected.values().any(|answer| answer == words), "{words}");
        }
        for finding in findings(&built) {
            for place in finding["occurrences"].as_array().unwrap() {
                if place["evidence"] == "own-call" {
                    assert_eq!(place["ships"], "yes", "{}: {place}", finding["name"]);
                }
            }
        }
    }
}

#[test]
fn reports_paths_with_slashes() {
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("reported-paths-{}", std::process::id()));
    let source = Path::new("source folder");
    let nested = source.join("nested");
    fs::create_dir_all(folder.join(&nested)).unwrap();
    fs::write(
        folder.join(nested.join("hash#one.c")),
        "#include <openssl/sha.h>\nvoid f(void) { SHA256(0, 0, 0); }\n",
    )
    .unwrap();

    let command = || {
        let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_oyzu-cbom"));
        command.current_dir(&folder).arg("scan");
        command
    };
    let bill = command().arg("--source").arg(source).output().unwrap();
    assert!(bill.status.success());
    let bill = String::from_utf8(bill.stdout).unwrap();
    assert!(bill.contains("source folder/nested/hash#one.c"), "{bill}");

    let report = command()
        .args(["--format", "sarif", "--source"])
        .arg(source)
        .output()
        .unwrap();
    assert!(report.status.success());
    let report = String::from_utf8(report.stdout).unwrap();
    assert!(
        report.contains("source%20folder/nested/hash%23one.c"),
        "{report}"
    );

    let missing = command().arg(nested.join("missing.c")).output().unwrap();
    assert!(!missing.status.success());
    let error = String::from_utf8(missing.stderr).unwrap();
    assert!(error.contains("source folder/nested/missing.c:"), "{error}");
    fs::remove_dir_all(folder).unwrap();
}

#[cfg(unix)]
#[test]
fn sarif_keeps_the_parent_of_a_non_unicode_path() {
    use std::{ffi::OsStr, os::unix::ffi::OsStrExt};

    let folder = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("non-unicode-paths-{}", std::process::id()));
    let source = Path::new("outer").join(OsStr::from_bytes(b"odd\xff\\name.c"));
    fs::create_dir_all(folder.join("outer")).unwrap();
    fs::write(
        folder.join(&source),
        "#include <openssl/sha.h>\nvoid f(void) { SHA256(0, 0, 0); }\n",
    )
    .unwrap();
    let report = std::process::Command::new(env!("CARGO_BIN_EXE_oyzu-cbom"))
        .current_dir(&folder)
        .args(["scan", "--format", "sarif", "--source"])
        .arg(source)
        .output()
        .unwrap();
    assert!(report.status.success());
    let report = String::from_utf8(report.stdout).unwrap();
    assert!(report.contains("outer/odd%EF%BF%BD%5Cname.c"), "{report}");
    fs::remove_dir_all(folder).unwrap();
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
    let answer = scan("planted.jar", false);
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
    // One has the lines, and one has shortened names and a file that maps them.
    for program in ["android-debug.apk", "android.aab"] {
        let answer = scan(program, false);
        for (name, method, code) in [
            ("RC4", "ex.Planted.ciphers", "getInstance(\"RC4\")"),
            ("SHA-1", "ex.Planted.main", "digest(\"SHA-1\")"),
        ] {
            let line = 1 + source.lines().position(|line| line.contains(code)).unwrap();
            let at = format!("\"ex/Planted.java:{line}\"");
            let found = findings(&answer).iter().any(|finding| {
                let all = finding.to_string();
                text(&finding["name"]) == name && all.contains(&at) && all.contains(method)
            });
            assert!(found, "{program}, {name} at {at}: {answer}");
        }
    }
    let source = include_str!("corpus/src/go/planted/main.go");
    let line = 1 + source
        .lines()
        .position(|line| line.contains("hmac.New(sha256.New"))
        .unwrap();
    for program in ["go-linux-amd64.zst", "go-darwin-arm64.zst"] {
        let answer = scan(program, false);
        let at = format!("main.go:{line}\"");
        let found = findings(&answer).iter().any(|finding| {
            text(&finding["name"]) == "HMAC-SHA-256" && finding.to_string().contains(&at)
        });
        assert!(found, "{program}, {at}: {answer}");
    }
}

/// A Go that came out after the last look at one isn't read as if it were known.
#[test]
fn a_newer_go_is_not_checked() {
    let path = folder().join("corpus/built/go-linux-amd64.zst");
    let mut program = Vec::new();
    let packed = fs::File::open(path).unwrap();
    let mut packed = ruzstd::decoding::StreamingDecoder::new(packed).unwrap();
    packed.read_to_end(&mut program).unwrap();
    let start = b"go1.";
    let build = b"\xff Go buildinf:";
    let build = program
        .windows(build.len())
        .position(|bytes| bytes == build);
    let at = build.unwrap() + 33;
    assert_eq!(&program[at..at + 4], start);
    let length = usize::from(program[at - 1]);
    let answer = |version: &str| {
        let mut program = program.clone();
        // What follows the version is no part of its number.
        let version = format!("{version:length$}");
        program[at..at + length].copy_from_slice(version.as_bytes());
        let mut detector = Cryptography::new([]);
        let limits = Limits::default();
        let path = std::env::temp_dir().join(format!("{}-{}", std::process::id(), version.trim()));
        fs::write(&path, program).unwrap();
        let answer = walk::artifact(&path, "server", &mut [&mut detector], limits);
        fs::remove_file(path).unwrap();
        answer["detectors"][0].clone()
    };
    let known = answer("go1.27.5");
    assert_eq!(
        (text(&known["state"]), &known["reason"]),
        ("covered", &Value::Null)
    );
    let patch = answer("go1.27.9");
    assert_eq!(text(&patch["state"]), "covered");
    assert!(
        text(&patch["reason"]).contains("was built with Go 1.27.9"),
        "{patch}"
    );
    let line = answer("go1.99.1");
    assert_eq!(text(&line["state"]), "partial");
    assert!(
        text(&line["parts"][0]).contains("was built with Go 1.99.1"),
        "{line}"
    );
}

/// What Java's TLS offers is up to the Java that is there with the program.
#[test]
fn tls_of_java_goes_by_its_runtime() {
    // `watch/probes/java/Client.java`, compiled for Java 17.
    let class = include_bytes!("made/Client.class");
    let answer = |version: Option<&str>| {
        let version_name = version.unwrap_or("no-runtime");
        let folder = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("{}-java-{version_name}", std::process::id()));
        fs::create_dir_all(&folder).unwrap();
        fs::write(folder.join("Client.class"), class).unwrap();
        if let Some(version) = version {
            let release = format!("IMPLEMENTOR=\"A\"\nJAVA_VERSION=\"{version}\"\n");
            fs::write(folder.join("release"), release).unwrap();
        }
        let mut detector = Cryptography::new([]);
        let answer = walk::artifact(&folder, "app", &mut [&mut detector], Limits::default());
        fs::remove_dir_all(folder).unwrap();
        let tls = findings(&answer).iter().find(|one| one["name"] == "TLS");
        let record = &answer["detectors"][0];
        let said = format!(
            "{} {} {}",
            record["state"], record["reason"], record["parts"]
        );
        let tls = tls.unwrap();
        (
            tls["groups"].to_string(),
            said,
            tls["key_exchange_defaults"][0].clone(),
        )
    };
    let hybrid = "X25519MLKEM768";
    let (groups, said, defaults) = answer(None);
    assert_eq!(groups, "null");
    assert!(said.contains("which isn't in here"), "{said}");
    assert_eq!(defaults["status"], "that of the machine it runs on");
    let (groups, said, defaults) = answer(Some("25.0.5.1"));
    assert!(
        groups.contains(hybrid) && groups.contains("ffdhe8192"),
        "{groups}"
    );
    assert_eq!(said, "\"covered\" null null");
    assert_eq!(defaults["version"], "25.0.5.1");
    assert_eq!(defaults["version-source"], "JDK release file");
    assert_eq!(defaults["x25519mlkem768"], true);
    let (groups, _, defaults) = answer(Some("25.0.4"));
    assert!(
        groups.contains("X25519") && !groups.contains(hybrid),
        "{groups}"
    );
    assert_eq!(defaults["x25519mlkem768"], false);
    let (_, said, _) = answer(Some("27.0.9"));
    assert!(
        said.starts_with("\"covered\"") && said.contains("is Java 27.0.9, and"),
        "{said}"
    );
    let (_, said, _) = answer(Some("26.0.5"));
    assert!(
        said.starts_with("\"covered\"") && said.contains("is Java 26.0.5, and that line"),
        "{said}"
    );
    let (groups, said, defaults) = answer(Some("99"));
    assert_eq!(groups, "null");
    assert_eq!(defaults["status"], "default isn't known");
    assert!(
        said.starts_with("\"partial\"") && said.contains("is Java 99, and"),
        "{said}"
    );
    let (groups, said, _) = answer(Some("1.8.0_512"));
    assert_eq!(groups, "null");
    assert!(said.contains("what Java 8 offers isn't known"), "{said}");
}

/// What only the code of a protocol uses says so, and what the program uses as
/// well doesn't.
#[test]
fn a_part_of_a_protocol_says_so() {
    let part_of = |artifact: &str, name: &str| {
        let answer = scan(artifact, false);
        let findings = findings(&answer).iter();
        let mut found = findings.filter(|finding| text(&finding["name"]) == name);
        found.next().unwrap()["part_of"].clone()
    };
    assert_eq!(part_of("go-tls.zst", "RC4"), json!(["TLS"]));
    assert_eq!(part_of("go-tls.zst", "X25519"), json!(["HPKE", "TLS"]));
    assert_eq!(part_of("go-linux-amd64.zst", "HMAC-SHA-256"), Value::Null);
}

/// In their source, each line that turns the check of certificates off ends with
/// `check: off`, or with `check: maybe` where only the running program knows.
#[test]
fn connections_without_a_check_say_so() {
    const MAYBE: &str = "may turn the check of certificates off";
    let all: [(&str, &str, &[&str]); 3] = [
        (
            "main.go",
            include_str!("corpus/src/go/checks/main.go"),
            &["go-checks.zst", "go-checks-arm64.zst"],
        ),
        (
            "Checks.java",
            include_str!("corpus/src/java/checks/ex/Checks.java"),
            &["checks.jar", "checks.dex"],
        ),
        // An assembly has no lines, so it is looked at below.
        (
            "Checks.cs",
            include_str!("corpus/src/dotnet/checks/Checks.cs"),
            &[],
        ),
    ];
    for (name, source, programs) in all {
        let mut expected = BTreeSet::new();
        let mut maybe = 0;
        for (index, line) in source.lines().enumerate() {
            match line.split_once("// check: ") {
                Some((_, "maybe")) => maybe += 1,
                Some((_, answer)) => drop(expected.insert((index as u64 + 1, answer.to_owned()))),
                None => {}
            }
        }
        let told = |answer: &Value| -> BTreeSet<(u64, String)> {
            let places = findings(answer)
                .iter()
                .flat_map(|finding| finding["occurrences"].as_array().unwrap());
            places
                .filter(|place| !place["certificate_check"].is_null())
                .map(|place| {
                    let source = place["source"].as_str();
                    let line = source.and_then(|source| source.rsplit(':').next()?.parse().ok());
                    let line = line.or(place["line"].as_u64()).unwrap_or_default();
                    (line, text(&place["certificate_check"]).to_owned())
                })
                .collect()
        };
        for program in programs {
            let answer = scan(program, false);
            assert_eq!(told(&answer), expected, "{program}");
            let parts = answer["detectors"][0]["parts"].to_string();
            let count = format!("{maybe} times");
            assert!(parts.contains(MAYBE) && parts.contains(&count), "{parts}");
        }
        let mut detector = Cryptography::of_source([]);
        let all: &mut [&mut dyn oyzu_cbom::Detector] = &mut [&mut detector];
        let answer = walk::bytes(source.as_bytes(), name, all, Limits::default());
        assert_eq!(told(&answer), expected, "{name}");
        assert!(answer["detectors"][0].to_string().contains(MAYBE));
    }

    // By the method, where `<Lambda>b__8_0` is written in `Lambda`.
    let told = |answer: &Value| -> BTreeSet<(String, String)> {
        let places = findings(answer)
            .iter()
            .flat_map(|finding| finding["occurrences"].as_array().unwrap());
        places
            .filter(|place| !place["certificate_check"].is_null())
            .map(|place| {
                let caller = text(&place["caller"]);
                let method = match caller.split_once(".<") {
                    Some((_, inner)) => inner.split_once('>').unwrap().0,
                    None => caller,
                };
                let method = method.rsplit('.').next().unwrap();
                (
                    method.to_owned(),
                    text(&place["certificate_check"]).to_owned(),
                )
            })
            .collect()
    };
    let source = include_str!("corpus/src/dotnet/checks/Checks.cs");
    let mut detector = Cryptography::of_source([]);
    let all: &mut [&mut dyn oyzu_cbom::Detector] = &mut [&mut detector];
    let written = walk::bytes(source.as_bytes(), "Checks.cs", all, Limits::default());
    let built = scan("checks.dll", false);
    assert_eq!(told(&built), told(&written));
    assert_eq!(told(&built).len(), source.matches("// check: ").count() - 7);
    let parts = built["detectors"][0]["parts"].to_string();
    assert!(
        parts.contains(MAYBE) && parts.contains("7 times"),
        "{parts}"
    );
}

/// The lines of a source with what its comments say that each uses.
fn uses(source: &str) -> BTreeSet<(u64, String)> {
    let mut expected = BTreeSet::new();
    for (index, line) in source.lines().enumerate() {
        let (_, names) = line.split_once("// uses: ").unwrap_or_default();
        expected.extend(
            names
                .split_whitespace()
                .map(|name| (index as u64 + 1, name.to_owned())),
        );
    }
    expected
}

/// The same as it was found.
fn found_by_line(answer: &Value) -> BTreeSet<(u64, String)> {
    let of = |finding: &Value| {
        let name = text(&finding["name"]).to_owned();
        let places = finding["occurrences"].as_array().unwrap().clone();
        places.into_iter().map(move |place| (place, name.clone()))
    };
    let all = findings(answer).iter().flat_map(of);
    all.map(|(place, name)| {
        let line = place["source"]
            .as_str()
            .and_then(|source| source.rsplit(':').next()?.parse().ok());
        (line.or(place["line"].as_u64()).unwrap_or_default(), name)
    })
    .collect()
}

fn java_source(text: &str, name: &str) -> Value {
    let mut detector = Cryptography::of_source([]);
    let all: &mut [&mut dyn oyzu_cbom::Detector] = &mut [&mut detector];
    walk::bytes(text.as_bytes(), name, all, Limits::default())
}

#[test]
fn a_java_hybrid_is_one_finding_even_at_an_aliased_call() {
    for (source, file, name) in [
        (
            "import javax.crypto.KEM; class A { Object make() { return KEM.getInstance(\"X25519MLKEM768\"); } }",
            "A.java",
            "X25519 + ML-KEM-768",
        ),
        (
            "import javax.crypto.KEM as Encapsulator\nfun make() = Encapsulator.getInstance(\"SecP256r1MLKEM768\")",
            "A.kt",
            "secp256r1 + ML-KEM-768",
        ),
        (
            "import javax.net.ssl.SSLParameters;
             class A { void set(SSLParameters p) {
                 p.setNamedGroups(new String[]{\"SecP384r1MLKEM1024\"});
             } }",
            "A.java",
            "secp384r1 + ML-KEM-1024",
        ),
    ] {
        let answer = java_source(source, file);
        let found = findings(&answer);
        assert_eq!(found.len(), 1, "{answer}");
        assert_eq!(found[0]["name"], name, "{answer}");
        assert_eq!(found[0]["occurrences"].as_array().unwrap().len(), 1, "{answer}");
        assert_eq!(answer["detectors"][0]["state"], "covered", "{answer}");
    }
}

#[test]
fn a_legacy_java_name_keeps_its_identity_and_names_its_successor() {
    let answer = java_source(
        "import java.security.KeyPairGenerator;
         class A { Object f() { return KeyPairGenerator.getInstance(\"Kyber768\", \"BCPQC\"); } }",
        "A.java",
    );
    let found = findings(&answer);
    assert_eq!(found.len(), 1, "{answer}");
    assert_eq!(found[0]["name"], "Kyber768", "{answer}");
    assert_eq!(found[0]["standardized_as"], "ML-KEM-768", "{answer}");
}

#[test]
fn review_library_parameter_fields_are_reported() {
    for (sample, source, expected) in [
        (
            "kyberkpg/A.java",
            r#"import org.bouncycastle.pqc.jcajce.spec.KyberParameterSpec; import java.security.*; class A { void f() throws Exception { KeyPairGenerator g = KeyPairGenerator.getInstance("Kyber","BCPQC"); g.initialize(KyberParameterSpec.kyber768, new SecureRandom()); } }"#,
            &["Kyber", "Kyber768"][..],
        ),
        (
            "starimport/A.java",
            r#"import org.bouncycastle.pqc.jcajce.spec.*; import java.security.*; class A { void f() throws Exception { KeyPairGenerator g = KeyPairGenerator.getInstance("Falcon","BCPQC"); g.initialize(FalconParameterSpec.falcon_512); } }"#,
            &["Falcon", "Falcon-512"][..],
        ),
        (
            "constonly/A.java",
            r#"import org.bouncycastle.pqc.jcajce.spec.KyberParameterSpec; class A { Object a = KyberParameterSpec.kyber768; }"#,
            &["Kyber768"][..],
        ),
        (
            "sphincs/A.java",
            r#"import org.bouncycastle.pqc.jcajce.spec.SPHINCSPlusParameterSpec; class A { void f(java.security.KeyPairGenerator g) throws Exception { g.initialize(SPHINCSPlusParameterSpec.sha2_128f); } }"#,
            &["SPHINCS+-SHA2-128f-simple"][..],
        ),
        (
            "bcmldsa/A.java",
            r#"import org.bouncycastle.jcajce.spec.MLDSAParameterSpec; import java.security.*; class A { void f(KeyPairGenerator g) throws Exception { g.initialize(MLDSAParameterSpec.ml_dsa_65); } }"#,
            &["ML-DSA-65"][..],
        ),
    ] {
        let answer = java_source(source, sample);
        let found: BTreeSet<_> = findings(&answer)
            .iter()
            .map(|item| text(&item["name"]))
            .collect();
        assert_eq!(
            found,
            expected.iter().copied().collect(),
            "{sample}: {answer}"
        );
    }
}

#[test]
fn a_keystore_type_does_not_select_an_algorithm() {
    for (sample, source) in [
        (
            "ksdefault/A.java",
            r#"import java.security.*; class A { void f() throws Exception { KeyStore.getInstance(KeyStore.getDefaultType()); } }"#,
        ),
        (
            "ksother/A.java",
            r#"import java.security.*; class A { void f() throws Exception { KeyStore.getInstance("KeychainStore"); KeyStore.getInstance("CaseExactJKS"); KeyStore.getInstance("pkcs12"); } }"#,
        ),
        (
            "ksvar/A.java",
            r#"import java.security.*; class A { void f(String t) throws Exception { KeyStore.getInstance(t); KeyStore.getInstance("PKCS12-DEF"); KeyStore.getInstance("BCPKCS12");} }"#,
        ),
        (
            "ksandroid/A.java",
            r#"import java.security.*; class A { void f() throws Exception { KeyStore.getInstance("AndroidKeyStore"); } }"#,
        ),
    ] {
        let answer = java_source(source, sample);
        assert!(findings(&answer).is_empty(), "{sample}: {answer}");
        assert_eq!(
            answer["detectors"][0]["state"], "covered",
            "{sample}: {answer}"
        );
    }
}

#[test]
fn the_review_s_jvm_calls_keep_their_findings_and_unread_reasons() {
    let java = java_source(
        r#"import java.security.*; class A { void f() throws Exception { KeyPairGenerator g = KeyPairGenerator.getInstance("XMSS"); Signature.getInstance("SHA256withXMSS"); Signature.getInstance("SHA512withXMSSMT-SHA512"); Signature.getInstance("LMS"); Signature.getInstance("HSS/LMS"); KeyFactory.getInstance("SPHINCSPlus"); Signature.getInstance("FN-DSA-512");} }"#,
        "names/A.java",
    );

    let found =
        |answer: &Value, name: &str| findings(answer).iter().any(|item| item["name"] == name);
    for name in ["XMSS", "XMSSMT", "LMS", "SPHINCS+"] {
        assert!(found(&java, name), "{java}");
    }
    assert_eq!(java["detectors"][0]["state"], "partial", "{java}");
    assert!(
        java["detectors"][0]["parts"]
            .to_string()
            .contains("FN-DSA-512"),
        "{java}"
    );
    let kotlin = java_source(
        r#"import androidx.security.crypto.*
fun f(c: android.content.Context) { val k = MasterKey.Builder(c).setKeyScheme(MasterKey.KeyScheme.AES256_GCM).build(); EncryptedSharedPreferences.create(c, "a", k, EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV, EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM); EncryptedFile.Builder(c, java.io.File("x"), k, EncryptedFile.FileEncryptionScheme.AES256_GCM_HKDF_4KB).build().openFileInput() }"#,
        "androidx/A.kt",
    );

    assert!(found(&kotlin, "AES-GCM-256"), "{kotlin}");
    assert_eq!(kotlin["detectors"][0]["state"], "partial", "{kotlin}");
    assert!(
        kotlin["detectors"][0]["parts"]
            .to_string()
            .contains("androidx.security.crypto"),
        "{kotlin}"
    );
}

#[test]
fn a_java_legacy_family_joins_the_set_in_a_built_finding() {
    let mut source = java_source(
        r#"import java.security.*;
class L { void f(String[] a) throws Exception { KeyPairGenerator.getInstance("Kyber"); } }"#,
        "src/L.java",
    );

    let mut built = json!({
        "detectors": [{"name": "cryptography", "state": "covered"}],
        "findings": {"cryptography": [{
            "kind": "algorithm", "name": "Kyber768", "primitive": "kem", "parameter": "768",
            "occurrences": [{
                "evidence": "own-call", "location": "app.jar!/L.class", "line": 2,
                "caller": "L.f", "symbol": "KyberParameterSpec.kyber768"
            }]
        }]}
    });
    oyzu_cbom::join::join(&mut source, &mut [("app.jar".to_owned(), &mut built)]);
    assert_eq!(findings(&source)[0]["ships"], json!({"yes": 1}), "{source}");
    assert_eq!(findings(&built)[0]["ships"], json!({"yes": 1}), "{built}");
}

#[test]
fn java_and_kotlin_resolve_parameter_fields_where_they_are_used() {
    let owner = "org.bouncycastle.pqc.jcajce.spec.FalconParameterSpec";
    for (file, import, expression) in [
        (
            "A.java",
            format!("import {owner};"),
            "FalconParameterSpec.falcon_512",
        ),
        (
            "A.java",
            "import org.bouncycastle.pqc.jcajce.spec.*;".to_owned(),
            "FalconParameterSpec.falcon_512",
        ),
        (
            "A.java",
            format!("import static {owner}.falcon_512;"),
            "falcon_512",
        ),
        ("A.java", format!("import static {owner}.*;"), "falcon_512"),
        (
            "A.java",
            String::new(),
            "org.bouncycastle.pqc.jcajce.spec.FalconParameterSpec.falcon_512",
        ),
        (
            "A.kt",
            format!("import {owner}"),
            "FalconParameterSpec.falcon_512",
        ),
        (
            "A.kt",
            "import org.bouncycastle.pqc.jcajce.spec.*".to_owned(),
            "FalconParameterSpec.falcon_512",
        ),
        (
            "A.kt",
            format!("import {owner}.falcon_512 as selection"),
            "selection",
        ),
        ("A.kt", format!("import {owner}.*"), "falcon_512"),
        (
            "A.kt",
            String::new(),
            "org.bouncycastle.pqc.jcajce.spec.FalconParameterSpec.falcon_512",
        ),
    ] {
        // Check a field as a bare argument and as the value kept in a variable.
        let source = if file.ends_with(".java") {
            format!(
                "{import}
class A {{
    void use(Object value) {{}}
    void f() {{
        use({expression});
        Object held = {expression};
        use(held);
    }}
}}"
            )
        } else {
            format!(
                "{import}
fun use(value: Any) {{}}
fun f() {{
    use({expression})
    val held = {expression}
    use(held)
}}"
            )
        };
        let answer = java_source(&source, file);
        let found = findings(&answer);
        assert_eq!(found.len(), 1, "{source}\n{answer}");
        assert_eq!(found[0]["name"], "Falcon-512", "{source}\n{answer}");
        assert_eq!(
            found[0]["occurrences"].as_array().unwrap().len(),
            2,
            "{source}\n{answer}"
        );
        let record = &answer["detectors"][0];
        if import.contains(".spec.*") {
            // The package wildcard already reports the unlisted package at import time.
            let imports_only = java_source(&format!("{import}\nclass A {{}}"), file);
            assert_eq!(
                record["parts"], imports_only["detectors"][0]["parts"],
                "{source}\n{answer}"
            );
        } else {
            assert_eq!(record["state"], "covered", "{source}\n{answer}");
        }
    }
}

#[test]
fn java_and_kotlin_name_unlisted_parameter_fields() {
    let owner = "org.bouncycastle.pqc.jcajce.spec.FalconParameterSpec";
    for (file, source) in [
        (
            "A.java",
            format!("import {owner}; class A {{ Object p = FalconParameterSpec.other; }}"),
        ),
        (
            "A.java",
            format!("import static {owner}.other; class A {{ Object p = other; }}"),
        ),
        (
            "A.java",
            format!("import static {owner}.*; class A {{ Object p = other; }}"),
        ),
        ("A.java", format!("class A {{ Object p = {owner}.other; }}")),
        (
            "A.kt",
            format!("import {owner}\nval p = FalconParameterSpec.other"),
        ),
        (
            "A.kt",
            format!("import {owner}.other as selection\nval p = selection"),
        ),
        ("A.kt", format!("import {owner}.*\nval p = other")),
        ("A.kt", format!("val p = {owner}.other")),
    ] {
        let answer = java_source(&source, file);
        assert!(findings(&answer).is_empty(), "{source}\n{answer}");
        assert_eq!(
            answer["detectors"][0]["state"], "partial",
            "{source}\n{answer}"
        );
        let parts = answer["detectors"][0]["parts"].to_string();
        assert!(
            parts.contains("FalconParameterSpec.other"),
            "{source}\n{answer}"
        );
    }
}

#[test]
fn a_published_bouncy_castle_prehash_field_is_named_when_unlisted() {
    let answer = java_source(
        "import org.bouncycastle.jcajce.spec.MLDSAParameterSpec as Params
         val choice = Params.ml_dsa_65_with_sha512",
        "Choice.kt",
    );
    assert!(findings(&answer).is_empty(), "{answer}");
    assert_eq!(answer["detectors"][0]["state"], "partial", "{answer}");
    let parts = answer["detectors"][0]["parts"].to_string();
    assert!(
        parts.contains("MLDSAParameterSpec.ml_dsa_65_with_sha512"),
        "{answer}"
    );
}

#[test]
fn small_fields_of_local_java_and_kotlin_types_are_ordinary_code() {
    for (file, source) in [
        ("A.java", r#"import org.bouncycastle.pqc.jcajce.spec.FalconParameterSpec; class A { static class FalconParameterSpec { static int falcon_512 = 1; } int p = FalconParameterSpec.falcon_512; }"#),
        ("A.java", r#"import static org.bouncycastle.pqc.jcajce.spec.FalconParameterSpec.*; class Other { static int small = 1; } class A { int other = 2; int p = Other.small + other + java.lang.Integer.MAX_VALUE; }"#),
        ("A.kt", "import org.bouncycastle.pqc.jcajce.spec.FalconParameterSpec\nclass A { object FalconParameterSpec { val falcon_512 = 1 }; val p = FalconParameterSpec.falcon_512 }"),
        ("A.kt", "import org.bouncycastle.pqc.jcajce.spec.FalconParameterSpec.*\nobject Other { val small = 1 }\nval other = 2\nval p = Other.small + other + java.lang.Integer.MAX_VALUE"),
    ] {
        let answer = java_source(source, file);
        assert!(findings(&answer).is_empty(), "{source}\n{answer}");
        assert_eq!(answer["detectors"][0]["state"], "covered", "{source}\n{answer}");
    }
}

#[test]
fn java_platform_cipher_calls() {
    for import in ["import javax.crypto.Cipher;", "import javax.crypto.*;"] {
        let source = format!(
            "{import}\nclass A {{ Object cipher() throws Exception {{ return Cipher.getInstance(\"AES\"); }} }}"
        );
        let answer = java_source(&source, "A.java");
        assert_eq!(
            found_by_line(&answer),
            BTreeSet::from([(2, "AES-ECB".to_owned())])
        );
    }
}

/// Only what starts or uses cryptography is a reason, and not what a name or a
/// ticket says about itself.
#[test]
fn java_modules_for_sign_on_are_told_where_they_use_cryptography() {
    let quiet = "import javax.security.auth.kerberos.*;\nimport org.ietf.jgss.*;\n\
        class A { Object f(KerberosTicket t, GSSContext c) throws Exception {\n\
        if (c.isEstablished()) { return c.getSrcName().toString(); }\n\
        return t.getServer().getRealm() + t.getEndTime(); } }";
    let answer = java_source(quiet, "A.java");
    assert_eq!(answer["detectors"][0]["state"], "covered", "{answer}");
    for call in [
        "GSSManager.getInstance().createContext((GSSCredential) null)",
        "c.wrap(b, 0, 1, null)",
        "javax.security.sasl.Sasl.createSaslServer(null, null, null, null, null)",
    ] {
        let source = format!(
            "import org.ietf.jgss.*;\nclass A {{ Object f(GSSContext c, byte[] b) throws Exception {{ return {call}; }} }}"
        );
        let answer = java_source(&source, "A.java");
        assert_eq!(
            answer["detectors"][0]["state"], "partial",
            "{call}: {answer}"
        );
    }
}

#[test]
fn a_known_library_is_told_where_it_is_called() {
    let source = include_str!("corpus/src/java/known/ex/Known.java");
    let expected = uses(source);
    assert_eq!(found_by_line(&java_source(source, "Known.java")), expected);
    for (text, names) in [
        ("class A { Object a = org.apache.commons.codec.digest.DigestUtils.md5Hex(b); }", "MD5"),
        ("import static com.google.common.hash.Hashing.*; class A { Object a = sha256(); }", "SHA-256"),
        ("import static org.apache.commons.codec.digest.MessageDigestAlgorithms.SHA_256; class A { Object a = SHA_256; }", "SHA-256"),
        ("import com.google.common.hash.*; class A { Object a = Hashing.crc32() + Hashing.md5(); }", "MD5"),
        // Another one by that name, and a constant of one's own.
        ("import org.shop.DigestUtils; class A { Object a = DigestUtils.md5Hex(b); }", ""),
        ("class DigestUtils { void md5Hex() {} void f() { DigestUtils.md5Hex(); } }", ""),
        ("class A { static final int ES256 = 1; int a = A.ES256; }", ""),
        ("import org.apache.commons.codec.digest.*; class A { Object a = java.security.MessageDigest\
          .getInstance(MessageDigestAlgorithms.SHA_384); }", "SHA-384"),
        ("import io.jsonwebtoken.Jwts.SIG; class A { Object a = SIG.EdDSA; }", "EdDSA"),
        // Without a call.
        ("import org.apache.commons.codec.digest.DigestUtils; class A { F a = DigestUtils::md5Hex; }", "MD5"),
        ("import com.auth0.jwt.algorithms.Algorithm; class A { F a = Algorithm::HMAC256; }", "HMAC-SHA-256"),
        ("import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder; \
          class A { F a = BCryptPasswordEncoder::new; }", "bcrypt"),
        ("import org.springframework.security.crypto.scrypt.SCryptPasswordEncoder; \
          class A { F a = SCryptPasswordEncoder::defaultsForSpringSecurity_v5_8; }", "scrypt"),
        ("import org.apache.commons.codec.digest.HmacAlgorithms; class A { int f(HmacAlgorithms a) \
          { switch (a) { case HMAC_MD5: return 1; } return 0; } }", "HMAC-MD5"),
        ("import org.shop.HmacAlgorithms; class A { int f(HmacAlgorithms a) \
          { return switch (a) { case HMAC_MD5 -> 1; default -> 0; }; } }", ""),
        ("import org.springframework.security.crypto.encrypt.Encryptors; \
          class A { Object a = Encryptors.queryableText(p, s); }", "AES-CBC PBKDF2"),
    ] {
        let answer = java_source(text, "A.java");
        let found: BTreeSet<String> = found_by_line(&answer).into_iter().map(|(_, name)| name).collect();
        let names: BTreeSet<String> = names.split_whitespace().map(str::to_owned).collect();
        assert_eq!(found, names, "{text}");
    }
    // A class doesn't say in which line it uses a constant, or hands a method on.
    let constants = [
        "SHA-1",
        "HMAC-SHA-384",
        "AES-GCM-256",
        "ECDSA-P-384",
        "SHA-384",
    ];
    let expected = expected
        .into_iter()
        .map(|(line, name)| match constants.contains(&&*name) {
            true => (0, name),
            false => (line, name),
        });
    assert_eq!(found_by_line(&scan("known.jar", false)), expected.collect());
}

#[test]
fn java_code_that_derives_a_key_is_known_by_its_name() {
    let source = include_str!("corpus/src/java/own/ex/Derives.java");
    let expected = [
        (13, "HKDF"),
        (13, "HMAC-SHA-256"),
        (22, "ConcatKDF"),
        (22, "SHA-256"),
    ];
    let expected = expected.map(|(line, name)| (line, name.to_owned())).into();
    assert_eq!(
        found_by_line(&java_source(source, "Derives.java")),
        expected
    );
    // The name alone doesn't make it one.
    for not in [
        "class Hkdf { int digest(int a) { return a.digest(); } }",
        "import javax.crypto.Mac; class Hkdf { int size = 3; }",
        "import java.security.*; class Keys { void hkdf(String a) { KeyPairGenerator.getInstance(a); } }",
        "import javax.crypto.Mac; class Keys { byte[] getHkdfInfo(Mac a) { return a.doFinal(); } }",
        "import javax.crypto.Mac; class Hkdf { } class Other { byte[] a(Mac a) { return a.doFinal(); } }",
    ] {
        assert!(
            !found_by_line(&java_source(not, "Hkdf.java"))
                .iter()
                .any(|(_, name)| name == "HKDF"),
            "{not}"
        );
    }
    for (body, names) in [
        (
            "class Hkdf { byte[] a(byte[] k) { javax.crypto.Mac m = javax.crypto.Mac.getInstance(s);\
             return m.doFinal(k); } }",
            "HKDF",
        ),
        (
            "class Hkdf { final javax.crypto.Mac m; byte[] a(byte[] k) { return this.m.doFinal(k); } }",
            "HKDF",
        ),
        (
            "import static javax.crypto.Mac.getInstance; class Hkdf { byte[] a(byte[] k) {\
             return getInstance(s).doFinal(k); } }",
            "HKDF",
        ),
        (
            "import javax.crypto.*; class Hkdf { F f(Mac m) { return m::doFinal; } }",
            "HKDF",
        ),
        (
            "import javax.crypto.*; class Hkdf { Supplier<Mac> s; byte[] a(byte[] k) {\
             return s.get().doFinal(k); } }",
            "HKDF",
        ),
        (
            "import javax.crypto.*; class Hkdf { static class Step { byte[] a(Mac m) {\
             return m.doFinal(); } } }",
            "HKDF",
        ),
        (
            "import javax.crypto.*; class HkdfAndPbkdf2 { byte[] a(Mac m) { return m.doFinal(); } }",
            "HKDF PBKDF2",
        ),
        (
            "import javax.crypto.*; class Keys { byte[] extract(Mac m) { return m.doFinal(); }\
             byte[] expand(Mac m) { return m.doFinal(); } }",
            "HKDF",
        ),
        (
            "import java.security.*; class Zip { byte[] extract(MessageDigest m) { return\
             m.digest(); } void expand() {} }",
            "",
        ),
        (
            "import javax.crypto.*; class AESCrypt { byte[] a(Mac m) { return m.doFinal(); } }",
            "",
        ),
        (
            "import javax.crypto.*; class Hkdf { Supplier<Cipher> s; byte[] a(byte[] k) {\
             return s.get().doFinal(k); } }",
            "",
        ),
        (
            "import java.security.*; class SCryptEncoder { boolean a(byte[] k) {\
             return MessageDigest.isEqual(k, k); } }",
            "",
        ),
        (
            "class Mac { byte[] doFinal() { return null; } } class Hkdf { byte[] a(Mac m) {\
             return m.doFinal(); } }",
            "",
        ),
    ] {
        let found = found_by_line(&java_source(body, "Hkdf.java")).into_iter();
        let found: BTreeSet<_> = found.map(|(_, name)| name).collect();
        let names = names.split_whitespace().map(str::to_owned).collect();
        assert_eq!(found, names, "{body}");
    }
}

#[test]
fn java_code_of_an_algorithm_is_known_by_its_numbers() {
    let source = include_str!("corpus/src/java/own/ex/Own.java");
    let lines = [
        (8, "AES"),
        (17, "MD5"),
        (27, "SHA-1"),
        (43, "SHA-512"),
        (48, "ZipCrypto"),
        (61, "DH"),
        (69, "Ed25519"),
        (80, "bcrypt"),
    ];
    let expected = lines.map(|(line, name)| (line, name.to_owned())).into();
    let answer = java_source(source, "Own.java");
    assert_eq!(found_by_line(&answer), expected);
    // In Java a number can have a sign, an ending and any base, and stand for less.
    for (numbers, name) in [
        ("0xd76a_a478, 0xe8c7b756, 0X242070DB, 0xc1bdceeeL", "MD5"),
        (
            "(int) 3614090360L, -389564586, 04410070333, -1044525330",
            "MD5",
        ),
        ("a - 680876936 - 389564586 + 606105819 - 1044525330", "MD5"),
        ("99, 124, 119, 123, 242, 107, 111, 197", "AES"),
        ("99, 124, 119, 123, -14, 107, 111, -59", "AES"),
        ("99, 124, 119, 123, 14, 107, 111, 59", ""),
        ("0x243f6a88, 0x85a308d3, 0x13198a2e, 0x03707344", ""),
        ("0xd76aa478, 0xe8c7b756, 0x242070db", ""),
    ] {
        let text = format!("class A {{ long[] numbers = {{ {numbers} }}; }}");
        let found: Vec<_> = found_by_line(&java_source(&text, "A.java"))
            .into_iter()
            .collect();
        let names: Vec<_> = found.iter().map(|(_, name)| name.as_str()).collect();
        assert_eq!(names.join(" "), name, "{numbers}");
    }
}

#[test]
fn csharp_code_of_an_algorithm_is_known_by_its_numbers() {
    let read = |text: &str| {
        let mut detector = Cryptography::of_source([]);
        let all: &mut [&mut dyn oyzu_cbom::Detector] = &mut [&mut detector];
        walk::bytes(text.as_bytes(), "Own.cs", all, Limits::default())
    };
    let source = include_str!("corpus/src/dotnet/own/Own.cs");
    let written = found_by_line(&read(source));
    let names: BTreeSet<_> = written.iter().map(|(_, name)| name.as_str()).collect();
    let line = |text| source.lines().position(|line| line.contains(text)).unwrap() as u64 + 1;
    assert_eq!(names.len(), 8);
    for (text, name) in [
        ("0x63, 0x7c", "AES"),
        ("-680876936", "MD5"),
        ("305419896", "ZipCrypto"),
        ("\"0FFFFFFF", "DH"),
        ("666643", "Ed25519"),
    ] {
        assert!(
            written.contains(&(line(text), name.to_owned())),
            "{written:?}"
        );
    }
    for (text, name) in [
        // The first bit is set in the last of these.
        ("ulong[] a = { 0x428a2f98d728ae22, 0x7137449123ef65cd, 0xb5c0fbcfec4d3b2f, 16840607885511220156 };", "SHA-512"),
        ("int[] a = { unchecked((int)0xd76aa478), -389564586, 606105819, -1044525330 };", "MD5"),
        ("int[] a = { 1 - 680876936, 1 - 389564586, 606105819, 1 - 1044525330 };", "MD5"),
        ("string a = $\"expand 32-byte k{b}\";", "ChaCha20 or Salsa20"),
        ("int[] a = { 680876936, 389564586, 606105819, 1044525330 };", ""),
    ] {
        let found = found_by_line(&read(&format!("class A {{ {text} }}")));
        // It can stand in no type as well.
        assert_eq!(found_by_line(&read(text)), found, "{text}");
        let names: Vec<_> = found.iter().map(|(_, name)| name.as_str()).collect();
        assert_eq!(names.join(" "), name, "{text}");
    }
    // A long number is known by how it starts.
    let prime = format!(
        "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1{}",
        "0".repeat(700)
    );
    let found = found_by_line(&read(&format!("class A {{ string a = \"{prime}\"; }}")));
    assert_eq!(found.len(), 1);

    let answer = scan("own.dll", false);
    let callers: BTreeSet<_> = findings(&answer)
        .iter()
        .flat_map(|finding| finding["occurrences"].as_array().unwrap())
        .map(|place| place["caller"].as_str().unwrap())
        .filter(|caller| caller.starts_with("Planted.Own"))
        .collect();
    let of = ["", "+Digest", "+Md5", "+Password", "+Sha512", "+Zip"];
    let of = of.map(|name| format!("Planted.Own{name}"));
    assert_eq!(callers, of.iter().map(String::as_str).collect());
}

#[test]
fn csharp_code_that_derives_a_key_is_known_by_its_name() {
    let read = |text: &str| {
        let mut detector = Cryptography::of_source([]);
        let all: &mut [&mut dyn oyzu_cbom::Detector] = &mut [&mut detector];
        walk::bytes(text.as_bytes(), "Derives.cs", all, Limits::default())
    };
    let source = include_str!("corpus/src/dotnet/own/Derives.cs");
    let line = |text| source.lines().position(|line| line.contains(text)).unwrap() as u64 + 1;
    let (mac, digest) = (line("new HMACSHA256"), line("SHA256.Create"));
    let expected = [
        (mac, "HKDF"),
        (mac, "HMAC-SHA-256"),
        (digest, "ConcatKDF"),
        (digest, "SHA-256"),
    ];
    let expected = expected.map(|(line, name)| (line, name.to_owned())).into();
    assert_eq!(found_by_line(&read(source)), expected);
    let names = |answer: &Value| -> BTreeSet<String> {
        let all = findings(answer).iter();
        let derives = all.filter(|of| of.to_string().contains("the code of"));
        derives.map(|of| text(&of["name"]).to_owned()).collect()
    };
    assert_eq!(
        names(&scan("own.dll", false)),
        ["ConcatKDF", "HKDF"].map(str::to_owned).into()
    );
    for (body, derives) in [
        ("class Hkdf { byte[] A(HMAC h, byte[] k) { return h.ComputeHash(k); } }", "HKDF"),
        ("class Hkdf { class Step { byte[] A(byte[] k) => SHA256.HashData(k); } }", "HKDF"),
        ("class A { byte[] B(byte[] k) { byte[] HkdfExpand(byte[] i) { return \
          HMACSHA256.HashData(k, i); } return HkdfExpand(k); } }", "HKDF"),
        ("class A { byte[] Extract(byte[] k) => HMACSHA256.HashData(k, k); byte[] Expand(byte[] k)\
          => HMACSHA256.HashData(k, k); }", "HKDF"),
        // .NET does these.
        ("class Hkdf { byte[] A(byte[] k) => HKDF.DeriveKey(HashAlgorithmName.SHA256,\
          SHA256.HashData(k), 32); }", ""),
        ("class A { byte[] GetHkdfInfo(byte[] k) => SHA256.HashData(k); }", ""),
        ("class A { byte[] Extract(byte[] k) => SHA256.HashData(k); void Expand() {} }", ""),
        ("class Hkdf { bool A(byte[] k) => CryptographicOperations.FixedTimeEquals(k, k); }", ""),
        ("class Hkdf { int a; } class B { byte[] A(byte[] k) => SHA256.HashData(k); }", ""),
        ("namespace Hkdf { class Tool { byte[] A(byte[] k) => SHA256.HashData(k); } }", ""),
    ] {
        let answer = read(&format!("using System.Security.Cryptography; {body}"));
        let expected = derives.split_whitespace().map(str::to_owned).collect();
        assert_eq!(names(&answer), expected, "{body}");
    }
}

const RUNS: &str = "runs a command that is only known when it runs";

#[test]
fn a_program_that_java_starts_is_read_with_its_words() {
    let source = include_str!("corpus/src/java/commands/ex/Commands.java");
    let expected = uses(source);
    assert_eq!(expected.len(), 10);
    let answers = [
        java_source(source, "Commands.java"),
        scan("commands.jar", false),
        scan("commands.dex", false),
    ];
    for answer in &answers {
        assert_eq!(found_by_line(answer), expected);
        assert_eq!(answer["detectors"][0]["state"], "covered", "{answer}");
    }
    for (body, names, reason) in [
        ("Runtime.getRuntime().exec(s);", "", RUNS),
        ("new ProcessBuilder(s, \"md5\");", "MD5", RUNS),
        ("new ProcessBuilder(w); w.add(s);", "MD5", ""),
        ("w.remove(1); new ProcessBuilder(w);", "MD5", RUNS),
        ("Runtime.getRuntime().exec(\"ls \" + s);", "", ""),
        ("Object a = List.of(\"openssl\", \"md5\");", "", ""),
        ("new ProcessBuilder(C);", "SHA-1", ""),
        ("C[1] = s; new ProcessBuilder(C);", "SHA-1", RUNS),
        (
            "String[] c = b ? new String[] {\"md5sum\"} : new String[] {\"sha1sum\", s};\
          new ProcessBuilder(c);",
            "MD5 SHA-1",
            "",
        ),
    ] {
        let text = format!(
            "import java.util.*; class A {{ static final String[] C = {{\"openssl\", \"sha1\"}};\
             void f(boolean b, String s) {{ List<String> w = new ArrayList<>(List.of(\"openssl\"));\
             w.add(\"md5\"); {body} }} }}"
        );
        let answer = java_source(&text, "A.java");
        let lines = found_by_line(&answer).into_iter();
        let found: BTreeSet<String> = lines.map(|(_, name)| name).collect();
        let names = names.split_whitespace().map(str::to_owned).collect();
        assert_eq!(found, names, "{body}");
        let parts = answer["detectors"][0]["parts"].to_string();
        assert_eq!(parts.contains(RUNS), !reason.is_empty(), "{body}: {parts}");
    }
}

/// How many of the comments of a source say that something can't be known there,
/// and how often an answer says so.
fn open_places(source: &str, answer: &Value) -> (usize, usize) {
    let open = source.lines().filter(|line| line.ends_with("// open"));
    let parts = answer["detectors"][0]["parts"].as_array().unwrap().iter();
    let times = parts.map(|part| {
        let count = text(part).split_once(" times, ");
        count.map_or(1, |(count, _)| count.parse().unwrap())
    });
    (open.count(), times.sum())
}

/// The comments of the source say which commands can't be known there.
#[test]
fn a_command_that_something_else_fills_is_open() {
    let source = include_str!("corpus/src/java/filled/ex/Filled.java");
    for answer in [
        java_source(source, "Filled.java"),
        scan("filled.jar", false),
    ] {
        assert_eq!(found_by_line(&answer), uses(source));
        let (expected, times) = open_places(source, &answer);
        assert_eq!(times, expected, "{answer}");
    }
    for (body, is_open) in [
        ("new ProcessBuilder(\"cmd\", \"/c\", s);", true),
        ("new ProcessBuilder(\"cmd\", \"/c\", \"dir\");", false),
        (
            "var e = new ArrayList<String>(); var d = e; d.add(s); new ProcessBuilder(e);",
            true,
        ),
        (
            "new ProcessBuilder(new ArrayList<>() {{ add(\"openssl\"); }});",
            true,
        ),
        ("new ProcessBuilder(new ArrayList<>());", true),
        (
            "new ProcessBuilder(new ArrayList<>(List.of(\"git\")));",
            false,
        ),
        ("var e = new ArrayList<>(c); new ProcessBuilder(e);", false),
        (
            "Runtime.getRuntime().exec(s); F f = Runtime.getRuntime()::exec;",
            true,
        ),
        ("F f = Runtime.getRuntime()::exec;", true),
        ("this.words = c; new ProcessBuilder(c);", false),
        ("new ProcessExecutor().command(\"git\", \"status\");", false),
        ("new ProcessBuilder(c); LOG.info(\"{}\", c);", false),
    ] {
        let text = format!(
            "import java.util.*; import org.zeroturnaround.exec.*; class A {{ List<String> words;\
             void f(String s) {{ List<String> c = new ArrayList<>(); c.add(\"git\"); {body} }} }}"
        );
        let parts = java_source(&text, "A.java")["detectors"][0]["parts"].to_string();
        assert_eq!(parts.contains(RUNS), is_open, "{body}: {parts}");
    }
}

/// Nothing that a known library is used for is left out without a word.
#[test]
fn what_is_not_known_of_a_known_library_is_reported() {
    let codec = "import org.apache.commons.codec.digest.DigestUtils; \
                 import org.apache.commons.codec.digest.HmacAlgorithms;";
    for (text, what) in [
        (
            "class A extends DigestUtils { Object a = md5Hex(b); }",
            "DigestUtils",
        ),
        (
            "class A { Object a = HmacAlgorithms.values(); }",
            "HmacAlgorithms.values",
        ),
        (
            "class A { Object a = HmacAlgorithms.valueOf(b); }",
            "HmacAlgorithms.valueOf",
        ),
        (
            "class A { Object a = DigestUtils.newerThanThis(b); }",
            "DigestUtils.newerThanThis",
        ),
        (
            "class A { F a = DigestUtils::newerThanThis; }",
            "DigestUtils.newerThanThis",
        ),
        ("class A { boolean a = DigestUtils.isAvailable(b); }", ""),
        (
            "class A { String f(HmacAlgorithms a) { return a.getName(); } }",
            "",
        ),
    ] {
        let answer = {
            let mut detector = Cryptography::of_source([]);
            let all: &mut [&mut dyn oyzu_cbom::Detector] = &mut [&mut detector];
            let source = format!("{codec} {text}");
            walk::bytes(source.as_bytes(), "A.java", all, Limits::default())
        };
        let parts = answer["detectors"].to_string();
        let told = format!("uses {what}, and what that does is not told");
        assert_eq!(parts.contains(&told), !what.is_empty(), "{text}: {parts}");
        assert!(
            !what.is_empty() || !parts.contains("not told"),
            "{text}: {parts}"
        );
    }
}

#[test]
fn a_program_that_csharp_starts_is_read_with_its_words() {
    let read = |text: &str| {
        let mut detector = Cryptography::of_source([]);
        let all: &mut [&mut dyn oyzu_cbom::Detector] = &mut [&mut detector];
        walk::bytes(text.as_bytes(), "Commands.cs", all, Limits::default())
    };
    let source = include_str!("corpus/src/dotnet/commands/Commands.cs");
    let expected = uses(source);
    assert_eq!(expected.len(), 15);
    let answer = read(source);
    assert_eq!(found_by_line(&answer), expected);
    assert_eq!(answer["detectors"][0]["state"], "covered", "{answer}");
    // Both name the methods in the same way.
    let callers = |answer: &Value| -> BTreeSet<(String, String)> {
        let of = |finding: &Value| {
            let name = text(&finding["name"]).to_owned();
            let places = finding["occurrences"].as_array().unwrap().clone();
            let caller = |place: Value| text(&place["caller"]).to_owned();
            places
                .into_iter()
                .map(move |place| (name.clone(), caller(place)))
        };
        findings(answer).iter().flat_map(of).collect()
    };
    assert_eq!(callers(&scan("commands.dll", false)), callers(&answer));
    for (body, names, is_told) in [
        ("Process.Start(s);", "", false),
        ("Process.Start(s, \"md5\");", "MD5", false),
        ("Process.Start(\"openssl\", s);", "", false),
        ("Process.Start(\"openssl\", \"md5 \" + s);", "MD5", true),
        ("Process.Start(\"openssl\", $\"{s} -md5\");", "", false),
        ("Process.Start(\"notepad\", s);", "", true),
        (
            "i.ArgumentList.Add(\"md5\"); Process.Start(i);",
            "MD5",
            true,
        ),
        (
            "i.ArgumentList.Add(\"md5\"); i.ArgumentList.Clear(); Process.Start(i);",
            "MD5",
            false,
        ),
        (
            "i.Arguments = \"dgst\"; i.Arguments += \" -md5\"; Process.Start(i);",
            "MD5",
            true,
        ),
        (
            "i.Arguments = b ? \"md5\" : \"sha1\"; new Process { StartInfo = i }.Start();",
            "MD5 SHA-1",
            true,
        ),
        (
            "string[] w = [\"md5\", s]; Process.Start(\"openssl\", w);",
            "MD5",
            true,
        ),
        (
            "string[] w = [\"dgst\", .. C]; Process.Start(\"openssl\", w);",
            "SHA-1",
            true,
        ),
        (
            "const int size = 4096; Process.Start(\"openssl\", $\"genrsa {size}\");",
            "RSA-4096",
            true,
        ),
        ("var a = new[] { \"openssl\", \"md5\" };", "", true),
        ("Other.Start(\"openssl\", \"md5\");", "", true),
        ("B.Run(\"openssl\", \"md5\");", "MD5", true),
    ] {
        let text = format!(
            "using System.Diagnostics; class A {{ static readonly string[] C = {{ \"-sha1\", \"a\" }};\
             void F(bool b, string s) {{ var i = new ProcessStartInfo(\"openssl\"); {body} }} }}"
        );
        let other =
            "class B { public static void Run(string t, string a) => Process.Start(t, a); }";
        let text = match body.starts_with("B.") {
            true => text + other,
            false => text,
        };
        let answer = read(&text);
        let lines = found_by_line(&answer).into_iter();
        let found: BTreeSet<String> = lines.map(|(_, name)| name).collect();
        let names = names.split_whitespace().map(str::to_owned).collect();
        assert_eq!(found, names, "{body}");
        let about = &answer["detectors"][0];
        assert_eq!(about["state"] == "covered", is_told, "{body}: {about}");
    }
}

#[test]
fn a_program_that_csharp_starts_is_seen_by_every_name() {
    let source = include_str!("corpus/src/dotnet/starts/Starts.cs");
    let read = |text: &str| {
        let mut detector = Cryptography::of_source([]);
        let all: &mut [&mut dyn oyzu_cbom::Detector] = &mut [&mut detector];
        walk::bytes(text.as_bytes(), "Starts.cs", all, Limits::default())
    };
    let expected = uses(source);
    assert_eq!(expected.len(), 4);
    let answer = read(source);
    assert_eq!(found_by_line(&answer), expected);
    let names: BTreeSet<_> = expected.into_iter().map(|(_, name)| name).collect();
    let built = scan("starts.dll", false);
    let found = findings(&built).iter().map(|of| text(&of["name"]));
    assert_eq!(found.map(str::to_owned).collect::<BTreeSet<_>>(), names);
    for answer in [answer, built] {
        let (expected, times) = open_places(source, &answer);
        assert_eq!(times, expected, "{answer}");
    }
    // Others can have something of that name.
    for text in [
        "using System.Diagnostics; namespace A { class Process { public static void Start(\
         string a, string b) {} } class T { void F() { Process.Start(\"openssl\", \"md5\"); } } }",
        "using System.Diagnostics; class T { void Start(string a, string b) {} void F() {\
         Start(\"openssl\", \"md5\"); Process.GetCurrentProcess(); } }",
        "using System.Diagnostics; class T : Stopwatch { void F(Process p) { Start(); } }",
    ] {
        let answer = read(text);
        assert_eq!(findings(&answer).len(), 0, "{text}");
        assert_eq!(
            answer["detectors"][0]["state"], "covered",
            "{text}: {answer}"
        );
    }
}

#[test]
fn a_find_in_an_image_names_its_layer() {
    let artifact = "image-layers.tar.zst";
    let answer = scan(artifact, false);
    let bill = cyclonedx::bill(&[Artifact {
        name: artifact,
        sha256: None,
        is_source: false,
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
    assert!(layers[0].ends_with(", base image, ADD (cut)"), "{layers:?}");
    assert!(layers[1].ends_with(", COPY (cut)"), "{layers:?}");
}

#[test]
fn a_find_in_python_names_its_line() {
    let folder = "corpus/src/python/project/src/planted";
    for artifact in ["planted-1.0.0-py3-none-any.whl", "planted-1.0.0.tar.gz"] {
        let answer = scan(artifact, false);
        for (file, name, code) in [
            ("own.py", "SHA3-256", "\"sha3_256\""),
            ("library.py", "AES-CTR-128", "modes.CTR"),
            ("others.py", "bcrypt", "bcrypt.hashpw"),
            ("names.py", "SHA-224", "settings.DIGEST"),
        ] {
            let source = fs::read_to_string(self::folder().join(folder).join(file)).unwrap();
            let line = 1 + source.lines().position(|line| line.contains(code)).unwrap();
            let mut all = findings(&answer).iter();
            let found = all.find(|finding| finding["name"] == name).unwrap();
            let mut places = found["occurrences"].as_array().unwrap().iter();
            let at =
                |place: &Value| text(&place["location"]).ends_with(file) && place["line"] == line;
            assert!(places.any(at), "{name} at line {line} of {file}: {found}");
        }
    }
}

#[test]
fn the_same_bytes_give_the_same_answer() {
    for (case, answer) in CORPUS.cases.iter().zip(&*ANSWERS) {
        assert_eq!(
            &scan(&case.artifact, case.source),
            answer,
            "{}",
            case.artifact
        );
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
    let old = jsonschema::options()
        .with_registry(&registry)
        .build(&schema("bom-1.6"))
        .unwrap();
    let check_16 = |bill: &Value, name: &str| {
        let mut older = bill.clone();
        cyclonedx::to_1_6(&mut older);
        assert_eq!(invalid(&old, &older), [""; 0], "{name}");
        assert_eq!(bill["dependencies"], older["dependencies"]);
        for (a, b) in bill["components"]
            .as_array()
            .unwrap()
            .iter()
            .zip(older["components"].as_array().unwrap())
        {
            assert_eq!(a["bom-ref"], b["bom-ref"]);
            assert_eq!(a["evidence"], b["evidence"]);
        }
    };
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
            is_source: false,
            answer,
        })
        .collect();
    // Each by itself, and all in one document.
    let alone = artifacts.chunks(1);
    for of in alone.chain([&artifacts[..]]) {
        let bill = cyclonedx::bill(of);
        check_16(&bill, of[0].name);
        assert_eq!(invalid(&cyclonedx, &bill), [""; 0], "{}", of[0].name);
        assert_eq!(invalid(&sarif, &sarif::log(of)), [""; 0], "{}", of[0].name);
        let components = bill["components"].as_array().unwrap().iter();
        let covers = |part: &Value| {
            let properties = part["properties"].as_array().unwrap().iter();
            properties
                .filter(|one| one["name"] == "oyzu-cbom:covers")
                .count()
        };
        for part in components.clone().take(of.len()) {
            assert!(covers(part) > 10, "{}", part["name"]);
        }
        let references: Vec<_> = components.map(|part| text(&part["bom-ref"])).collect();
        let unique: BTreeSet<_> = references.iter().collect();
        assert_eq!(unique.len(), references.len(), "{}", of[0].name);
    }
    for joined in &CORPUS.joined {
        let (source, built) = join(joined);
        let artifacts = [
            (&joined.source, &source, true),
            (&joined.artifact, &built, false),
        ];
        let artifacts = artifacts.map(|(name, answer, is_source)| Artifact {
            name,
            sha256: None,
            is_source,
            answer,
        });
        let bill = cyclonedx::bill(&artifacts);
        check_16(&bill, &joined.stack);
        assert_eq!(invalid(&cyclonedx, &bill), [""; 0], "{}", joined.stack);
        assert_eq!(invalid(&sarif, &sarif::log(&artifacts)), [""; 0]);
        // What doesn't ship is marked in CycloneDX's own words too.
        let excluded = |component: &&Value| component["scope"] == "excluded";
        let components = bill["components"].as_array().unwrap();
        let has_excluded = components.iter().any(|component| excluded(&component));
        assert_eq!(
            has_excluded,
            joined.tells_what_is_missing(),
            "{}",
            joined.stack
        );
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
         table at the top shows some of it, and for source, that a program was planted\n\
         both as written and as built. Python, Perl and Lua ship as they are written, so\n\
         one planted program shows both. What isn't there yet is reported as not read. How\n\
         source is joined to what ships is in [docs/source.md](docs/source.md).\n",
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
            let is_read = |of: &str| {
                CORPUS.cases.iter().any(|case| {
                    case.stack == of && case.coverage != "not-covered" && !case.planted.is_empty()
                })
            };
            let of = planned.artifact.as_deref();
            started.extend(of);
            let artifact = match (of.is_some_and(is_read), &*planned.forms) {
                (_, "-") => "–",
                (true, _) => "**Started**",
                (false, _) => "Not yet",
            };
            let is_joined = |of: Option<&str>| {
                CORPUS
                    .joined
                    .iter()
                    .any(|joined| Some(&*joined.stack) == of)
            };
            let source = match &planned.source {
                Source::Read(of) => {
                    started.insert(of);
                    is_read(of) || is_joined(Some(of))
                }
                Source::Meant(_) => is_joined(of),
            };
            let source = match (source, &planned.source) {
                (true, _) => "**Started**",
                (false, Source::Meant(false)) => "–",
                (false, _) => "Not yet",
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
        "\n\
         ## Where an answer can look cleaner than it is\n\
         \n\
         An answer says what wasn't read. These are the places that are known where it doesn't,\n\
         so a file is said to be read completely and has cryptography that isn't listed.\n\
         Numbers are those of the [issues](https://github.com/oyzuai/cbom/issues).\n\
         \n\
         - C and C++ source covers direct libcurl, cpr, Qt, cpp-httplib, POCO,\n\
         \x20 Boost SSL, cpprestsdk, libwebsockets, Mongoose and gRPC calls and explicit\n\
         \x20 TLS settings in libpq, MySQL and hiredis. This includes QSslSocket pointers\n\
         \x20 assigned with `new` and used in the same function, and POCO HTTPS sessions\n\
         \x20 constructed with `std::make_unique` or `std::make_shared`.\n\
         \x20 A direct `connectToHostEncrypted` call counts as TLS when the visible local\n\
         \x20 object or pointer is a `QNetworkAccessManager` and its header is included.\n\
         \x20 The reader follows up to 32 client receivers at once. It can miss calls\n\
         \x20 through members, aliases or complex declarations.\n\
         \x20 A literal header macro and simple one-URL cpr or Mongoose forwarding macros\n\
         \x20 are followed in the same file, up to 32 unconditional definitions at once.\n\
         \x20 Other indirect includes, wrappers and\n\
         \x20 settings passed across files can still be missed (#40). Rust clients include\n\
         \x20 `reqwest`, `ureq`, `isahc`, `surf`, `attohttpc`, `minreq`, `awc`, Hyper HTTPS\n\
         \x20 connectors, Tonic, Tokio Tungstenite, SQLx, Lettre, Redis and rumqttc.\n\
         - In C, C++ and Rust, the check of certificates can be left out with OpenSSL, wolfSSL,\n\
         \x20 mbedTLS, Boost, Qt, cpr, cpp-httplib and rustls, and that is told where it is written\n\
         \x20 (#46). A client with OpenSSL that never asks for the check has none either, and that\n\
         \x20 isn't told. Nor is it if a file gives a variable or member the function of Boost that\n\
         \x20 compares names, and another file gives it something else.\n\
         - That the check is off isn't told in Java source if the code of the check is in a\n\
         \x20 variable or in another method (#111).\n\
         - nginx and Apache don't check the certificate of a server behind them unless they are\n\
         \x20 told to. That is only listed where `proxy_ssl_verify off`, or `SSLProxyVerify` with\n\
         \x20 `none` or `optional_no_ca`, is written (#46).\n\
         - In C and C++ source, a call can still look like a declaration when a macro\n\
         \x20 supplies the braces. A visible return or a simple local initializer after\n\
         \x20 an uppercase opening macro can reveal the ambiguity (#83).\n\
         \n\
         ## Known limits\n\
         \n\
         These go beyond single artifacts, and the answer doesn't name them each time.\n\n\
         - Android cleartext policy and debug overrides are outside the public-key pin report.\n\
         - `validate` checks regular CycloneDX 1.6 and 1.7 JSON files offline. The\n\
         \x20 reader stops above 32 MiB, 500,000 JSON structural tokens, 32 levels of\n\
         \x20 nesting or 128 bytes per field name. Depth-weighted work is bounded and\n\
         \x20 at most 100 errors and a truncation notice are printed. See [validation](docs/output.md).\n\
         - Plain scan JSON pages list coverage, unread reasons and recorded places.\n\
         \x20 Each page is at most 16 KiB. Fields longer than 384 bytes are shortened\n\
         \x20 and marked. Use CycloneDX for full details.\n\
         - CSV lists recorded places and unread parts up to 64 MiB. Markdown counts\n\
         \x20 rows omitted beyond 64 KiB. CycloneDX 1.6 stores unsupported 1.7 fields\n\
         \x20 in properties. See [the output formats](docs/output.md).\n\
         - Offline merge joins libraries by exact package URL or digest. Names alone\n\
         \x20 do not identify a component. Signed input, conflicting identities and inputs\n\
         \x20 over the [document limits](docs/output.md#joining-inventories) are rejected.\n\
         - Wi-Fi inventory covers explicit ciphers and authentication in\n\
         \x20 `wpa_supplicant.conf`, `hostapd.conf`, NetworkManager `.nmconnection` files,\n\
         \x20 iwd `.psk` and `.8021x` files and Windows WLAN profile XML. Protocol versions,\n\
         \x20 management frame protection and a passphrase alone do not select a cipher.\n\
         \x20 802.1X is recorded as TLS without identifying the negotiated EAP method.\n\
         \x20 This includes hostapd and wpa_supplicant FT-EAP-SHA384 and WPA-EAP-SUITE-B.\n\
         \x20 Their explicit SAE-EXT-KEY and FT-SAE-EXT-KEY settings identify SAE.\n\
         \x20 Only recognized security sections count in NetworkManager and iwd files.\n\
         \x20 Split XML values are unread. Defaults and credentials are outside scope.\n\
         - In source projects, exact versions in npm, Yarn, pnpm, Cargo, Poetry, uv, Pipenv,\n\
         \x20\x20Bundler, Composer, NuGet, Gradle and Hex lock files, pinned requirements and Maven\n\
         \x20\x20dependencies identify known cryptography libraries. Go sums must match go.mod.\n\
         \x20\x20Direct lock file inputs and pip pins with hash options retain line numbers.\n\
         \x20\x20Calls can identify phpseclib constructors, BouncyCastle.Cryptography types\n\
         \x20\x20in C# and Visual Basic, and the separate Hex bcrypt and bcrypt_elixir modules.\n\
         \x20\x20A lock record alone names a library without proving a call. Aliases, calculated\n\
         \x20\x20versions and alternate layouts may be missed.\n\
         - Elixir and Erlang source uses the BEAM call tables for literal calls and TLS\n\
         \x20 options. Simple aliases, imports, pipes, module attributes and Erlang defines\n\
         \x20 are followed. Generated code, computed arguments and other macros can be missed.\n\
         - F# .fs and .fsx source reports direct .NET HashData and Create calls\n\
         \x20 on one line with a full namespace or a top-level open. Aliases, wrappers,\n\
         \x20 conditional code and inferred types remain unresolved.\n\
         - Solidity source lists direct keccak256, sha256 and ripemd160 calls. A possible\n\
         \x20 shadow hides that name for the file. Imports, inheritance, assembly and\n\
         \x20 indirect calls are not resolved. Contract bytecode is not read as source.\n\
         - Zig 0.17.1 direct std.crypto names, local const aliases, selected imported C calls and\n\
         \x20 literal addresses of std.http.Client are read. Computed selectors and calls through\n\
         \x20 wrappers may be missed. Optimized builds can lose their function names.\n\
         - Groovy's `md5`, `sha256` and `digest` extensions are followed on known text or byte\n\
         \x20 arrays. An unknown receiver or an argument chosen at run time can leave the call open.\n\
         - Groovy 2.5 and 3 legacy call-site arrays are reported when they name a recognizable\n\
         \x20 call. The indices into those arrays are not followed. Ordinary dynamic method\n\
         \x20 names need a relevant argument or a class reference when the receiver is unknown.\n\
         - Scala's `Source.fromURL` and process operators, and Clojure's `slurp` and\n\
         \x20 `clojure.java.shell/sh`, are not read as address or command uses yet. Known\n\
         \x20 cryptographic names in Scala structural method lookups are reported as open.\n\
         - WireGuard configuration with both `[Interface]` and `[Peer]` identifies\n\
         \x20 the fixed X25519, ChaCha20-Poly1305 and BLAKE2s suite\n\
         \x20 ([WireGuard protocol](https://www.wireguard.com/protocol/)).\n\
         - [OpenVPN 2.6](https://openvpn.net/community-docs/community-articles/openvpn-2-6-manual.html)\n\
         \x20 profiles (`.ovpn`, OpenVPN `.conf` and distinctive options in plain\n\
         \x20 `.conf`) report cipher, data-ciphers, data-ciphers-fallback, auth,\n\
         \x20 tls-version-min, tls-cipher, tls-ciphersuites, dh and ecdh-curve.\n\
         \x20 List positions start at 1, including the 2.4 name `ncp-ciphers`.\n\
         \x20 Optional entries are candidates. No negotiation or defaults are inferred.\n\
         \x20 Embedded certificates and keys use the existing material reader.\n\
         - Fedora and RHEL system crypto policies identify DEFAULT, LEGACY, FUTURE,\n\
         \x20 FIPS and known modules such as DEFAULT:SHA1 in `/etc/crypto-policies/config`.\n\
         \x20 Only explicit back-end lists supply algorithms. OpenSSL, GnuTLS, NSS,\n\
         \x20 OpenSSH, Kerberos, BIND and Java settings retain their policy context.\n\
         \x20 NSS lists retain known PKCS#12 and S/MIME scopes, TLS minima of 1.0,\n\
         \x20 1.2 or 1.3 and DTLS minima of 1.0 or 1.2. Other bounds remain unresolved.\n\
         \x20 Matching packaged profiles in `/usr/share/crypto-policies` are labelled\n\
         \x20 as templates with unknown activation when the corresponding generated\n\
         \x20 file is unavailable. Libreswan, custom modules and unresolved selectors\n\
         \x20 remain outside this inventory. Java and BIND exclusions appear in notes\n\
         \x20 only.\n\
         \x20 Policy names imply no release defaults.\n\
         - [MIT Kerberos 1.21](https://web.mit.edu/kerberos/krb5-1.21/doc/admin/conf_files/krb5_conf.html)\n\
         \x20 settings in `krb5.conf` and `kdc.conf` cover explicit AES, RC4 and\n\
         \x20 triple-DES encryption types in default ticket, permitted and supported\n\
         \x20 lists. Salt types and MAC truncation are outside this inventory.\n\
         \x20 Enabling `allow_weak_crypto` permits choices without selecting any,\n\
         \x20 so the report explains this limit. Includes are not followed.\n\
         - Files packed inside a program, such as Go's `embed` or assemblies in the\n\
         \x20 resources of a .NET assembly, are not opened. A zip in one is reported.\n\
         - [Cloud TLS policy tables](knowledge/cloud-tls.txt) list provider capabilities\n\
         \x20 on the date shown with each policy. Azure Front Door custom domains in Bicep\n\
         \x20 support the TLS12_2022 and TLS12_2023 cipherSuiteSetType names. Customized\n\
         \x20 and unlisted sets stay unresolved. AWS Application Load Balancer lists groups per policy.\n\
         \x20 CloudFront lists groups for the service only. API Gateway TLS_1_0 and TLS_1_2 use\n\
         \x20 explicit endpoint types in Terraform and CloudFormation. API Gateway and Azure Application Gateway and\n\
         \x20 Front Door policies lack group lists. Google Cloud profiles are recognized\n\
         \x20 on Terraform SSL policies. Minimum versions and optional key exchanges\n\
         \x20 can further restrict what a profile offers. No negotiated suite is inferred.\n\
         - External ext4 attribute blocks must occupy one block. With metadata_csum\n\
         \x20 their CRC-32C must match. Values in separate inodes require a live inode\n\
         \x20 and matching value and entry hashes even without metadata_csum.\n\
         - Tar PAX attributes on files, links and directories use the same readers as\n\
         \x20 file system attributes. SCHILY values are raw and LIBARCHIVE values are\n\
         \x20 base64. Matching consecutive LIBARCHIVE and SCHILY records in one header\n\
         \x20 count once. Standalone SCHILY names decode only GNU tar’s %25 and %3D.\n\
         - Lzip members can change dictionaries within one compressed archive. The\n\
         \x20 reader reserves the first dictionary plus overhead, or up to 65 MiB\n\
         \x20 within half the available memory, whichever is larger. A larger later\n\
         \x20 member starts a separate stream and can interrupt a split file.\n\
         - A tar that ends exactly between two of its files looks like a whole one,\n\
         \x20 since some programs write them without an end.\n\
         - Libraries that a program loads when it runs, and that are not in the\n\
         \x20 artifact, are not looked for.\n\
         - JavaScript is followed inside each file. A name that one file hands to\n\
         \x20 another is reported as chosen when the program runs.\n\
         - An address without its beginning, such as `/a` in the script of a page, is not\n\
         \x20 reported. It goes to where the page came from.\n\
         - Connections go by lists of libraries and programs. One that isn't in them is\n\
         \x20 only reported if it is given an address with `https:` in a usual way. What\n\
         \x20 package managers and other programs connect to by themselves is not told.\n\
         - Rust source recognizes pqcrypto kem and sign re-exports for Kyber and\n\
         \x20 Dilithium (0.16.1), ML-KEM, ML-DSA and simple SPHINCS+ variants (0.18.1).\n\
         \x20 Legacy labels stay distinct. Unknown parameter modules and wildcard\n\
         \x20 imports from kem, sign and parameter modules leave a partial result.\n\
         - C and C++ and linked programs recognize 55 wolfSSL LMS enum labels or\n\
         \x20 values. Unlisted values and multi-argument LMS calls in objects stay\n\
         \x20 unresolved. See [native selectors](docs/native-parameters.md).\n\
         - Julia source reports direct one-shot SHA calls after a module or explicit\n\
         \x20 function import. Unknown syntax stops the scan. Macros, aliases, contexts\n\
         \x20 and calls across files remain unresolved.\n\
         - Python 3.9+ [hashlib](https://docs.python.org/3.9/library/hashlib.html) constructors\n\
         \x20 and `hashlib.new` keep the author’s literal `usedforsecurity=False` declaration\n\
         \x20 at each call, including a known `**` dictionary or a direct call to the built-in\n\
         \x20 dict with keyword arguments. Unknown mappings report partial coverage.\n\
         \x20 Variables used as flags and runtime choices give no declaration.\n\
         - That the check of certificates is off is told in Go, Java, C#, Python, JavaScript,\n\
         \x20 PHP, Ruby, Perl, Lua, C, C++, Rust, shell scripts and the settings that YAML,\n\
         \x20 Dockerfiles and the like have. A library that leaves the check out by itself isn't told, nor what a\n\
         \x20 Python function hands on with `**options`.\n\
         - How an app in Swift checks servers is told from its Swift files. What C, C++ or\n\
         \x20 Objective-C in the same checkout sets for that is not read yet.\n\
         - PHP's functions for files, such as `file_get_contents`, also open addresses. One\n\
         \x20 that isn't known is only reported if its name is that of an address.\n\
         - JavaScript that a page or program puts into a `Blob` to run it as a worker is\n\
         \x20 not read.\n\
         - C and C++ calls to `wc_LmsKey_SetParameters` with three literal choices\n\
         \x20 are matched to 35 wolfSSL names. Other triples and compiled calls to\n\
         \x20 this selector retain a runtime-choice notice.\n\
         - An algorithm that a program has its own code for, instead of asking a known\n\
         \x20 library for it, is recognised only in native code, by the names of its\n\
         \x20 functions or by its fixed tables. RC4 and X25519 have none.\n\
         - Code sections can supply nearby fixed numbers through A32 MOVW and MOVT,\n\
         \x20 MIPS32 LUI and ORI or ADDIU, PowerPC32 LIS and ORI or ADDIS and ADDI,\n\
         \x20 and RISC-V LUI and ADDI or RV64 ADDIW. The second part must be within\n\
         \x20 eight instructions. Only known independent writes, compressed stores\n\
         \x20 and the MIPS return delay slot are followed. Thumb and arbitrary\n\
         \x20 register flows are not read.\n\
         \x20 Shared stream constants alone cannot distinguish ChaCha20 from Salsa20.\n\
         - Of WebAssembly only names, fixed numbers and tables are told, and always that\n\
         \x20 there can be more. A module in a script is found in base64, hex, a list of\n\
         \x20 numbers or the bytes themselves, also compressed as zlib or gzip. One that was\n\
         \x20 packed in another way is only told by the code that runs it.\n\
         - Native symbol names share a 128 MiB allowance for retained entries in each\n\
         \x20 object. A Windows import can be kept both as a call and in the library index.\n\
         \x20 A report that exceeds this allowance names the program as incompletely read.\n\
         - The arguments of a call in native code are told on x86-64 and 64-bit ARM, and\n\
         \x20 only where they are put in place right before the call.\n\
         - A name that Java code puts into a field by reflection, by the field's name,\n\
         \x20 is not seen.\n\
         - A Java method that is looked up by its name is reported if it can be one that\n\
         \x20 gives an algorithm. That is said for each file, and not which algorithm it is.\n\
         - Java reports calls even when no path from an entry point is known.\n\
         \x20 The [reachability experiment](docs/reachability.md) runs in tests only.\n\
         - Java and Kotlin source report unexplained uses of known libraries. For\n\
         \x20 unlisted libraries they look for whole words such as `crypto` or `jwt`\n\
         \x20 in imports and resolved type names. Unlisted names without a word on\n\
         \x20 that list can go unreported.\n\
         - Source and assemblies share a table of third-party .NET APIs. Calls of a\n\
         \x20 known library whose cryptography isn't known are reported. C# also reports\n\
         \x20 unresolved external names with a word such as `Crypto` or `Jwt`. A name\n\
         \x20 without a word on that list can go unreported.\n\
         - C# source is read as a current .NET builds it, with every other choice of an\n\
         \x20 `#if` that is whole by itself. A choice that isn't is reported.\n\
         - A list of shortened names is believed if it has the number that the Android app\n\
         \x20 says, or its classes with their methods. One that was changed by hand, or an app\n\
         \x20 that moved a library below a name of its own, can hide the library.\n\
         - Android code in the assets of an app, which the app may load by itself, is\n\
         \x20 taken for a part of the app.\n\
         - [Upstream post-quantum releases](knowledge/pq-releases.json) report documented\n\
         \x20 capabilities for exact reviewed versions of OpenSSL and AWS-LC native banners,\n\
         \x20 rustls crates and Java bcprov-jdk18on or bcprov-jdk15to18 packages. Other\n\
         \x20 table entries are reference data for review. Build options,\n\
         \x20 provider selection and distribution backports may change availability. A missing\n\
         \x20 row or empty field means unknown. Availability alone never creates a finding.\n\
         - Offline Windows SYSTEM and SOFTWARE hives are partial. Only the selected\n\
         \x20 control set, SCHANNEL protocol and cipher switches, FIPS policy and .NET\n\
         \x20 SchUseStrongCrypto are considered. No transaction log is replayed. Policy\n\
         \x20 switches alone cannot identify which algorithm an application will choose.\n\
         - A name that others give to a public method of a Java or Python library is not\n\
         \x20 known, and only the names that are given inside the artifact are listed.\n\
         - Clojure 1.12 source and source-only jars follow direct Java calls,\n\
         \x20 imports and literal names. Only executable forms in project.clj and\n\
         \x20 literal alias eval options in deps.edn are considered. Macros, Vars,\n\
         \x20 reader tags and unresolved receivers can leave the answer partial.\n\
         - Scala 2.13 and 3 source and sbt scripts follow direct Java factories,\n\
         \x20 named constructors, simple val bindings and one known substitution.\n\
         \x20 Unresolved interpolations, macros, implicit calls and structural dispatch\n\
         \x20 can leave choices open. No build definition is executed.\n\
         - Groovy source, build.gradle and Jenkinsfile follow direct Java factories,\n\
         \x20 named constructors and selected string, URL and TLS operations. Dynamic\n\
         \x20 calls, slashy strings and unresolved interpolations can leave a choice open.\n\
         \x20 Gradle and Jenkins plugins are not executed.\n\
         - Java that opens an address is known by a list of what does that in Java\n\
         \x20 itself and in well known libraries. A library that isn't in it can connect\n\
         \x20 with TLS without being listed.\n\
         - Python follows digest choices across calls, including text values of Enum and\n\
         \x20 StrEnum members and plain data classes with up to 64 required fields annotated\n\
         \x20 str, bytes, bool or int. Generated constructors with defaults or inheritance,\n\
         \x20 argument unpacking and dynamically selected members can leave the choice open.\n\
         - A compiled Python file that was made by the date of its source is taken for that\n\
         \x20 source when the source is there and as long as the compiled file says.\n\
         - Linux ELF reports distinguish a filled AF_ALG socket address from a socket call\n\
         \x20 with separate algorithm strings. On x86-64 an ELF .ko module can also name\n\
         \x20 an algorithm through a read-only literal loaded immediately before a direct\n\
         \x20 crypto_alloc_* call or tail jump. Other module call sequences and architectures\n\
         \x20 leave the choice unread.\n\
         - The source of C is read as C99 or later, where `//` starts a comment.\n\
         - The source of C and C++ is read without the headers of others and without\n\
         \x20 knowing how it is built: both sides of an `#ifdef` count, and a constant or\n\
         \x20 macro is followed only within its own file. A call outside of any function\n\
         \x20 counts if nothing in front of it looks like a type.\n\
         - Code that is only made during a build, by a macro or a build script, is not\n\
         \x20 in the source. It is found in what was built.\n\
         - A program put behind the end of a picture is taken for a part of the picture.\n\
         - Portable PDBs can identify a .NET call by file name and line when\n\
         \x20 the build identifiers match. The reader stops at 8 MiB per symbol stream\n\
         \x20 and 131072 sequence points. Hidden instructions keep method locations.\n\
         \x20 A damaged or oversized embedded payload leaves the method location\n\
         \x20 and a reason that the symbols could not be read.\n\
         \x20 Embedded symbols take priority. Separate PDBs in the same artifact and\n\
         \x20 explicit .pdb or .snupkg inputs use the CodeView identifier and stamp.\n\
         \x20 Repeated identifiers are ignored. At most 256 tables and 16 MiB of line\n\
         \x20 data are retained per collection. Windows PDBs are reported\n\
         \x20 as unread. The reader never opens a path from the debug directory.\n\
         - The small program that starts a .NET one is known by what it says of itself.\n\
         \x20 Whether its own native code was changed is not looked at.\n\
         - The sums in dmg images and packages are not checked, so a change there\n\
         \x20 is not noticed. What is in them is read as it is.\n\
         - A disk image that changes while it is read is told by its size and its times. On\n\
         \x20 a file system that only keeps whole seconds, two changes in one second are one.\n\
         - What was deleted from a file system, such as in blocks that no file has, is not\n\
         \x20 looked at. Nor is what APFS keeps of older states of the disk, and of which\n\
         \x20 blocks are free. What stands behind the end of a file in its last block is\n\
         \x20 looked at in the file systems of macOS only.\n\
         - Release signing metadata covers Sigstore bundles, cosign signatures and\n\
         \x20 OCI descriptors, including explicit digest names, certificates and log\n\
         \x20 entries. A detached base64 signature alone identifies no algorithm.\n\
         \x20 Shell and CI steps include cosign, GPG, SignTool, codesign, jarsigner,\n\
         \x20 minisign, OpenSSL dgst and GitHub attestation actions. GitLab script\n\
         \x20 commands are read independently of Sigstore identity tokens.\n\
         \x20 GPG also recognizes initial -ab, -as and -abs in any letter order.\n\
         \x20 These findings do not verify a signature, certificate or log inclusion.\n\
         - What stands between the files that .NET, Bun, Deno or Node pack into a program\n\
         \x20 and the names that an old Windows program keeps for debugging are not files,\n\
         \x20 and nothing says that they were not read.\n\
         - OpenPGP public keys and subkeys, signatures and declared message ciphers are read\n\
         \x20 in bounded RFC 4880 and RFC 9580 packets, including armor and OpenPGP keybox records.\n\
         \x20 Public identities use the same public fields as DER and SSH. User IDs are omitted.\n\
         \x20 The packet reader stops after 8,192 steps, four nested compression levels or 4 MiB\n\
         \x20 of expanded data. Private packets, encrypted contents and literal payloads remain\n\
         \x20 unread. Age v1 reports known recipient types only. No signature is verified.\n\
         - For a Windows program or an msi, the certificates and algorithms of a signature\n\
         \x20 are listed. Whether the signature is right is not looked at,\n\
         \x20 so what has the size of a key, a signature or a sum in the place of one is taken\n\
         \x20 for it. That is 256 bytes with RSA of 2,048 bits and up to 1,024 with 8,192, and\n\
         \x20 a small private key fits in once it is packed. Nor is anything found that was\n\
         \x20 cut into pieces of up to 21 bytes, or written as a text of its own kind.\n\
         - Package checksum inventory covers Debian md5sums, RPM header, payload and file\n\
         \x20 digests, Arch .MTREE and Alpine PAX checksums, plus Linux IMA and EVM attributes.\n\
         \x20 IMA type 4 requires a matching digest length. Truncated Tiger and Whirlpool\n\
         \x20 variants retain their lengths. Streebog is listed as GOST R 34.11-2012-256 or\n\
         \x20 GOST R 34.11-2012-512. The reader does not verify checksums or establish trust.\n\
         - Times, sums, numbers and names that a file system, an image or a compressed file\n\
         \x20 has of its parts are not files, and nothing says that they weren't read. None\n\
         \x20 is longer than 32 bytes but for the names. A disk with many files has many of\n\
         \x20 them, though. See the disk metadata rule in `docs/design.md`.\n\
         - A Rust crate with a familiar name can be mistaken for a dependency when neither\n\
         \x20 a workspace path nor a package list identifies it. When a member shares a\n\
         \x20 name with a vendored or versioned dependency, a relative DWARF path at\n\
         \x20 the caller entry can identify a local call. Missing lines leave ownership uncertain.\n\
         - Clear metadata can identify LUKS 1 and 2 AES volumes, traditional and WinZip AES ZIP,\n\
         \x20 7z AES, PDF Standard encryption, Office Standard and Agile, and KeePass KDBX 3 and 4.\n\
         \x20 The contents remain unread. PDF support requires a direct reference in the final\n\
         \x20 trailer or cross-reference stream to an ordinary encryption dictionary. LUKS 2 reads\n\
         \x20 the primary header only, up to 1 MiB with up to 64 KiB of JSON. Office and KeePass\n\
         \x20 metadata are limited to 1 MiB. SQLCipher settings come from explicit SQL pragmas,\n\
         \x20 never from guessing which database a file might be.\n\
         - Authenticode inventory covers file digests, signers, nested signatures,\n\
         \x20 countersigners and RFC 3161 message imprints and signers. It follows up to\n\
         \x20 four levels and 32 nested values. Neither trust nor signing times are verified.\n\
         - Archives are opened down to 8 levels. What is further down is named as not read.\n\
         - MSI tables with unexpected numeric fields, including nulls in required\n\
         \x20 integer columns, are scanned as files. Custom ranges are not inferred.\n\
         - Cabinet CFDATA checksums cover stored block data and reserved bytes.\n\
         \x20 Zero means no checksum. A mismatch leaves readable files in the report.\n\
         - Damaged 7z folders leave independent folders readable. CRC checks cover\n\
         \x20 completed decoded files and folders with listed sums. Packed stream and\n\
         \x20 archive header CRCs are not checked.\n\
         - Oversized nested 7z archives share two rewinds per solid folder. Two files\n\
         \x20 can each rewind once or one can rewind twice. Earlier files count again on\n\
         \x20 each rewind. Further oversized archives may be skipped.\n",
    );
    out
}

/// An image names each layer by its digest, which is not made here.
#[test]
fn a_layer_has_the_digest_that_its_image_names_it_by() {
    let answer = scan("image.tar.zst", false);
    let containers = answer["containers"].as_array().unwrap();
    let mut layers = 0;
    for container in containers {
        let name = text(&container["path"]).split_once("blobs/sha256/");
        if let Some((_, name)) = name.filter(|(_, name)| !name.contains("!/")) {
            assert_eq!(container["sha256"], name);
            assert!(container["unpacked_sha256"].is_string());
            layers += 1;
        }
    }
    assert_eq!(layers, 2);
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

/// Of two with the same name, the last would take the place of the first.
#[test]
fn no_two_lists_have_one_name() {
    let text = fs::read_to_string(folder().join("corpus/cases.json")).unwrap();
    let lists = text.lines().filter_map(|line| line.strip_prefix("    \""));
    let names = lists.filter_map(|line| line.split_once("\": ["));
    let mut seen = BTreeSet::new();
    for (name, _) in names {
        assert!(seen.insert(name), "{name} is there twice");
    }
    assert!(!seen.is_empty());
}

#[test]
fn chrome_p256_roles_follow_issuer_keys() {
    let answer = scan("chrome-p256", false);
    let properties = |serial: &str, expected: &[&str]| {
        let artifact = Artifact {
            name: "chrome-p256",
            sha256: None,
            is_source: false,
            answer: &answer,
        };
        let bill = cyclonedx::bill(&[artifact]);
        let cert = bill["components"]
            .as_array()
            .unwrap()
            .iter()
            .find(|component| {
                component["cryptoProperties"]["certificateProperties"]["serialNumber"] == serial
            })
            .unwrap();
        let roles: BTreeSet<_> = cert["properties"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|property| property["name"] == "oyzu-cbom:chrome-p256-plan")
            .map(|property| text(&property["value"]))
            .collect();
        assert_eq!(roles, expected.iter().copied().collect(), "serial {serial}");
        if !expected.is_empty() {
            assert!(
                cert["properties"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(
                        |property| property["name"] == "oyzu-cbom:chrome-p256-plan-date"
                            && property["value"] == "2027-03-15"
                    ),
                "serial {serial}"
            );
            assert_eq!(
                cert["externalReferences"][0]["url"],
                "https://blog.google/security/keeping-https-connections-safe-in-chrome/"
            );
        }
    };
    properties("0100", &["authority"]);
    properties("0101", &[]);
    properties("0103", &["authority"]);
    properties("0104", &["issued-by-authority", "server-key"]);
    properties("0105", &["may-be-issued-by-authority"]);
    properties("0106", &[]);
    properties("0107", &[]);
    properties("0108", &[]);
    properties("0109", &["server-key"]);
}

#[test]
fn chrome_p256_notes_group_a_bundle_and_qualify_an_unseen_issuer() {
    let one = |files: &[&str]| {
        let bytes: Vec<_> = files
            .iter()
            .flat_map(|file| {
                fs::read(folder().join("corpus/built/chrome-p256").join(file)).unwrap()
            })
            .collect();
        let name = "bundle.der";
        let answer = walk::bytes(
            &bytes,
            name,
            &mut [&mut Cryptography::new([])],
            Limits::default(),
        );
        sarif::log(&[Artifact {
            name,
            sha256: None,
            is_source: false,
            answer: &answer,
        }])
    };
    let sarif = one(&["root.der", "cross.der", "parent.der", "other.der"]);
    let notes: Vec<_> = sarif["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|result| result["ruleId"] == "chrome-p256-plan")
        .collect();
    assert_eq!(notes.len(), 1, "{sarif}");
    assert_eq!(notes[0]["level"], "note");
    assert_eq!(notes[0]["properties"]["authority"], 1);
    assert!(text(&notes[0]["message"]["text"]).contains("March 15, 2027"));
    let sarif = one(&["alternate.der", "root.der"]);
    let note = sarif["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .find(|result| result["ruleId"] == "chrome-p256-plan")
        .unwrap();
    assert_eq!(note["properties"]["may-be-issued-by-authority"], 1);
    assert!(note["properties"]["issued-by-authority"].is_null());
    let sarif = one(&["clean.der", "parent.der"]);
    assert!(sarif["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .all(|result| result["ruleId"] != "chrome-p256-plan"));
}

#[test]
fn chrome_p256_accepts_an_empty_authority_key_identifier() {
    let artifact = include_bytes!("corpus/built/chrome-p256/empty-identifier.der");
    let oid = [6, 3, 0x55, 0x1d, 35];
    let mut identifiers = artifact.windows(9).filter(|at| at.starts_with(&oid));
    assert_eq!(
        identifiers.next(),
        Some(&[6, 3, 0x55, 0x1d, 35, 4, 2, 0x30, 0][..])
    );
    assert!(identifiers.next().is_none());
    let answer = scan("chrome-p256/empty-identifier.der", false);
    assert_eq!(answer["detectors"][0]["state"], "covered");
    let cert = findings(&answer)
        .iter()
        .find(|finding| finding["kind"] == "certificate")
        .unwrap();
    assert_eq!(cert["chrome_p256_plan"], json!(["server-key"]));
}

#[test]
fn chrome_p256_extension_coverage_requires_a_possible_role() {
    let answer = scan("chrome-p256/rsa-inventory.der", false);
    assert_eq!(answer["detectors"][0]["state"], "covered");
    let cert = findings(&answer)
        .iter()
        .find(|finding| finding["kind"] == "certificate")
        .unwrap();
    assert!(cert["chrome_p256_plan"].is_null());
}

#[test]
fn chrome_p256_sarif_describes_possible_server_certificates() {
    let name = "chrome-p256/self.der";
    let answer = scan(name, false);
    let log = sarif::log(&[Artifact {
        name,
        sha256: None,
        is_source: false,
        answer: &answer,
    }]);
    let results = log["runs"][0]["results"].as_array().unwrap();
    let note = results
        .iter()
        .find(|result| result["ruleId"] == "chrome-p256-plan")
        .unwrap();
    assert!(text(&note["message"]["text"])
        .contains("certificates that may be a server's and have P-256 keys"));
}

#[test]
fn chrome_p256_sarif_notes_follow_findings_at_the_result_limit() {
    let cert = json!({"findings": {"cryptography": [{
        "kind": "certificate", "name": "CA", "fingerprint": "cert",
        "chrome_p256_plan": ["authority"], "chrome_p256_ca_key": "key",
        "occurrences": [{"location": "first.der", "evidence": "certificate"}]
    }]}});
    let finding = json!({"kind": "protocol", "name": "TLS",
        "occurrences": [{"location": "second", "symbol": "connect",
                         "evidence": "own-call", "certificate_check": "off"}]});
    let ordinary = json!({"findings": {"cryptography": vec![finding; 25_000]}});
    let log = sarif::log(&[
        Artifact {
            name: "first.der",
            sha256: None,
            is_source: false,
            answer: &cert,
        },
        Artifact {
            name: "second",
            sha256: None,
            is_source: false,
            answer: &ordinary,
        },
    ]);
    let run = &log["runs"][0];
    let results = run["results"].as_array().unwrap();
    assert_eq!(results.len(), 25_000);
    assert_eq!(results[0]["ruleId"], "certificate/CA");
    assert!(results[1..]
        .iter()
        .all(|result| result["ruleId"] == "protocol/TLS"));
    let notifications = run["invocations"][0]["toolExecutionNotifications"]
        .as_array()
        .unwrap();
    assert_eq!(
        notifications.last().unwrap()["message"]["text"],
        "2 more places are not in this list, which is full."
    );
}

/// What the TLS of a script offers is up to the Node.js that is there with it.
#[test]
fn tls_of_a_script_goes_by_its_node() {
    let script = include_bytes!("../watch/probes/node/client.js");
    let answer = |version: Option<&str>, openssl: &str| {
        let version_name = version.unwrap_or("no-runtime");
        let folder = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("{}-node-{version_name}", std::process::id()));
        fs::create_dir_all(&folder).unwrap();
        fs::write(folder.join("client.js"), script).unwrap();
        if let Some(version) = version {
            // The start of a program for Linux, and what a Node.js has in it.
            let mut node = b"\x7fELF\x02\x01\x01\0\0\0\0\0\0\0\0\0\x02\0\x3e\0\x01\0\0\0".to_vec();
            node.resize(52, 0);
            node.extend(b"\x40\0\x38\0\0\0\x40\0\0\0\0\0");
            node.extend(b"https://nodejs.org/download/release/");
            node.extend(format!("\0{openssl} 1 Dec 2026\0").bytes());
            let address = "https://nodejs.org/download/release/v";
            node.extend(format!("{address}{version}/node-v{version}.tar.gz\0").bytes());
            fs::write(folder.join("node"), node).unwrap();
        }
        let mut detector = Cryptography::new([]);
        let answer = walk::artifact(&folder, "app", &mut [&mut detector], Limits::default());
        fs::remove_dir_all(folder).unwrap();
        let tls = findings(&answer).iter().find(|one| one["name"] == "TLS");
        let record = &answer["detectors"][0];
        let said = format!("{} {}", record["reason"], record["parts"]);
        (tls.unwrap()["groups"].to_string(), said)
    };
    let hybrid = "X25519MLKEM768";
    let (groups, said) = answer(None, "");
    assert_eq!(groups, "null");
    assert!(said.contains("which isn't in here"), "{said}");
    for (version, is_hybrid) in [
        ("22.19.0", false),
        ("22.20.0", true),
        ("23.11.1", false),
        ("24.4.1", false),
        ("24.5.0", true),
        ("26.15.1", true),
    ] {
        let (groups, said) = answer(Some(version), "OpenSSL 3.5.1");
        assert!(groups.contains("X25519"), "{version}: {groups} {said}");
        assert_eq!(groups.contains(hybrid), is_hybrid, "{version}: {groups}");
        assert!(!said.contains("isn't in here"), "{version}: {said}");
    }
    let (_, said) = answer(Some("26.999.0"), "OpenSSL 3.5.1");
    assert!(
        said.contains("is Node.js 26.999.0, and of that line only"),
        "{said}"
    );
    let (_, said) = answer(Some("20.20.2"), "OpenSSL 3.0.19");
    assert!(said.contains("is Node.js 20.20.2, and that line"), "{said}");
    let (_, said) = answer(Some("99.0.0"), "OpenSSL 3.5.1");
    assert!(said.contains("is Node.js 99.0.0, and only"), "{said}");
    let (groups, said) = answer(Some("17.9.1"), "OpenSSL 3.0.2");
    assert_eq!(groups, "null");
    assert!(
        said.contains("what Node.js 17.9.1 offers isn't known"),
        "{said}"
    );
    // Another library behind the same address doesn't offer the same.
    let other = "OpenSSL 1.1.1 (compatible; BoringSSL)";
    assert_eq!(answer(Some("24.5.0"), other).0, "null");
}
