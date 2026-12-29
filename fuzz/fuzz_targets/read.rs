//! Gives a stranger's file to the tool, and stops when the tool breaks a promise.
//! `FUZZ_TARGET` says which readers it is for, as `targets.json` lists them.
//! With `FUZZ_SEEDS` it writes what to begin with there, and does nothing else.
#![no_main]

mod seeds;

use libfuzzer_sys::fuzz_target;
use oyzu_cbom::{
    compare,
    crypto::Cryptography,
    cyclonedx::{self, Artifact},
    join,
    rules::Rules,
    sarif, text, walk,
};
use serde_json::Value;
use std::{
    hash::{DefaultHasher, Hash, Hasher},
    sync::LazyLock,
};

/// Far less than the tool allows itself, or a few files a minute would be read. A
/// reader that keeps to these keeps to larger ones too.
const LIMITS: walk::Limits = walk::Limits {
    file: 16 << 20,
    total: 64 << 20,
    held: 128 << 20,
    files: 2_000,
    depth: 6,
    work: 1 << 26,
};

/// Issues 59 and 112: some answers hold letters that act on a terminal. Until those
/// are closed this would find nothing else.
const IS_PRINTABLE: bool = false;

/// The standard library asks this for the order of its maps. Always giving it the same
/// makes one run like the other, so that what was found once is found again. The maps
/// of one run still differ from each other.
#[allow(unsafe_code)]
#[no_mangle]
extern "C" fn getrandom(buffer: *mut u8, length: usize, _flags: u32) -> isize {
    // SAFETY: as for the function of the system, the caller owns `length` bytes there.
    unsafe { buffer.write_bytes(0x5a, length) };
    length as isize
}

struct Target {
    rules: bool,
    comparison: bool,
    /// The name of a file, and whether it is of a checkout.
    names: Vec<(String, bool)>,
    /// The names for a checkout, where the target reads two files.
    pairs: Option<Vec<String>>,
    layers: bool,
}

static TARGET: LazyLock<Target> = LazyLock::new(|| {
    let target = seeds::target();
    let names = seeds::texts(&target["names"]);
    let source = seeds::texts(&target["source"]);
    let layers = target["name"] == "containers";
    let rules = target["name"] == "rules";
    if target["pairs"].is_array() {
        return Target {
            rules,
            comparison: false,
            names: names.into_iter().map(|name| (name, false)).collect(),
            pairs: Some(source),
            layers,
        };
    }
    let names = names.into_iter().map(|name| (name, false));
    let source = source.into_iter().map(|name| (name, true));
    Target {
        rules,
        comparison: target["name"] == "compare",
        names: names.chain(source).collect(),
        pairs: None,
        layers,
    }
});

struct Read<'a> {
    name: &'a str,
    is_source: bool,
    answer: Value,
}

fn read<'a>(bytes: &[u8], name: &'a str, is_source: bool, is_joined: bool) -> Read<'a> {
    let mut detector = match is_source {
        true => Cryptography::of_source([]),
        false => Cryptography::new([]),
    };
    if is_joined {
        detector = detector.naming_all();
    }
    // The tool catches what breaks a reader and goes on. The fuzzer stops at it before
    // that, since libfuzzer-sys ends the process as soon as anything panics.
    let answer = if TARGET.layers && !is_source {
        walk::bytes_layers(bytes, name, &mut detector, LIMITS)
    } else {
        walk::bytes(bytes, name, &mut [&mut detector], LIMITS)
    };
    let record = &answer["detectors"][0];
    let is_whole = record["parts"].as_array().is_none_or(Vec::is_empty);
    match record["state"].as_str() {
        Some("covered") => assert!(is_whole, "read completely, but some of it wasn't"),
        Some("partial") => assert!(!is_whole, "read in part, but it doesn't say what wasn't"),
        Some("not-covered") => {}
        state => panic!("a state that nobody knows: {state:?}"),
    }
    Read {
        name,
        is_source,
        answer,
    }
}

/// The documents and the terminal report, as a reader gets them.
fn documents(scanned: &[Read]) -> [String; 3] {
    let artifacts: Vec<_> = scanned
        .iter()
        .map(|one| Artifact {
            name: one.name,
            sha256: None,
            is_source: one.is_source,
            answer: &one.answer,
        })
        .collect();
    let [bill, log] = [cyclonedx::bill(&artifacts), sarif::log(&artifacts)].map(|out| {
        if IS_PRINTABLE {
            all_printable(&out);
        }
        out.to_string()
    });
    let report = text::report(&artifacts, false);
    assert!(report
        .bytes()
        .all(|byte| matches!(byte, b'\n' | b' '..=b'~')));
    assert!(report.lines().all(|line| line.len() <= 80));
    [bill, log, report]
}

fn all_printable(value: &Value) {
    match value {
        Value::String(text) => assert_eq!(*text, oyzu_cbom::printable(text)),
        Value::Array(values) => values.iter().for_each(all_printable),
        Value::Object(values) => values.values().for_each(all_printable),
        _ => {}
    }
}

/// The first byte chooses the name. For two files there is one more for the other's,
/// and three for the length of the checkout, which comes first.
fn answer(data: &[u8]) -> Option<[String; 3]> {
    let (first, rest) = data.split_first()?;
    if TARGET.rules {
        static BUILT_IN: LazyLock<Rules> =
            LazyLock::new(|| Rules::load(std::path::Path::new("broken-today")).unwrap());
        static DATED: LazyLock<Rules> = LazyLock::new(|| {
            Rules::load(std::path::Path::new("nist-ir-8547"))
                .unwrap()
                .as_of(Some("2036-01-01".parse().unwrap()))
        });
        let set = if first & 1 == 0 { &BUILT_IN } else { &DATED };
        let parsed = Rules::parse(rest).map_or_else(|error| error, |_| "rules read".to_owned());
        let checked = set.check_bytes(rest, false).map_or_else(
            |error| error,
            |report| serde_json::to_string(&report).unwrap(),
        );
        return Some([parsed, checked, String::new()]);
    }
    if TARGET.comparison {
        let _ = oyzu_cbom::validate::parse(rest);
        let result = compare::parse(rest).and_then(|bill| {
            let empty = serde_json::json!({"bomFormat":"CycloneDX", "specVersion":"1.7"});
            let _ = oyzu_cbom::merge::pair(rest, empty.to_string().as_bytes());
            let same = compare::compare(&bill, &bill)?;
            Ok([
                same.json().to_string(),
                compare::compare(&bill, &empty)?.json().to_string(),
                same.text(true),
            ])
        });
        return Some(result.unwrap_or_else(|error| [error, String::new(), String::new()]));
    }
    let (name, is_source) = &TARGET.names[usize::from(*first) % TARGET.names.len()];
    let Some(sources) = &TARGET.pairs else {
        return Some(documents(&[read(rest, name, *is_source, false)]));
    };
    let ([of_source, a, b, c], rest) = rest.split_first_chunk()?;
    let length = u32::from_le_bytes([*a, *b, *c, 0]) as usize;
    let (source, built) = rest.split_at(length.min(rest.len()));
    let of_source = &sources[usize::from(*of_source) % sources.len()];
    let mut source = read(source, of_source, true, true);
    let mut built = read(built, name, false, true);
    let mut artifacts = [(name.clone(), &mut built.answer)];
    join::join(&mut source.answer, &mut artifacts);
    Some(documents(&[source, built]))
}

fuzz_target!(
    init: {
        if let Some(folder) = std::env::var_os("FUZZ_SEEDS") {
            seeds::write(folder.as_ref());
            std::process::exit(0);
        }
    },
    |data: &[u8]| {
        let first = answer(data);
        // The same bytes have to give the same answer. Which ones are read twice is
        // up to the bytes, so that one that was found is found again.
        let mut hasher = DefaultHasher::new();
        data.hash(&mut hasher);
        if hasher.finish().is_multiple_of(8) {
            assert!(first == answer(data), "two answers for the same bytes");
        }
    }
);
