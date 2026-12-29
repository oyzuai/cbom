//! Every reader is fuzzed: each file of code that reads one is in the list of a target.

use serde_json::Value;
use std::{collections::BTreeSet, fs, path::Path};

#[test]
fn every_reader_is_in_a_target() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let targets = fs::read_to_string(root.join("fuzz/targets.json")).unwrap();
    let targets: Vec<Value> = serde_json::from_str(&targets).unwrap();
    let listed: BTreeSet<String> = targets
        .iter()
        .flat_map(|target| target["reads"].as_array().unwrap())
        .map(|name| name.as_str().unwrap().to_owned())
        .collect();

    // What only writes, puts the others together or starts them.
    const NO_READER: &[&str] = &[
        "lib",
        "main",
        "crypto",
        "cyclonedx",
        "sarif",
        "html",
        "table",
        "server/address",
        "server/hello",
        "server/hello_tests",
        "server/limits",
        "server/mod",
        "server/names",
        "server/reply_tests",
        "server/report",
        "server/run",
    ];
    let mut there = BTreeSet::new();
    for (folder, start) in [
        ("src", ""),
        ("src/unpack", "unpack/"),
        ("src/crypto", "crypto/"),
        ("src/server", "server/"),
    ] {
        for entry in fs::read_dir(root.join(folder)).unwrap() {
            let name = entry.unwrap().file_name().into_string().unwrap();
            if let Some(name) = name.strip_suffix(".rs") {
                there.insert(format!("{start}{name}"));
            }
        }
    }
    there.retain(|name| !NO_READER.contains(&name.as_str()));
    let missing: Vec<_> = there.difference(&listed).collect();
    let gone: Vec<_> = listed.difference(&there).collect();
    assert!(
        missing.is_empty() && gone.is_empty(),
        "no target of fuzz/targets.json has {missing:?}, and there is no {gone:?}"
    );
}
