use oyzu_cbom::{
    crypto::Cryptography,
    walk::{self, Limits},
};
use serde_json::Value;
use std::collections::BTreeSet;

pub fn scan(bytes: &[u8], path: &str, is_source: bool) -> Value {
    let mut detector = if is_source {
        Cryptography::of_source([])
    } else {
        Cryptography::new([])
    };
    walk::bytes(bytes, path, &mut [&mut detector], Limits::default())
}

pub fn check(answer: &Value, names: &[&str], unavailable: &[&str]) {
    let found: BTreeSet<_> = answer["findings"]["cryptography"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| item["name"].as_str().unwrap())
        .collect();
    assert_eq!(found, names.iter().copied().collect(), "{answer}");
    let detector = &answer["detectors"][0];
    let state = if unavailable.is_empty() {
        "covered"
    } else {
        "partial"
    };
    assert_eq!(detector["state"], state, "{answer}");
    let parts = detector["parts"].to_string();
    for symbol in unavailable {
        assert!(parts.contains(symbol), "{symbol}: {answer}");
    }
    if !unavailable.is_empty() {
        assert!(parts.contains("what that does is not told"), "{answer}");
    }
}
