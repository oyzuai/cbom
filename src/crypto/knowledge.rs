//! Reads what is known about a library from the files in `knowledge/`.

use serde_json::Value;
use std::sync::LazyLock;

/// The newest release of each line that the watch checked, by library.
static CHECKED: LazyLock<Value> =
    LazyLock::new(|| parsed(include_str!("../../knowledge/checked.json")));

pub(super) fn parsed(text: &str) -> Value {
    serde_json::from_str(text).expect("the tests read it")
}

/// None for a library of which every release has something open.
pub(super) fn checked(library: &str) -> impl Iterator<Item = &'static str> {
    let known = CHECKED[library].as_array();
    known.into_iter().flatten().map(text)
}

pub(super) fn list(value: &'static Value) -> impl Iterator<Item = &'static Value> {
    value.as_array().expect("this is a list").iter()
}

pub(super) fn text(value: &'static Value) -> &'static str {
    value.as_str().expect("this is text")
}
