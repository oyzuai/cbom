//! Programs that Java code starts, as with `ProcessBuilder`. The words of a command
//! are taken in their order where it is put together, and each is followed like the
//! name of an algorithm is. The command is then read as in a script.

use super::program::{self, Place};
use crate::crypto::{
    settings::{Start, Words, OPEN},
    Occurrence,
};

/// More words are not told, and count as open.
pub(super) const MAX_WORDS: usize = 256;
/// How many commands one call can stand for.
pub(super) const MAX_COMMANDS: usize = 16;
/// How deep a list is followed into others.
pub(super) const MAX_DEEP: usize = 8;
/// Longer lines aren't put together.
const MAX_LENGTH: usize = 64 << 10;

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub(super) enum Part {
    Text(String),
    /// Any of these texts, or what is in any of these places, and whether it can be
    /// something else.
    Any(Vec<String>, Vec<Place>, bool),
}

pub(super) type Word = Vec<Part>;

#[derive(serde::Serialize, serde::Deserialize)]
pub(super) struct Command {
    pub words: Vec<Word>,
    /// It is written as one line, which Java splits.
    pub is_line: bool,
    /// There are no other words.
    pub is_all: bool,
    /// Its words can be others as well.
    pub is_changed: bool,
    /// The field that has the words, or the array of it that they are read from.
    pub from: Option<Place>,
    pub at: Occurrence,
}

impl Command {
    pub(super) fn remap(&mut self, names: &[program::Name]) {
        self.from = self.from.map(|place| place.remap(names));
        for part in self.words.iter_mut().flatten() {
            if let Part::Any(_, places, _) = part {
                for place in places {
                    *place = place.remap(names);
                }
            }
        }
    }
}

/// How a call takes the program that it starts.
#[derive(Clone, Copy, PartialEq)]
pub(super) enum Takes {
    /// A line, or an array of words.
    Line,
    /// A list or an array, or one word after the other.
    Words,
    /// A program, whose arguments are added later.
    Program,
}

/// The classes that start programs, but for those that every file knows.
pub(super) const STARTERS: &[&str] = &[COMMAND_LINE, EXECUTOR];
/// Of Commons Exec.
const COMMAND_LINE: &str = "org/apache/commons/exec/CommandLine";
const EXECUTOR: &str = "org/zeroturnaround/exec/ProcessExecutor";

pub(super) fn starts(owner: &str, name: &str) -> Option<Takes> {
    match (owner, name) {
        ("java/lang/Runtime", "exec")
        | ("org/codehaus/groovy/runtime/ProcessGroovyMethods", "execute")
        | (COMMAND_LINE, "parse")
        | (EXECUTOR, "commandSplit") => Some(Takes::Line),
        ("java/lang/ProcessBuilder" | EXECUTOR, "<init>" | "command") => Some(Takes::Words),
        (COMMAND_LINE, "<init>") => Some(Takes::Program),
        _ => None,
    }
}

/// Whether a call adds words to a command that has been made.
pub(super) fn is_more(name: &str) -> bool {
    matches!(name, "addArgument" | "addArguments")
}

/// What puts something into a list or takes something out of it, but for what adds to
/// its end.
pub(super) fn rewrites(name: &str) -> bool {
    matches!(
        name,
        "addFirst"
            | "clear"
            | "listIterator"
            | "remove"
            | "removeAll"
            | "removeFirst"
            | "removeIf"
            | "removeLast"
            | "replaceAll"
            | "retainAll"
            | "set"
            | "sort"
            | "subList"
    )
}

/// What says a list, and does nothing else with it, by its name alone.
pub(super) fn only_says(name: &str) -> bool {
    matches!(
        name,
        "append"
            | "config"
            | "debug"
            | "deepToString"
            | "error"
            | "fine"
            | "finer"
            | "finest"
            | "format"
            | "info"
            | "join"
            | "log"
            | "print"
            | "printf"
            | "println"
            | "requireNonNull"
            | "toString"
            | "trace"
            | "valueOf"
            | "warn"
            | "warning"
    )
}

/// What a call does with a list or an array.
#[derive(Clone, Copy, PartialEq)]
pub(super) enum Lists {
    /// It makes one of what it is given.
    Of,
    /// It gives back one with the same in it.
    Same,
    /// It makes one of a line.
    Split,
}

pub(super) fn lists(owner: &str, name: &str) -> Option<Lists> {
    match (owner, name) {
        ("java/util/List", "of")
        | ("java/util/Arrays", "asList")
        | ("java/util/Collections", "singletonList")
        | ("com/google/common/collect/ImmutableList", "of")
        | ("com/google/common/collect/Lists", "newArrayList")
        | ("kotlin/collections/CollectionsKt", "listOf" | "mutableListOf" | "arrayListOf") => {
            Some(Lists::Of)
        }
        ("java/util/List" | "com/google/common/collect/ImmutableList", "copyOf")
        | ("java/util/Collections", "unmodifiableList") => Some(Lists::Same),
        (owner, "toArray") if owner.starts_with("java/util/") => Some(Lists::Same),
        ("java/lang/String", "split") => Some(Lists::Split),
        _ => None,
    }
}

/// Whether the object itself is a list that others are added to.
pub(super) fn is_list(owner: &str) -> bool {
    matches!(owner, "java/util/ArrayList" | "java/util/LinkedList")
}

impl Command {
    /// Something that isn't known can add words to its end.
    pub(super) fn grows(&mut self) {
        self.words.push(vec![Part::Text(OPEN.to_string())]);
    }

    pub(super) fn size(&self) -> usize {
        let of = |part: &Part| match part {
            Part::Text(text) => text.len(),
            Part::Any(texts, places, _) => {
                texts.iter().map(|text| text.len() + 24).sum::<usize>()
                    + size_of_val(places.as_slice())
            }
        };
        let words = self.words.iter().map(|word| {
            size_of::<Word>()
                + word
                    .iter()
                    .map(|part| of(part) + size_of::<Part>())
                    .sum::<usize>()
        });
        size_of::<Self>() + self.at.location.len() + words.sum::<usize>()
    }

    /// Everything that it can be, once all of the program is known.
    pub(super) fn all(self, followed: &mut program::Followed) -> Vec<Start> {
        let mut is_all = self.is_all;
        let mut words = Vec::new();
        for word in &self.words {
            words.push(one(word, followed).unwrap_or_else(|| {
                is_all = false;
                vec![OPEN.to_string()]
            }));
        }
        if self.is_line {
            let mut lines = words.into_iter().next().unwrap_or_default();
            let is_told = |line: &String| !line.trim_start().starts_with(OPEN);
            // Not even the name of the program is known.
            let is_open = lines.is_empty() || !lines.iter().all(is_told);
            lines.retain(is_told);
            if !self.is_all {
                lines.iter_mut().for_each(|line| {
                    line.push(' ');
                    line.push(OPEN);
                });
            }
            let open = is_open.then(|| Start::Words(vec![OPEN.to_string()], false));
            return lines.into_iter().map(Start::Line).chain(open).collect();
        }
        if words.is_empty() {
            words.push(vec![OPEN.to_string()]);
        }
        let mut all = Words { all: words, is_all }.commands(MAX_COMMANDS);
        if self.is_changed {
            all.push(Start::Words(vec![OPEN.to_string()], false));
        }
        all
    }
}

/// Everything that a word can be. `None` if that is too much.
fn one(word: &Word, followed: &mut program::Followed) -> Option<Vec<String>> {
    let mut all = vec![String::new()];
    for part in word {
        let mut texts = Vec::new();
        match part {
            Part::Text(text) => texts.push(text.clone()),
            Part::Any(known, places, is_open) => {
                let mut is_open = *is_open;
                texts.extend(known.iter().cloned());
                for place in places {
                    let found = followed.texts(*place);
                    is_open |= found.open;
                    followed.spend(found.written.len())?;
                    let names = found.written.iter().map(|(name, _)| *name);
                    texts.extend(names.map(|name| followed.name(name).to_owned()));
                }
                texts.sort();
                texts.dedup();
                if is_open || texts.is_empty() {
                    texts.push(OPEN.to_string());
                }
            }
        }
        if all.len() * texts.len() > MAX_COMMANDS {
            texts = vec![OPEN.to_string()];
        }
        let mut next = Vec::with_capacity(all.len() * texts.len());
        for start in &all {
            for text in &texts {
                followed.spend(start.len() + text.len())?;
                if start.len() + text.len() > MAX_LENGTH {
                    return None;
                }
                next.push(format!("{start}{text}"));
            }
        }
        all = next;
    }
    Some(all)
}
