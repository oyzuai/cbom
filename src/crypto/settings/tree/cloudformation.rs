//! What CloudFormation has of its own in YAML and JSON: functions that make a
//! value, `{"Fn::Sub": "..."}` or `!Sub ...`, and resources that say their kind.

use std::cell::Cell;

use super::{cut, Leaf, Level, Thing, Tree};
use crate::crypto::settings::meaning::{is_crypto, OPEN, OPEN_NAMED};

/// What lists are joined to, in letters: a long text between many short ones
/// is far more than the file.
const MAX_MADE: usize = 32 << 20;

/// It can bring in another file, so what is in it is looked at.
const TRANSFORM: &str = "Fn::Transform";

/// The name that a function has where it isn't written as `!Sub`.
pub(in crate::crypto::settings) fn function(tag: &str) -> Option<&'static str> {
    Some(match tag {
        "!Ref" => "Fn::Ref",
        "!Sub" => "Fn::Sub",
        "!Join" => "Fn::Join",
        "!Base64" => "Fn::Base64",
        "!Transform" => TRANSFORM,
        // What these give isn't in the text.
        "!Cidr" | "!FindInMap" | "!GetAZs" | "!GetAtt" | "!If" | "!ImportValue" | "!Length"
        | "!Select" | "!Split" | "!ToJsonString" | "!And" | "!Condition" | "!Equals" | "!Not"
        | "!Or" => "Fn::Other",
        // The same for other programs: GitLab, Home Assistant, CloudWatch.
        "!reference" | "!secret" | "!env_var" => "Fn::Other",
        _ => return None,
    })
}

#[derive(Clone, Copy)]
enum Node {
    Level(usize),
    Leaf(usize),
}

impl Tree {
    /// `documents` are the level of each, and where its settings begin.
    pub(in crate::crypto::settings) fn cloudformation(&mut self, documents: &[(usize, usize)]) {
        let templates = self.templates(documents);
        let is_function = |name: &str| name.starts_with("Fn::");
        if !templates.is_empty()
            || self.leaves.iter().any(|leaf| is_function(&leaf.name))
            || self.levels.iter().any(|level| is_function(&level.name))
        {
            self.fill(!templates.is_empty());
        }
        self.kinds(&templates);
    }

    /// The groups of resources in documents that are templates.
    fn templates(&self, documents: &[(usize, usize)]) -> Vec<usize> {
        let named = |at: usize, name: &str| *self.levels[at].name == *name;
        let mut is_document = vec![false; self.levels.len()];
        for (level, _) in documents {
            is_document[*level] = true;
        }
        let mut found = Vec::new();
        for leaf in &self.leaves {
            if &*leaf.name != "Type" || !leaf.value.contains("::") {
                continue;
            }
            let group = self.levels[leaf.level].up;
            if named(group, "Resources")
                && is_document[self.levels[group].up]
                && found.last() != Some(&group)
            {
                found.push(group);
            }
        }
        found.sort_unstable();
        found.dedup();
        found
    }

    /// Puts one value where a function is.
    fn fill(&mut self, is_template: bool) {
        // What is in each level, in the order it is written.
        let mut within: Vec<Vec<Node>> = vec![Vec::new(); self.levels.len()];
        let mut levels = (1..self.levels.len()).peekable();
        for (at, leaf) in self.leaves.iter().enumerate() {
            while let Some(level) = levels.next_if(|level| self.levels[*level].start <= at) {
                within[self.levels[level].up].push(Node::Level(level));
            }
            within[leaf.level].push(Node::Leaf(at));
        }
        for level in levels {
            within[self.levels[level].up].push(Node::Level(level));
        }
        let made = Made {
            levels: &self.levels,
            leaves: &self.leaves,
            within: &within,
            is_template,
            left: Cell::new(MAX_MADE),
        };
        // The outermost function that each level is in.
        let mut inside: Vec<Option<usize>> = vec![None; self.levels.len()];
        for at in 1..self.levels.len() {
            inside[at] = inside[self.levels[at].up].or_else(|| made.function(at).map(|_| at));
        }
        let mut leaves: Vec<Leaf> = Vec::with_capacity(self.leaves.len());
        let mut last = None;
        let mut kept = Vec::with_capacity(self.leaves.len());
        for (at, leaf) in self.leaves.iter().enumerate() {
            let Some(outer) = inside[leaf.level] else {
                kept.push(at);
                continue;
            };
            if last == Some(outer) {
                continue;
            }
            last = Some(outer);
            let Level { up, name, .. } = &self.levels[outer];
            leaves.push(Leaf {
                level: *up,
                name: name.clone(),
                value: made.level(outer),
                line: leaf.line,
                flat: made.is_flat(outer),
                follows: *name == self.levels[*up].name,
            });
            kept.push(usize::MAX);
        }
        let mut old: Vec<Option<Leaf>> = std::mem::take(&mut self.leaves)
            .into_iter()
            .map(Some)
            .collect();
        let mut new = leaves.into_iter();
        for at in kept {
            let leaf = match at {
                usize::MAX => new.next(),
                at => old[at].take(),
            };
            let Some(mut leaf) = leaf else { continue };
            let before = self.leaves.last();
            leaf.follows &= before.is_some_and(|before| before.level == leaf.level);
            self.leaves.push(leaf);
        }
    }

    /// Each resource is a thing of its kind. What else a template has is only
    /// what its functions choose from.
    fn kinds(&mut self, templates: &[usize]) {
        if templates.is_empty() {
            return;
        }
        let mut own: Vec<Option<usize>> = vec![None; self.levels.len()];
        for leaf in &self.leaves {
            let up = self.levels[leaf.level].up;
            if &*leaf.name == "Type" && templates.binary_search(&up).is_ok() {
                own[leaf.level] = Some(self.things.len());
                self.things.push(Thing {
                    kind: cut(&leaf.value).into_owned(),
                    name: self.levels[leaf.level].name.to_string(),
                    line: leaf.line,
                    skip: false,
                });
            }
        }
        let skipped = self.things.len();
        self.things.push(Thing {
            skip: true,
            ..Thing::default()
        });
        let documents: Vec<_> = templates.iter().map(|at| self.levels[*at].up).collect();
        const REST: &[&str] = &[
            "Conditions",
            "Mappings",
            "Metadata",
            "Outputs",
            "Parameters",
            "Rules",
        ];
        for (at, own) in own.into_iter().enumerate().skip(1) {
            let up = self.levels[at].up;
            let is_rest =
                documents.binary_search(&up).is_ok() && REST.contains(&&*self.levels[at].name);
            // Levels only get a thing of their own here or as a document.
            let is_document = self.levels[up].thing == 0;
            if is_rest {
                self.levels[at].thing = skipped;
            } else if let Some(thing) = own {
                self.levels[at].thing = thing;
            } else if !is_document {
                self.levels[at].thing = self.levels[up].thing;
            }
        }
    }
}

struct Made<'a> {
    levels: &'a [Level],
    leaves: &'a [Leaf],
    within: &'a [Vec<Node>],
    /// `Ref` is a function in it.
    is_template: bool,
    /// How much more may be made.
    left: Cell<usize>,
}

impl Made<'_> {
    /// The function whose value a level is, if that is all it has.
    fn function(&self, level: usize) -> Option<(&str, Node)> {
        let [node] = &self.within[level][..] else {
            return None;
        };
        let name = match node {
            Node::Level(at) => &self.levels[*at].name,
            Node::Leaf(at) => &self.leaves[*at].name,
        };
        // A list has the name of what it is in, and can't be one itself.
        let is_own = *self.levels[level].name != **name;
        let is_known = name.starts_with("Fn::") && &**name != TRANSFORM
            || &**name == "Ref" && self.is_template;
        (is_own && is_known).then_some((name, *node))
    }

    /// Whether all its lines are at the line where it begins, as far as can be
    /// told: those of a list that is joined can be anywhere in it.
    fn is_flat(&self, level: usize) -> bool {
        match self.function(level) {
            Some((_, Node::Leaf(at))) => self.leaves[at].flat,
            Some(("Fn::Base64", Node::Level(at))) => self.is_flat(at),
            Some(("Fn::Sub", Node::Level(at))) => match self.within[at][..] {
                [Node::Leaf(at), ..] => self.leaves[at].flat,
                _ => true,
            },
            _ => true,
        }
    }

    fn level(&self, level: usize) -> String {
        let Some((name, node)) = self.function(level) else {
            return OPEN.to_string();
        };
        let args = match node {
            Node::Level(at) => &self.within[at][..],
            Node::Leaf(_) => &[],
        };
        match (name, node) {
            ("Fn::Sub", Node::Leaf(at)) => filled(&self.leaves[at].value),
            ("Fn::Sub", _) => match args {
                [Node::Leaf(at), ..] => filled(&self.leaves[*at].value),
                _ => OPEN.to_string(),
            },
            ("Fn::Base64", Node::Leaf(at)) => self.leaves[at].value.clone(),
            ("Fn::Base64", Node::Level(at)) => self.level(at),
            ("Fn::Join", _) => match args {
                [Node::Leaf(between), Node::Level(list)] if self.function(*list).is_none() => {
                    let parts = self.within[*list].iter().map(|node| match node {
                        Node::Leaf(at) => self.leaves[*at].value.clone(),
                        Node::Level(at) => self.level(*at),
                    });
                    let parts: Vec<_> = parts.collect();
                    let between = &self.leaves[*between].value;
                    let size = parts.iter().map(String::len).sum::<usize>();
                    let size = size.saturating_add(between.len().saturating_mul(parts.len()));
                    match self.left.get().checked_sub(size) {
                        Some(left) => {
                            self.left.set(left);
                            parts.join(between)
                        }
                        // What is in it can be about anything.
                        None => OPEN_NAMED.to_string(),
                    }
                }
                _ => OPEN.to_string(),
            },
            // What a parameter or a condition chooses can be about cryptography
            // by its name alone.
            ("Ref" | "Fn::Ref", Node::Leaf(at)) => mark(&self.leaves[at].value).to_string(),
            _ => OPEN.to_string(),
        }
    }
}

fn mark(name: &str) -> char {
    if is_crypto(name) {
        OPEN_NAMED
    } else {
        OPEN
    }
}

/// `${Name}` is what another setting has, and `${!Name}` is the text `${Name}`.
fn filled(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find("${") {
        out.push_str(&rest[..at]);
        rest = &rest[at + 2..];
        if let Some(after) = rest.strip_prefix('!') {
            out.push_str("${");
            rest = after;
            continue;
        }
        let is_part = |c: char| c.is_ascii_alphanumeric() || "_.:- ".contains(c);
        let end = rest.find(|c| !is_part(c)).unwrap_or(rest.len());
        if rest[end..].starts_with('}') {
            out.push(mark(&rest[..end]));
            rest = &rest[end + 1..];
        } else {
            out.push_str("${");
        }
    }
    out.push_str(rest);
    out
}
