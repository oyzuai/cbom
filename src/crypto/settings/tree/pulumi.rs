//! Programs of Pulumi that are written in YAML, and its settings for each place
//! that something is set up in. Programs in other languages are read as those.

use super::{cut, Thing, Tree};
use crate::crypto::settings::{
    meaning::{is_crypto, Reader, KEYED, OPEN, OPEN_NAMED},
    names,
};

/// Functions that give back what they are given, only in another form.
const SAME: &[&str] = &["fn::fromBase64", "fn::secret", "fn::toBase64", "fn::toJSON"];

/// How Pulumi keeps a secret when it has a passphrase, by its own source.
const PASSPHRASE: &[&str] = &["AES-256-GCM", "PBKDF2", "HMAC-SHA-256"];

impl Tree {
    /// `documents` are the level of each, and where its settings begin.
    pub(in crate::crypto::settings) fn pulumi(&mut self, documents: &[(usize, usize)], path: &str) {
        let is_project = path
            .rsplit('/')
            .next()
            .is_some_and(|name| name.starts_with("Pulumi."));
        let is_document = |level: usize| {
            let found = documents.binary_search_by_key(&level, |(level, _)| *level);
            found.is_ok()
        };
        let mut is_program = vec![false; self.levels.len()];
        for leaf in &self.leaves {
            let own = is_document(leaf.level) && &*leaf.name == "runtime";
            let own = own && (is_project || leaf.value == "yaml");
            // `runtime: {name: yaml}`
            let level = &self.levels[leaf.level];
            let is_group = &*level.name == "runtime" && is_document(level.up);
            if own {
                is_program[leaf.level] = true;
            } else if is_group && &*leaf.name == "name" && (is_project || leaf.value == "yaml") {
                is_program[level.up] = true;
            }
        }
        if !is_program.contains(&true) {
            return;
        }
        let skipped = self.things.len();
        self.things.push(Thing {
            skip: true,
            ..Thing::default()
        });
        let mut own = vec![None; self.levels.len()];
        for leaf in &self.leaves {
            let level = &self.levels[leaf.level];
            let group = &self.levels[level.up];
            let is_resource = &*group.name == "resources" && is_program[group.up];
            if is_resource && &*leaf.name == "type" {
                own[leaf.level] = Some(self.things.len());
                self.things.push(Thing {
                    kind: cut(&leaf.value).into_owned(),
                    name: level.name.to_string(),
                    line: leaf.line,
                    skip: false,
                });
            }
        }
        let mut within = is_program.clone();
        for at in 1..self.levels.len() {
            let up = self.levels[at].up;
            within[at] |= within[up];
            if !within[at] || is_program[at] {
                continue;
            }
            let name = &*self.levels[at].name;
            // `config` says which settings there are, and `outputs` only shows.
            let is_choice = is_program[up] && matches!(name, "config" | "outputs" | "template");
            self.levels[at].thing = match own[at] {
                _ if is_choice => skipped,
                Some(thing) => thing,
                None => self.levels[up].thing,
            };
        }
        for leaf in &mut self.leaves {
            if !within[leaf.level] {
                continue;
            }
            if leaf.value.contains("${") {
                leaf.value = filled(&leaf.value);
            }
            if SAME.contains(&&*leaf.name) {
                let level = &self.levels[leaf.level];
                leaf.name = level.name.clone();
                leaf.level = level.up;
                leaf.follows = false;
            }
        }
    }
}

/// `Pulumi.prod.yaml` says how the secrets in it are kept.
pub(super) fn secrets(reader: &mut Reader, name: &str, value: &str, line: u32) -> bool {
    let file = reader.file.path.rsplit('/').next().unwrap_or_default();
    if !file.starts_with("Pulumi.") || value.is_empty() {
        return false;
    }
    match name {
        "encryptionsalt" => {
            for name in PASSPHRASE {
                let algorithms = names::algorithms(name).unwrap_or_default();
                reader.set(&algorithms, "encryptionsalt", line);
            }
        }
        // The key is at a service: `awskms://...`
        "secretsprovider" if value != "passphrase" && value != "default" => {
            reader.missed("secretsprovider", line, KEYED);
        }
        "secretsprovider" | "encryptedkey" => {}
        _ => return false,
    }
    true
}

/// `${name.output}`, and `$${`, which is only a text.
fn filled(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find("${") {
        out.push_str(&rest[..at]);
        rest = &rest[at + 2..];
        if out.ends_with('$') {
            out.push('{');
            continue;
        }
        let Some(end) = rest.find('}') else {
            out.push_str("${");
            break;
        };
        out.push(match is_crypto(&rest[..end]) {
            true => OPEN_NAMED,
            false => OPEN,
        });
        rest = &rest[end + 1..];
    }
    out.push_str(rest);
    out
}

/// What Terraform calls the same kind: `aws:ebs/volume:Volume` is an
/// `aws_ebs_volume`, since most of what Pulumi has is made from that.
pub(in crate::crypto::settings) fn terraform(kind: &str) -> Option<String> {
    let mut parts = kind.split(':');
    let (cloud, group) = (parts.next()?, parts.next()?);
    let last = parts.next().unwrap_or(group);
    if cloud.is_empty() || parts.next().is_some() || kind.len() > 200 {
        return None;
    }
    let group = group.split('/').next()?;
    let cloud = if cloud == "gcp" { "google" } else { cloud };
    let mut name = String::new();
    for letter in last.chars() {
        if letter.is_ascii_uppercase() && !name.is_empty() {
            name.push('_');
        }
        name.push(letter.to_ascii_lowercase());
    }
    Some(match (cloud, group, &*name) {
        ("aws", "rds", "instance") => "aws_db_instance".to_owned(),
        ("aws", "ec2", _) => format!("aws_{name}"),
        _ if group == last || group == "index" => format!("{cloud}_{name}"),
        _ => format!("{cloud}_{group}_{name}"),
    })
}
