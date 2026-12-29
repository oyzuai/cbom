//! Library information from quoted headers in the same artifact.

use super::{system, Cryptography, File, Kind, Known, Occurrence, Token};
use crate::{crypto::algorithms::Algorithm, wire::Label, Budget};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use system::Library;

const MAX_FILES: usize = 64;
const MAX_DEPTH: usize = 16;
const MAX_EDGES: usize = 64;
const MAX_PATH: usize = 512;
const SEARCH: usize = 8192;
const LIMIT: &str = "has an include chain that could not all be read";
const NO_TOMCRYPT: &str = "has a possible LibTomCrypt call whose header could not be identified";

#[derive(Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(super) struct Direct(u16);

impl Direct {
    pub(super) fn has(self, library: Library) -> bool {
        self.0 & (1 << (library as u8)) != 0
    }
}

fn library_header(path: &str) -> Option<Library> {
    let last = path.rsplit(['/', '\\']).next().unwrap_or(path);
    Some(match last {
        "tomcrypt.h" | "tomcrypt_cipher.h" | "tomcrypt_hash.h" | "tomcrypt_mac.h"
        | "tomcrypt_misc.h" | "tomcrypt_pk.h" | "tomcrypt_prng.h" => Library::TomCrypt,
        "pkcs11.h" | "pkcs11t.h" | "pkcs11f.h" => Library::Softoken,
        "crypt.h" => Library::Xcrypt,
        "libssh.h" => Library::Ssh,
        "gssapi.h" | "gssapi_ext.h" | "gssapi_krb5.h" => Library::Gss,
        "secpkcs7.h" | "pk11sdr.h" | "pk11pub.h" | "secoid.h" | "secoidt.h" | "cryptohi.h"
        | "keyhi.h" | "sechash.h" | "cert.h" | "secmod.h" | "sslproto.h" | "smime.h" => {
            Library::Nss
        }
        _ if matches!(path, "ssl.h" | "sslt.h" | "sslerr.h" | "cms.h")
            || path.split(['/', '\\']).any(|part| part == "nss") =>
        {
            Library::Nss
        }
        _ if path.split(['/', '\\']).any(|part| part == "botan") => Library::Botan,
        _ if path.split(['/', '\\']).any(|part| part == "libssh") => Library::Ssh,
        _ => return None,
    })
}

#[derive(Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct Header {
    direct: Direct,
    #[serde(with = "crate::wire::paths")]
    quoted: BTreeSet<String>,
    limited: bool,
}

#[derive(Default, serde::Serialize, serde::Deserialize)]
pub(in crate::crypto) struct Later {
    #[serde(with = "crate::wire::path_keys")]
    files: BTreeMap<String, Option<Header>>,
    #[serde(with = "crate::wire::path_keys")]
    pending: BTreeMap<String, Vec<Pending>>,
    #[serde(with = "crate::wire::path_keys")]
    declared: BTreeMap<String, BTreeSet<String>>,
}

impl Later {
    /// Adds what another layer of an image has, and gives back what both had.
    pub(in crate::crypto::native) fn absorb(&mut self, other: Self) -> usize {
        let Self {
            files,
            pending,
            declared,
        } = other;
        for (path, header) in files {
            self.files
                .entry(path)
                .and_modify(|known| *known = None)
                .or_insert(header);
        }
        for (path, calls) in pending {
            self.pending.entry(path).or_default().extend(calls);
        }
        let mut duplicate = 0;
        for (root, names) in declared {
            let size = root.len() + 64;
            let known = self.declared.entry(root).or_default();
            for name in names {
                let length = name.len();
                if !known.insert(name) {
                    duplicate += size + length;
                }
            }
        }
        duplicate
    }

    pub(super) fn same_file(&self, other: &Self, path: &str) -> bool {
        if let Some(path) = local_path(path, None) {
            if self.files.get(&path) != other.files.get(&path)
                || self.pending.get(&path) != other.pending.get(&path)
            {
                return false;
            }
        }
        let root = project(path);
        other.declared.get(root).is_none_or(|theirs| {
            self.declared
                .get(root)
                .is_some_and(|ours| theirs.is_subset(ours))
        })
    }
}

#[derive(PartialEq, Eq, serde::Serialize)]
pub(super) struct Pending {
    pub place: Occurrence,
    pub all: Vec<Known>,
    pub note: Option<&'static str>,
    pub library: system::Library,
    pub without_header: bool,
}

impl<'de> serde::Deserialize<'de> for Pending {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(serde::Deserialize)]
        struct Saved {
            place: Occurrence,
            all: Vec<(Algorithm, Option<Label>)>,
            note: Option<Label>,
            library: Library,
            without_header: bool,
        }
        let saved = Saved::deserialize(deserializer)?;
        Ok(Self {
            place: saved.place,
            all: saved
                .all
                .into_iter()
                .map(|(algorithm, action)| (algorithm, action.map(|one| one.0)))
                .collect(),
            note: saved.note.map(|one| one.0),
            library: saved.library,
            without_header: saved.without_header,
        })
    }
}

impl Pending {
    pub(super) fn tell(self, into: &mut Cryptography) {
        if let Some(note) = self.note {
            // Nothing of these two is listed, so their names say no more.
            let is_listed = !matches!(self.library, Library::Ssh | Library::Gss);
            if is_listed && note == self.library.unread() {
                into.missed(
                    &self.place.location,
                    format!("{note}: {}", self.place.symbol),
                );
            } else {
                into.missed(&self.place.location, note);
            }
        }
        for (algorithm, action) in self.all {
            into.found(algorithm, action, self.place.clone());
        }
    }
}

pub(super) fn collect(into: &mut Cryptography, file: &File, all: &[Token]) -> Option<Direct> {
    use Kind::{Directive, End, Number, Sign, Text, Word};
    let mut header = Header::default();
    let mut macros = BTreeMap::new();
    let mut inactive = Vec::new();
    let mut at = 0;
    while at < all.len() {
        let Directive(word) = all[at].kind else {
            at += 1;
            continue;
        };
        let rest = &all[at + 1..];
        let length = rest
            .iter()
            .position(|token| token.kind == End)
            .unwrap_or(rest.len());
        let rest = &rest[..length];
        at += length + 2;
        let is_inactive = |stack: &[bool]| stack.last().copied().unwrap_or(false);
        match word {
            "if" | "ifdef" | "ifndef" => {
                inactive.push(
                    is_inactive(&inactive)
                        || word == "if" && matches!(rest, [one] if one.kind == Number(0)),
                );
                continue;
            }
            "endif" => {
                inactive.pop();
                continue;
            }
            "elif" | "elifdef" | "elifndef" | "else" => {
                inactive.pop();
                inactive.push(is_inactive(&inactive));
                continue;
            }
            _ if is_inactive(&inactive) => continue,
            "define" => {
                if let [first, rhs @ ..] = rest {
                    if let Word(name) = first.kind {
                        if macros.len() < MAX_EDGES || macros.contains_key(name) {
                            macros.insert(name, rhs);
                        } else {
                            header.limited = true;
                        }
                    }
                }
                continue;
            }
            "undef" => {
                if let [first] = rest {
                    if let Word(name) = first.kind {
                        macros.remove(name);
                    }
                }
                continue;
            }
            "include" | "import" | "include_next" => {}
            _ => continue,
        }

        let mut target = rest;
        for _ in 0..MAX_DEPTH {
            file.budget.spend(1)?;
            let [first] = target else { break };
            let Word(name) = first.kind else { break };
            let Some(&rhs) = macros.get(name) else { break };
            target = rhs;
        }
        let (path, quoted) = match target {
            [first] if matches!(&first.kind, Text(text) if text.len() <= MAX_PATH) => {
                let Text(text) = &first.kind else { continue };
                (text.clone(), true)
            }
            [left, body @ .., right] if left.kind == Sign(b'<') && right.kind == Sign(b'>') => {
                let Some(path) = angle_path(body) else {
                    header.limited = true;
                    continue;
                };
                (path, false)
            }
            _ => {
                header.limited = true;
                continue;
            }
        };
        file.budget.spend(path.len() + 1)?;
        if let Some(library) = library_header(&path) {
            header.direct.0 |= 1 << (library as u8);
        }
        if quoted && word != "include_next" {
            if let Some(path) = local_path(file.path, Some(&path)) {
                if header.quoted.len() < MAX_EDGES {
                    header.quoted.insert(path);
                } else if !header.quoted.contains(&path) {
                    header.limited = true;
                }
            } else {
                header.limited = true;
            }
        }
    }
    let direct = header.direct;
    if let Some(path) = local_path(file.path, None) {
        let size = path.len()
            + 128
            + header
                .quoted
                .iter()
                .map(|name| name.len() + 48)
                .sum::<usize>();
        if into.keep(size) {
            into.native
                .source
                .files
                .entry(path)
                .and_modify(|node| *node = None)
                .or_insert(Some(header));
        }
    }
    Some(direct)
}

pub(super) fn angle_path(tokens: &[Token]) -> Option<String> {
    let mut path = String::new();
    for token in tokens {
        match token.kind {
            Kind::Word(word) if word.len() <= MAX_PATH - path.len() => path.push_str(word),
            Kind::Sign(byte @ (b'/' | b'.' | b'-' | b'+' | b'\\')) if path.len() < MAX_PATH => {
                path.push(char::from(byte))
            }
            _ => return None,
        }
    }
    Some(path)
}

/// Keep the archive prefix and resolve only relative paths in its own tree.
fn local_path(file: &str, include: Option<&str>) -> Option<String> {
    if file.len() > MAX_PATH {
        return None;
    }
    let (prefix, file) = file.rsplit_once("!/").unwrap_or(("", file));
    let (directory, target) = match include {
        Some(target) => (file.rsplit_once('/').map_or("", |(dir, _)| dir), target),
        None => ("", file),
    };
    if target.starts_with(['/', '\\']) || target.contains(':') || target.contains("!/") {
        return None;
    }
    let mut parts = Vec::new();
    // The first component of a directory scan is the artifact's own name.
    let floor = usize::from(prefix.is_empty() && !directory.is_empty());
    for part in directory.split('/').chain(target.split(['/', '\\'])) {
        match part {
            "" | "." => {}
            ".." if parts.len() > floor => {
                parts.pop();
            }
            ".." => return None,
            part => parts.push(part),
        }
    }
    let path = parts.join("/");
    if prefix.is_empty() {
        Some(path)
    } else {
        Some(format!("{prefix}!/{path}"))
    }
}

pub(super) fn offer(into: &mut Cryptography, file: &File, pending: Pending) -> Option<()> {
    let Some(path) = local_path(file.path, None) else {
        into.missed(file.path, LIMIT);
        return Some(());
    };
    let later = &into.native.source;
    let Some(Some(header)) = later.files.get(&path) else {
        into.missed(file.path, LIMIT);
        return Some(());
    };
    if header.quoted.is_empty()
        && !header.limited
        && !header.direct.has(pending.library)
        && !pending.without_header
    {
        return Some(());
    }
    if !header.quoted.is_empty() && !later.pending.contains_key(&path) {
        file.budget.spend(SEARCH)?;
    }
    let size = pending.place.location.len()
        + pending.place.symbol.len()
        + pending.place.caller.as_ref().map_or(0, String::len)
        + 128;
    file.budget.spend(size)?;
    if into.keep(size) {
        into.native
            .source
            .pending
            .entry(path)
            .or_default()
            .push(pending);
    } else {
        into.missed(file.path, LIMIT);
    }
    Some(())
}

fn project(path: &str) -> &str {
    path.rsplit_once("!/").map_or_else(
        || path.split('/').next().unwrap_or(path),
        |(prefix, _)| prefix,
    )
}

pub(super) fn declare(into: &mut Cryptography, file: &File, word: &str) -> Option<()> {
    if library_header(file.path).is_some() {
        return Some(());
    }
    let root = project(file.path);
    let size = root.len() + word.len() + 64;
    file.budget.spend(size)?;
    if !into
        .native
        .source
        .declared
        .get(root)
        .is_some_and(|names| names.contains(word))
    {
        if into.keep(size) {
            into.native
                .source
                .declared
                .entry(root.to_owned())
                .or_default()
                .insert(super::super::super::name(word));
        } else {
            into.missed(file.path, LIMIT);
        }
    }
    Some(())
}

pub(in crate::crypto) fn finish(into: &mut Cryptography) {
    let Later {
        files,
        pending,
        declared,
    } = std::mem::take(&mut into.native.source);
    for (root, calls) in pending {
        let (direct, limited) = through(&files, &root);
        if limited {
            if let Some(call) = calls.first() {
                into.missed(&call.place.location, LIMIT);
            }
        }
        for call in calls {
            if call.library.project_names()
                && declared
                    .get(project(&call.place.location))
                    .is_some_and(|names| names.contains(&call.place.symbol))
            {
                continue;
            }
            if direct.has(call.library) {
                call.tell(into);
            } else if call.without_header {
                let reason = if call.library == Library::TomCrypt {
                    NO_TOMCRYPT
                } else {
                    call.library.unread()
                };
                into.missed(&call.place.location, reason);
            }
        }
    }
}

fn through(files: &BTreeMap<String, Option<Header>>, root: &str) -> (Direct, bool) {
    let budget = Budget::of(SEARCH);
    let mut direct = Direct::default();
    let mut limited = false;
    let mut seen = BTreeSet::from([root]);
    let mut open = VecDeque::from([(root, 0)]);
    while let Some((path, depth)) = open.pop_front() {
        let Some(Some(header)) = files.get(path) else {
            limited |= files.contains_key(path);
            continue;
        };
        limited |= header.limited;
        direct.0 |= header.direct.0;
        for next in &header.quoted {
            if budget.spend(next.len() + 1).is_none() {
                return (direct, true);
            }
            if seen.contains(next.as_str()) {
                continue;
            }
            if depth >= MAX_DEPTH || seen.len() >= MAX_FILES {
                limited = true;
                continue;
            }
            seen.insert(next);
            open.push_back((next, depth + 1));
        }
    }
    (direct, limited)
}
