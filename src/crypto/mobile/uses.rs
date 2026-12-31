//! What the names of libraries mean where a file uses them.

use super::{
    code::Kind,
    outline::{number_of_word, Link, Outline, Texts},
    Language,
};
use crate::crypto::algorithms::{hash, hmac, named, size, tls, Algorithm};
use std::{
    cell::RefCell,
    collections::{BTreeSet, HashMap, HashSet},
};

const MAX_DEPTH: usize = 8;

/// Something that a call is given: its place, and its name if it has one.
#[derive(Clone, Copy)]
pub(super) struct Arg(pub u32, pub &'static str);

/// The algorithms that a text can ask for.
pub(super) type Read = fn(&str) -> Option<Vec<Algorithm>>;

/// Algorithms are written as `ECDSA:P-256 SHA-256`: with their size or curve,
/// and with a space between two.
#[derive(Clone, Copy)]
pub(super) enum Is {
    Plain(&'static str),
    /// For one thing only, such as `keygen`.
    For(&'static str, &'static str),
    /// HMAC, with the hash it is given.
    Hmac(Arg),
    /// `HMAC<SHA256>`: this, with the hash between `<` and `>`.
    Typed(&'static str),
    /// The mode of the cipher it is given.
    Mode(&'static str, Arg),
    /// With as many bits as it is given.
    Sized(&'static str, Arg),
    /// By the name of what it is given, or this when it isn't.
    Picked(
        Arg,
        &'static [(&'static str, &'static str)],
        Option<&'static str>,
    ),
    /// By a text.
    Text(Arg, Read),
    /// The oldest or newest version of TLS that is allowed.
    Version(&'static str),
    /// It takes more to tell.
    Own(fn(&Reader, &At) -> Option<Found>),
    /// No algorithm.
    Nothing,
}

impl Is {
    /// Whether it is the same whatever it is given.
    fn is_clear(&self) -> bool {
        matches!(self, Self::Nothing | Self::Plain(_) | Self::For(..))
    }
}

/// The package or module, the name in it, and what that is. `Hmac` is also for
/// `Hmac.other(…)`, which has no row of its own.
pub(super) type Row = (&'static str, &'static str, Is);

/// By the first part of the name.
pub(super) type Rows = HashMap<&'static str, Vec<&'static Row>>;

pub(super) fn rows(rows: &'static [Row]) -> Rows {
    let mut all = Rows::new();
    for row in rows {
        let first = row.1.split('.').next().unwrap_or(row.1);
        all.entry(first).or_default().push(row);
    }
    // `Hmac.sha256` before `Hmac`.
    for rows in all.values_mut() {
        rows.sort_by_key(|row| std::cmp::Reverse(row.1.split('.').count()));
    }
    all
}

/// Where something of a library is used.
pub(super) struct At<'a> {
    pub row: &'static Row,
    pub links: Vec<Link<'a>>,
    /// How many of them are its name.
    pub length: usize,
    pub start: u32,
    /// It only gets another name here.
    is_renamed: bool,
    /// The file has a function with this name too.
    is_shared: bool,
    /// The other name, if it is told what the file itself does with it.
    pub other_name: Option<u32>,
}

/// Of a name that both the program and a library have.
pub(super) const SHARED: &str =
    "uses a name that the program and a library both have, and which one is meant is not known";

/// It takes what it is given to tell what it is.
const RENAMED: &str =
    "gives a type another name, and what that is used for is not in the same file";

impl<'a> At<'a> {
    /// The last part of its name, which has what it is given.
    pub fn last(&self) -> &Link<'a> {
        &self.links[self.length - 1]
    }

    /// Whether it is handed on and not called: `texts.map(Digest.new)`.
    pub fn is_value(&self) -> bool {
        let next = self.links.get(self.length).map(|link| link.name);
        self.open().is_none() && matches!(next, None | Some("new" | "init"))
    }

    /// The brackets that belong to it: `AES.GCM.seal(…)`, `Sha256()`.
    fn open(&self) -> Option<u32> {
        let mut links = self.links[self.length - 1..].iter();
        links.find_map(|link| link.given)
    }
}

/// What a use is.
#[derive(Default)]
pub(super) struct Found {
    pub algorithms: BTreeSet<Algorithm>,
    pub functions: BTreeSet<&'static str>,
    pub version: Option<&'static str>,
    /// It can also be something that isn't seen here.
    pub is_open: bool,
    /// A text that isn't an algorithm that is known.
    pub unknown: BTreeSet<String>,
    /// Constants of other files that say which it is.
    pub others: BTreeSet<String>,
    pub read: Option<Read>,
    /// Those others say what it connects to.
    pub is_address: bool,
    /// Why it isn't all told.
    pub reason: Option<&'static str>,
}

impl Found {
    pub fn is_nothing(&self) -> bool {
        self.algorithms.is_empty()
            && self.unknown.is_empty()
            && self.others.is_empty()
            && self.reason.is_none()
            && !self.is_open
    }

    /// What it takes in memory.
    pub fn size(&self) -> usize {
        let texts = self.unknown.iter().chain(&self.others);
        texts.map(|text| text.len() + 64).sum::<usize>() + 64 * self.algorithms.len()
    }

    fn add(&mut self, spec: &str) {
        self.algorithms.extend(algorithms(spec));
    }

    pub fn texts(&mut self, texts: Texts, read: Read) {
        self.is_open |= texts.open;
        for text in texts.known {
            match read(&text) {
                Some(all) => self.algorithms.extend(all),
                None => {
                    self.unknown.insert(text);
                }
            }
        }
        self.others.extend(texts.others);
        self.read = Some(read);
    }
}

pub(super) fn algorithms(spec: &str) -> impl Iterator<Item = Algorithm> + '_ {
    spec.split(' ').filter_map(|one| {
        if one == "TLS" {
            return Some(tls());
        }
        let (name, parameter) = one.split_once(':').unwrap_or((one, ""));
        let bits = parameter.parse().ok().and_then(size);
        let parameter = bits.or(crate::crypto::algorithms::curve(parameter));
        named(name).map(|algorithm| algorithm.with(parameter))
    })
}

/// Reads one file by the names of all packages.
pub(super) struct Reader<'o, 'a> {
    pub outline: &'o Outline<'a>,
    rows: &'static Rows,
    /// `import 'package:crypto/crypto.dart' as crypto;`
    prefixes: HashSet<&'a str>,
    /// Names that belong to another use: the hash of an HMAC.
    taken: RefCell<HashSet<(&'static str, u32)>>,
    /// What expressions were found to be, as [`Reader::algorithms`] gives it.
    known: RefCell<HashMap<Expression, (BTreeSet<Algorithm>, bool)>>,
    /// Where types get other names that are used in this file.
    used: RefCell<HashSet<u32>>,
    renamed: HashSet<u32>,
}

/// In a package, from one token to another.
type Expression = (&'static str, u32, u32);

impl<'o, 'a> Reader<'o, 'a> {
    pub fn new(outline: &'o Outline<'a>, rows: &'static Rows, prefixes: HashSet<&'a str>) -> Self {
        Self {
            outline,
            rows,
            prefixes,
            taken: RefCell::default(),
            known: RefCell::default(),
            used: RefCell::default(),
            renamed: outline.renamed().into_iter().collect(),
        }
    }

    /// The prefix of the name that is here, and all that it can be, by package.
    pub fn at(&self, index: u32) -> Option<(Option<&'a str>, Vec<At<'a>>)> {
        let outline = self.outline;
        let word = outline.word(index);
        outline.budget.spend(4 + word.len() / 8)?;
        let none = Some((None, Vec::new()));
        if !outline.is_free(index) || self.renamed.contains(&index) {
            return none;
        }
        let (prefix, start) = self.prefix(index);
        if prefix.is_none() && !outline.aliases(word).is_empty() {
            return self.at_alias(index);
        }
        let Some(rows) = self.rows.get(outline.word(start)) else {
            return none;
        };
        // A name in front of `:` is a label.
        let own = outline.own(index);
        // `func CC_MD5(…)`, or what one is given: `func add(HMAC code: Data)`
        let is_declared = outline.is(index.wrapping_sub(1), "func")
            || outline.kind(index + 1) == Some(Kind::Word)
                && outline.is(index + 2, ":")
                && outline.is_label(index);
        if own == Some(true) || is_declared || outline.is(start + 1, ":") && outline.is_label(start)
        {
            return none;
        }
        let (links, _) = outline.chain(start)?;
        let mut all = self.meant(rows, links, start, false)?;
        for at in &mut all {
            at.is_shared = own.is_some();
        }
        Some((prefix, all))
    }

    /// The prefix that is here, and where the name begins.
    fn prefix(&self, index: u32) -> (Option<&'a str>, u32) {
        let word = self.outline.word(index);
        if self.prefixes.contains(word) && self.outline.is(index + 1, ".") {
            (Some(word), index + 2)
        } else {
            (None, index)
        }
    }

    /// The type that gets another name here, unless the uses of that name in this
    /// file tell all of it. To ask once all else was.
    pub fn renamed_at(&self, index: u32) -> Option<(Option<&'a str>, Vec<At<'a>>)> {
        self.outline.budget.spend(8)?;
        let (prefix, start) = self.prefix(index);
        let rows = self.rows.get(self.outline.word(start));
        let Some(rows) = rows.filter(|_| self.outline.own(index) != Some(true)) else {
            return Some((None, Vec::new()));
        };
        let (links, _) = self.outline.chain(start)?;
        let mut all = self.meant(rows, links, start, true)?;
        if self.used.borrow().contains(&index) {
            // Another file can use it with something else.
            let is_private = self.outline.is_private_alias(index)?;
            all.retain(|at| !is_private && !at.row.2.is_clear());
            let name = self.outline.alias_name(index).map(number_of_word);
            all.iter_mut().for_each(|at| at.other_name = name);
        }
        Some((prefix, all))
    }

    /// The same for a name that the file itself gives a type: `Digest` after
    /// `typealias Digest = SHA256`.
    fn at_alias(&self, index: u32) -> Option<(Option<&'a str>, Vec<At<'a>>)> {
        let outline = self.outline;
        let none = Some((None, Vec::new()));
        // A name in front of `:` is a label.
        if outline.is(index + 1, ":") && outline.is_label(index) {
            return none;
        }
        let (links, _) = outline.chain(index)?;
        let mut waiting = vec![links];
        // One can lead back to itself: `typealias Element = Element`.
        let mut seen = HashSet::new();
        let (mut prefix, mut all) = (None, Vec::new());
        while let Some(links) = waiting.pop() {
            for from in outline.aliases(links[0].name) {
                outline.budget.spend(64 + outline.word(*from).len() / 8)?;
                let is_own = outline.own(*from) == Some(true);
                if !seen.insert(*from) || is_own && outline.aliases(outline.word(*from)).is_empty()
                {
                    continue;
                }
                let (before, from) = self.prefix(*from);
                prefix = before.or(prefix);
                let (mut whole, _) = outline.chain(from)?;
                let Some(last) = whole.last_mut() else {
                    continue;
                };
                last.types = last.types.or(links[0].types);
                last.given = links[0].given;
                outline.budget.spend(links.len() * 4)?;
                whole.extend(links[1..].iter().cloned());
                if let Some(rows) = self.rows.get(whole[0].name) {
                    all.extend(self.meant(rows, whole, index, false)?);
                } else if before.is_none() {
                    waiting.push(whole);
                }
            }
        }
        if !all.is_empty() {
            self.used.borrow_mut().extend(seen);
        }
        Some((prefix, all))
    }

    /// The rows that a name is of.
    fn meant(
        &self,
        rows: &[&'static Row],
        links: Vec<Link<'a>>,
        start: u32,
        is_renamed: bool,
    ) -> Option<Vec<At<'a>>> {
        let outline = self.outline;
        let mut all: Vec<At> = Vec::new();
        for row in rows {
            // The longest of each package comes first.
            if all.iter().any(|at| at.row.0 == row.0) {
                continue;
            }
            outline.budget.spend(4 * links.len())?;
            let length = row.1.split('.').count();
            let names = links.iter().map(|link| link.name);
            if links.len() < length || !row.1.split('.').eq(names.take(length)) {
                continue;
            }
            // The name of a class by itself is the type of something.
            let last = &links[length - 1];
            let is_class = last.name.starts_with(|c: char| c.is_ascii_uppercase());
            let is_type = match outline.language {
                Language::Dart => is_class && last.given.is_none() && links.len() == length,
                // `P256.Signing.PublicKey`
                // A function of C can begin with a capital: `return CC_MD5`.
                Language::Swift if row.0 == "CommonCrypto" || row.0 == "Security" => {
                    is_class && row.1.contains('.')
                }
                Language::Swift => {
                    let last = links[links.len() - 1].name;
                    let is_class = last.starts_with(|c: char| c.is_ascii_uppercase());
                    let is_size = matches!(last, "byteCount" | "blockByteCount");
                    (is_class || is_size) && links.iter().all(|link| link.given.is_none())
                }
            };
            if is_renamed || !is_type {
                all.push(At {
                    row,
                    links: links.clone(),
                    length,
                    start,
                    is_renamed,
                    is_shared: false,
                    other_name: None,
                });
            }
        }
        Some(all)
    }

    pub fn is_taken(&self, at: &At) -> bool {
        self.has_taken(at.row.0, at.start)
    }

    pub fn has_taken(&self, package: &'static str, index: u32) -> bool {
        self.taken.borrow().contains(&(package, index))
    }

    /// Makes a name belong to another use.
    pub fn take(&self, package: &'static str, index: u32) {
        self.taken.borrow_mut().insert((package, index));
    }

    /// What one that was found is.
    pub fn found(&self, at: &At) -> Option<Found> {
        self.found_in(at, MAX_DEPTH)
    }

    /// The part of the brackets that belongs to this.
    pub fn given(&self, open: Option<u32>, arg: Arg) -> Option<(u32, u32)> {
        let all = self.outline.given(open?);
        if !arg.1.is_empty() {
            let mut all = all.iter();
            if let Some((_, range)) = all.find(|(label, _)| *label == Some(arg.1)) {
                return Some(*range);
            }
        }
        let (label, range) = *all.get(arg.0 as usize)?;
        (label.is_none() && range.0 < range.1).then_some(range)
    }

    fn found_in(&self, at: &At, depth: usize) -> Option<Found> {
        self.outline.budget.spend(32)?;
        let depth = depth.checked_sub(1)?;
        let mut found = Found::default();
        if at.is_shared && !matches!(at.row.2, Is::Nothing) {
            found.reason = Some(SHARED);
            return Some(found);
        }
        if at.is_renamed && !at.row.2.is_clear() {
            found.reason = Some(RENAMED);
            return Some(found);
        }
        let open = at.open();
        match at.row.2 {
            Is::Nothing => {}
            Is::Plain(spec) => found.add(spec),
            Is::For(spec, function) => {
                found.add(spec);
                found.functions.insert(function);
            }
            Is::Version(version) => {
                found.add("TLS");
                found.version = Some(version);
            }
            Is::Own(own) => found = own(self, at)?,
            Is::Hmac(arg) => match self.given(open, arg) {
                Some(range) => {
                    let (hashes, is_open) = self.algorithms(at.row.0, range, depth)?;
                    let known = hashes.iter().filter_map(|hash| match hash.primitive {
                        Some("hash") => hmac(hash.name),
                        _ => None,
                    });
                    found.algorithms.extend(known);
                    found.is_open = is_open;
                    if found.algorithms.is_empty() {
                        found.add("HMAC");
                    }
                }
                None => found.add("HMAC"),
            },
            Is::Typed(name) => {
                let types = at.links[..at.length].iter().find_map(|link| link.types);
                let (from, to) = types.unwrap_or_default();
                let known = (from..to).filter_map(|at| hash(self.outline.word(at)));
                let known: Vec<Algorithm> = match name {
                    "HMAC" => known.filter_map(|hash| hmac(hash.name)).collect(),
                    _ => known.collect(),
                };
                if name != "HMAC" || known.is_empty() {
                    found.add(name);
                }
                // A type that a function is made for can be any.
                found.is_open = types.is_some() && known.is_empty();
                found.algorithms.extend(known);
                let mut taken = self.taken.borrow_mut();
                taken.extend((from..to).map(|index| (at.row.0, index)));
            }
            Is::Mode(mode, arg) => {
                let mut ciphers = BTreeSet::new();
                if let Some(range) = self.given(open, arg) {
                    let (known, is_open) = self.algorithms(at.row.0, range, depth)?;
                    found.is_open = is_open;
                    ciphers = known;
                }
                ciphers.retain(|it| matches!(it.primitive, Some("block-cipher")));
                if ciphers.is_empty() {
                    ciphers.extend(named("Unknown cipher"));
                }
                let known = ciphers.into_iter().map(|cipher| cipher.in_mode(mode));
                found.algorithms.extend(known);
            }
            Is::Sized(spec, arg) => {
                let range = self.given(open, arg);
                let bits = range.and_then(|range| self.outline.number_of(range));
                let bits = bits.and_then(|bits| size(bits.try_into().ok()?));
                let known = algorithms(spec).map(|algorithm| algorithm.with(bits));
                found.algorithms.extend(known);
                if spec.starts_with("RSA") {
                    found.functions.insert("keygen");
                }
            }
            Is::Picked(arg, names, default) => {
                let general = default.or(names.first().map(|(_, spec)| *spec));
                let Some(range) = self.given(open, arg) else {
                    found.add(general.unwrap_or_default());
                    return self.end(at, found);
                };
                let values = self.outline.values(range);
                found.is_open = values.open;
                for (from, to) in values.places {
                    let name = self.outline.word(to - 1);
                    let known = names.iter().find(|(own, _)| *own == name);
                    match known.filter(|_| self.outline.is_name(from, to)) {
                        Some((_, spec)) => found.add(spec),
                        None => found.is_open = true,
                    }
                }
                if found.algorithms.is_empty() {
                    let plain = general.and_then(|spec| algorithms(spec).next());
                    let plain = plain.and_then(|it| named(it.family.unwrap_or(it.name)));
                    found.algorithms.extend(plain);
                }
            }
            Is::Text(arg, read) => match self.given(open, arg) {
                Some(range) => {
                    let texts = self.outline.texts(range);
                    found.texts(texts, read);
                }
                None => found.is_open = open.is_some() || at.is_value(),
            },
        }
        self.end(at, found)
    }

    /// What it is used for, by what is called on it.
    fn end(&self, at: &At, mut found: Found) -> Option<Found> {
        if found.functions.is_empty() {
            let after = at.links[at.length - 1..].iter().map(|link| link.name);
            let mut methods: Vec<&str> = after.collect();
            // `P256.Signing.PrivateKey()` is one more type.
            let last = at.links[at.links.len() - 1].name;
            if at.links.len() == at.length || last.starts_with(|c: char| c.is_ascii_uppercase()) {
                methods.extend(self.outline.called_on_value(at.start));
            }
            self.outline.budget.spend(methods.len() * 16)?;
            found.functions = methods.into_iter().filter_map(function).collect();
        }
        Some(found)
    }

    /// The algorithms that an expression can be, and whether it can be others.
    pub fn algorithms(
        &self,
        package: &'static str,
        range: (u32, u32),
        depth: usize,
    ) -> Option<(BTreeSet<Algorithm>, bool)> {
        let expression = (package, range.0, range.1);
        // One that leads back to itself adds nothing.
        let before = (self.known.borrow_mut()).insert(expression, Default::default());
        if let Some(before) = before {
            self.outline.budget.spend(before.0.len() * 8)?;
            self.known.borrow_mut().insert(expression, before.clone());
            return Some(before);
        }
        let values = self.outline.values(range);
        let mut is_open = values.open;
        let mut known = BTreeSet::new();
        for (from, _) in values.places {
            let (_, all) = self.at(from)?;
            let Some(at) = all.iter().find(|at| at.row.0 == package) else {
                is_open = true;
                continue;
            };
            let found = self.found_in(at, depth)?;
            is_open |= found.is_open;
            known.extend(found.algorithms);
            if (range.0..range.1).contains(&from) {
                self.taken.borrow_mut().insert((package, at.start));
            }
        }
        let all = (known, is_open);
        self.known.borrow_mut().insert(expression, all.clone());
        Some(all)
    }
}

/// What a method does, as CycloneDX calls it.
fn function(method: &str) -> Option<&'static str> {
    const METHODS: &[(&str, &str)] = &[
        ("encrypt", "encrypt"),
        ("seal", "encrypt"),
        ("decrypt", "decrypt"),
        ("open", "decrypt"),
        ("sign", "sign"),
        ("signature", "sign"),
        ("verify", "verify"),
        ("isValidSignature", "verify"),
        ("generateKey", "keygen"),
        ("newKeyPair", "keygen"),
        ("newSecretKey", "keygen"),
        ("sharedSecret", "keyderive"),
        ("deriveBits", "keyderive"),
        ("deriveKey", "keyderive"),
        ("encapsulate", "encapsulate"),
        ("decapsulate", "decapsulate"),
    ];
    let known = METHODS.iter().find(|(start, _)| {
        let rest = method.strip_prefix(start);
        // `signing` isn't `sign`.
        rest.is_some_and(|rest| !rest.starts_with(|c: char| c.is_ascii_lowercase()))
    });
    known.map(|(_, function)| *function)
}
