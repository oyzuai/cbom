//! Rust source, which is what a crate is published as. The names in it are led
//! back through its `use` lines to the crates they are from.

use super::{
    algorithm, is_known, key_size, says, says_more,
    table::{Says, NEUTRAL, PUBLIC},
    Found, Names, Whole, PIECES, TELLING,
};
use crate::{
    crypto::{
        address::{is_tls, ADDRESS},
        algorithms::Algorithm,
        checks::{Checks, MAYBE},
        marks, Cryptography, Evidence, File, Occurrence, WorkParameters, WorkValue, MAX_NAME,
    },
    shortened, Budget,
};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    ops::Range,
    sync::LazyLock,
};

mod linux_kernel;
mod tls;

/// No source that people write goes deeper into its `use` lines.
const MAX_DEPTH: usize = 32;
/// Parts of one path, what is looked at between two angle brackets or
/// parentheses, and in the first line of an `impl`.
const MAX_PATH: usize = 32;
const MAX_INSIDE: usize = 256;
/// How deep code goes into braces.
const MAX_SCOPES: usize = 256;
/// What each takes is many times its length in the file.
const MAX_TOKENS: usize = 4 << 20;

#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind<'a> {
    Word(&'a str),
    Number(u64),
    Text(&'a [u8]),
    /// Two colons.
    Path,
    Sign(u8),
}

#[derive(Clone, Copy, Debug)]
struct Token<'a> {
    kind: Kind<'a>,
    line: u32,
}

struct Tokens<'a> {
    all: Vec<Token<'a>>,
    /// Its numbers, one after another as they would be in a table, and texts.
    constants: Vec<u8>,
    /// The line of what starts at each of these places in the constants.
    lines: Vec<(usize, u32)>,
    /// It has another file put into it that is not read as Rust by itself.
    includes: bool,
}

/// The words, numbers, texts and signs, without comments and lifetimes. `None`
/// if it is too much, a name is longer than any that people or tools write, or
/// a comment or text has no end.
fn tokens<'a>(source: &'a str, budget: &Budget) -> Option<Tokens<'a>> {
    budget.spend(source.len().checked_mul(8)?)?;
    let bytes = source.as_bytes();
    let (mut all, mut constants, mut lines) = (Vec::new(), Vec::new(), Vec::new());
    let (mut at, mut line, mut includes) = (0, 1, false);
    if source.starts_with('\u{feff}') {
        at = '\u{feff}'.len_utf8();
    }
    // The program that runs it as a script, and not what is said of the crate.
    let first = source[at..].strip_prefix("#!");
    if first.is_some_and(|rest| !rest.trim_start().starts_with('[')) {
        at += source[at..].find('\n').unwrap_or(source.len() - at);
    }
    let is_word = |byte: &u8| byte.is_ascii_alphanumeric() || *byte == b'_' || *byte >= 0x80;
    while let Some(&byte) = bytes.get(at) {
        let rest = &bytes[at..];
        let start = at;
        let known = constants.len();
        if all.len() >= MAX_TOKENS {
            return None;
        }
        if byte.is_ascii_whitespace() {
            at += 1;
        } else if rest.starts_with(b"//") {
            at += rest.iter().position(|b| *b == b'\n').unwrap_or(rest.len());
        } else if rest.starts_with(b"/*") {
            let mut depth = 0_usize;
            loop {
                match bytes.get(at..at + 2)? {
                    b"/*" => (depth, at) = (depth + 1, at + 2),
                    b"*/" => (depth, at) = (depth - 1, at + 2),
                    _ => at += 1,
                }
                if depth == 0 {
                    break;
                }
            }
        } else if let Some((opens, hashes)) = raw(rest) {
            let mut end = vec![b'#'; hashes + 1];
            end[0] = b'"';
            let text = &rest[opens..];
            let length = text.windows(end.len()).position(|part| part == end)?;
            constants.extend(&text[..length]);
            includes |= is_included(&all, &text[..length]);
            all.push(Token {
                kind: Kind::Text(&text[..length]),
                line,
            });
            at += opens + length + end.len();
        } else if byte == b'"' || matches!(rest, [b'b' | b'c', b'"', ..]) {
            at += 1 + usize::from(byte != b'"');
            let text = at;
            while *bytes.get(at)? != b'"' {
                at += 1 + usize::from(bytes[at] == b'\\');
            }
            constants.extend(&bytes[text..at]);
            includes |= is_included(&all, &bytes[text..at]);
            all.push(Token {
                kind: Kind::Text(&bytes[text..at]),
                line,
            });
            at += 1;
        } else if byte == b'\'' || rest.starts_with(b"b'") {
            at += 1 + usize::from(byte == b'b');
            // A letter in quotes, or the name of a lifetime.
            let letter = source.get(at..).and_then(|rest| rest.chars().next());
            let after = at + letter.map_or(0, char::len_utf8);
            if letter == Some('\\') {
                at += 2;
                at += bytes.get(at..)?.iter().position(|b| *b == b'\'')? + 1;
            } else if bytes.get(after) == Some(&b'\'') {
                at = after + 1;
            } else {
                let name = bytes[at..].iter().position(|b| !is_word(b));
                at += name.unwrap_or(bytes.len() - at);
            }
        } else if byte.is_ascii_digit() {
            at += rest.iter().position(|b| !is_word(b)).unwrap_or(rest.len());
            if let Some(number) = number(&source[start..at]) {
                match (u8::try_from(number), u32::try_from(number)) {
                    (Ok(byte), _) => constants.push(byte),
                    (_, Ok(word)) => constants.extend(word.to_le_bytes()),
                    _ => constants.extend(number.to_le_bytes()),
                }
                let kind = Kind::Number(number);
                all.push(Token { kind, line });
            }
        } else if is_word(&byte) {
            at += rest.iter().position(|b| !is_word(b)).unwrap_or(rest.len());
            // r#type is the word after its sign.
            if &source[start..at] == "r" && bytes.get(at) == Some(&b'#') {
                at += 1;
            } else if at - start > MAX_NAME {
                return None;
            } else {
                let kind = Kind::Word(&source[start..at]);
                all.push(Token { kind, line });
            }
        } else if rest.starts_with(b"::") {
            at += 2;
            let kind = Kind::Path;
            all.push(Token { kind, line });
        } else {
            at += 1;
            let kind = Kind::Sign(byte);
            all.push(Token { kind, line });
        }
        at = at.min(bytes.len());
        if constants.len() > known {
            lines.push((known, line));
        }
        line += bytes[start..at].iter().filter(|b| **b == b'\n').count() as u32;
    }
    Some(Tokens {
        all,
        constants,
        lines,
        includes,
    })
}

/// Whether this text, after these tokens, names a file that is put in here. One
/// of Rust is read by itself.
fn is_included(before: &[Token], text: &[u8]) -> bool {
    let kinds = before.last_chunk::<3>().map(|last| last.map(|of| of.kind));
    let is_macro = matches!(
        kinds,
        Some([
            Kind::Word("include"),
            Kind::Sign(b'!'),
            Kind::Sign(b'(' | b'[' | b'{')
        ])
    );
    is_macro && !text.ends_with(b".rs")
}

/// How a raw text begins: the length of that, and how many `#` it has.
fn raw(rest: &[u8]) -> Option<(usize, usize)> {
    let start = match rest {
        [b'r', ..] => 1,
        [b'b' | b'c', b'r', ..] => 2,
        _ => return None,
    };
    // Rust allows no more of them.
    let after = rest[start..].iter().take(256);
    let hashes = after.take_while(|b| **b == b'#').count();
    (rest.get(start + hashes) == Some(&b'"')).then_some((start + hashes + 1, hashes))
}

/// `0x428a_2f98_u32`.
fn number(text: &str) -> Option<u64> {
    let text = text.replace('_', "");
    let (digits, base) = match text.get(..2) {
        Some("0x") => (&text[2..], 16),
        Some("0b") => (&text[2..], 2),
        Some("0o") => (&text[2..], 8),
        _ => (&*text, 10),
    };
    // What type it has may stand behind it.
    let end = digits.find(['u', 'i']).unwrap_or(digits.len());
    u64::from_str_radix(&digits[..end], base).ok()
}

/// Everything in this and in `super`, and what else source code calls it.
static PUBLIC_NAMES: LazyLock<Names> = LazyLock::new(|| {
    let public = PUBLIC.iter();
    let mut paths: Vec<_> = public
        .map(|(path, says)| ((*path).to_owned(), *says))
        .collect();
    // pqcrypto 0.16.1 and 0.18.1 re-export parameter modules from these crates.
    for &(path, label) in super::table::PATHS {
        let Some((provider, module)) = path.split_once("::") else {
            continue;
        };
        let group = match provider {
            "pqcrypto_kyber" | "pqcrypto_mlkem" => "kem",
            "pqcrypto_dilithium" | "pqcrypto_mldsa" | "pqcrypto_sphincsplus" => "sign",
            _ => continue,
        };
        paths.push((format!("pqcrypto::{group}::{module}"), label));
    }
    let sign = Some("sign");
    for ring in ["ring", "aws_lc_rs"] {
        for (name, is) in [
            ("aead::AES_128_GCM_SIV", Says::Is("AES-GCM-SIV-128", None)),
            ("aead::AES_256_GCM_SIV", Says::Is("AES-GCM-SIV-256", None)),
            ("kem::ML_KEM_512", Says::Is("ML-KEM-512", None)),
            ("kem::ML_KEM_768", Says::Is("ML-KEM-768", None)),
            ("kem::ML_KEM_1024", Says::Is("ML-KEM-1024", None)),
            ("signature::Ed25519KeyPair", Says::Is("Ed25519", sign)),
            ("signature::EcdsaKeyPair", Says::Is("ECDSA", sign)),
            ("signature::ECDSA_P256", Says::Is("ECDSA-P-256", None)),
            ("signature::ECDSA_P384", Says::Is("ECDSA-P-384", None)),
            ("signature::ECDSA_P521", Says::Is("ECDSA-P-521", None)),
            ("signature::RsaKeyPair", Says::Is("RSA", sign)),
            ("signature::RSA_PKCS1", Says::Is("RSASSA-PKCS1", None)),
            ("signature::RSA_PSS", Says::Is("RSASSA-PSS", None)),
        ] {
            paths.push((format!("{ring}::{name}"), is));
        }
    }
    let mut add = |name: String, is: String| {
        for module in ["symm", "cipher"] {
            // This is made once, for as long as the program runs.
            let is = Says::Is(is.clone().leak(), None);
            paths.push((format!("openssl::{module}::Cipher::{name}"), is));
        }
    };
    for size in ["128", "192", "256"] {
        for (mode, is) in [
            ("cbc", "AES-CBC"),
            ("ccm", "AES-CCM"),
            ("cfb1", "AES-CFB"),
            ("cfb8", "AES-CFB"),
            ("cfb128", "AES-CFB"),
            ("ctr", "AES-CTR"),
            ("ecb", "AES-ECB"),
            ("gcm", "AES-GCM"),
            ("ofb", "AES-OFB"),
        ] {
            add(format!("aes_{size}_{mode}"), format!("{is}-{size}"));
        }
    }
    for (name, is) in [
        ("bf_cbc", "Blowfish"),
        ("bf_ecb", "Blowfish"),
        ("chacha20", "ChaCha20"),
        ("chacha20_poly1305", "ChaCha20-Poly1305"),
        ("des_cbc", "DES"),
        ("des_ecb", "DES"),
        ("des_ede3", "3DES"),
        ("des_ede3_cbc", "3DES"),
        ("des_ede3_ecb", "3DES"),
        ("rc4", "RC4"),
        ("sm4_cbc", "SM4"),
        ("sm4_ecb", "SM4"),
    ] {
        add(name.to_owned(), is.to_owned());
    }
    for (name, is) in [
        ("md5", "MD5"),
        ("ripemd160", "RIPEMD-160"),
        ("sha1", "SHA-1"),
        ("sha224", "SHA-224"),
        ("sha256", "SHA-256"),
        ("sha384", "SHA-384"),
        ("sha512", "SHA-512"),
        ("sha3_256", "SHA3-256"),
        ("sha3_384", "SHA3-384"),
        ("sha3_512", "SHA3-512"),
        ("sm3", "SM3"),
    ] {
        for place in ["hash::MessageDigest", "md::Md", "sha"] {
            paths.push((format!("openssl::{place}::{name}"), Says::Is(is, None)));
        }
    }
    Names::new(paths)
});

fn pqcrypto_parameter(path: &str) -> bool {
    let mut parts = path.split("::");
    match parts.next() {
        Some("pqcrypto") if matches!(parts.next(), Some("kem" | "sign")) => (),
        Some(
            "pqcrypto_mlkem"
            | "pqcrypto_mldsa"
            | "pqcrypto_kyber"
            | "pqcrypto_dilithium"
            | "pqcrypto_sphincsplus",
        ) => (),
        _ => return false,
    }
    parts.next().is_some_and(|part| {
        ["mlkem", "mldsa", "kyber", "dilithium", "sphincs"]
            .iter()
            .any(|p| part.starts_with(p))
    })
}

/// What a whole path says, which starts with the name of a crate.
fn says_of(mut path: &str) -> BTreeSet<Says> {
    // Crates hand on those that they are made of: `aes_gcm::aes::Aes128`. The
    // modules `ecdsa` are only for one curve, and OpenSSL's have no crates.
    while let Some((first, rest)) = path.split_once("::") {
        let next = rest.split_once("::").map_or("", |(next, _)| next);
        let is_own = matches!(first, "ring" | "aws_lc_rs" | "openssl") || next == "ecdsa";
        if is_own || !PUBLIC_NAMES.crates.contains(next) {
            break;
        }
        path = rest;
    }
    let (first, rest) = path.split_once("::").unwrap_or((path, ""));
    let is_ring = matches!(first, "ring" | "aws_lc_rs" | "openssl");
    // The last part can be a method: `sha2::Sha256::digest`.
    let last = rest.rsplit("::").next();
    let is_neutral = |part: &str| {
        let is_type = part.starts_with(|c: char| c.is_ascii_uppercase());
        NEUTRAL.contains(&part) && (is_type || Some(part) != last)
    };
    // kem here names a module inside pqcrypto, not the neutral kem crate.
    if first != "pqcrypto" && !is_ring && rest.split("::").any(is_neutral) {
        return BTreeSet::new();
    }
    says(&PUBLIC_NAMES, path)
}

/// A name that a `use` line brings in, from where on it counts.
struct Import {
    target: String,
    /// The tokens between the braces around it.
    around: Range<usize>,
    line: u32,
    /// Handed on to whoever uses this module.
    is_public: bool,
}

/// The tokens between the braces around a `use` line, and whether that hands on
/// what it takes in.
type Around = (Range<usize>, bool);

/// What is around a piece of code.
#[derive(Clone)]
enum Scope {
    Module(String),
    /// With the type and the trait of its `impl`.
    Methods(String),
    Function(String),
    /// Its variants can have any name.
    Enum,
    Other,
}

/// A path as it stands in the code.
struct Written<'a> {
    parts: Vec<&'a str>,
    /// What is between its angle brackets.
    inside: Vec<Range<usize>>,
    end: usize,
}

struct Source<'a> {
    budget: &'a Budget,
    tokens: Vec<Token<'a>>,
    imports: BTreeMap<&'a str, Vec<Import>>,
    /// Paths of which everything was taken in.
    globs: BTreeSet<String>,
    /// Other names for a type, and what those say.
    aliases: HashMap<&'a str, BTreeSet<Says>>,
    numbers: HashMap<&'a str, u32>,
    modules: BTreeSet<&'a str>,
    /// Why a use in here can't be told.
    open: Option<&'static str>,
}

impl<'a> Source<'a> {
    fn new(tokens: Vec<Token<'a>>, budget: &'a Budget) -> Self {
        let mut source = Self {
            budget,
            tokens,
            imports: BTreeMap::new(),
            globs: BTreeSet::new(),
            aliases: HashMap::new(),
            numbers: HashMap::new(),
            modules: BTreeSet::new(),
            open: None,
        };
        let pairs = source.pairs();
        let mut around: Vec<_> = std::iter::once(0..source.tokens.len()).collect();
        let mut aliases = Vec::new();
        let mut at = 0;
        while at < source.tokens.len() && !budget.is_spent() {
            while around.last().is_some_and(|last| last.end <= at) {
                around.pop();
            }
            let here = around.last().cloned().unwrap_or(0..source.tokens.len());
            match source.next(at) {
                (Some(Kind::Sign(b'{')), ..) => around.push(at..pairs[at]),
                (Some(Kind::Word("use")), ..) => {
                    let before = at.checked_sub(1).and_then(|at| source.kind(at));
                    // `pub`, or `pub(crate)`.
                    let is_public = matches!(before, Some(Kind::Word("pub") | Kind::Sign(b')')));
                    let mut path = Vec::new();
                    at = source.take_in(at + 1, &mut path, &(here, is_public), 0);
                    continue;
                }
                (Some(Kind::Word("extern")), Some(Kind::Word("crate")), Some(Kind::Word(name))) => {
                    if let (Some(Kind::Word("as")), Some(Kind::Word(other)), _) =
                        source.next(at + 3)
                    {
                        source.import(other, name.to_owned(), at, &(here, false));
                    }
                }
                (Some(Kind::Word("mod")), Some(Kind::Word(name)), _) => {
                    source.modules.insert(name);
                }
                (Some(Kind::Word("type")), Some(Kind::Word(name)), _) => {
                    let end = source.until(at, |kind| kind == Kind::Sign(b';'));
                    aliases.push((name, at + 2..end));
                }
                (Some(Kind::Word("const" | "static")), Some(Kind::Word(name)), _) => {
                    let end = source.until(at, |kind| kind == Kind::Sign(b'='));
                    if let (Some(Kind::Number(number)), Some(Kind::Sign(b';')), _) =
                        source.next(end + 1)
                    {
                        if let Ok(number) = number.try_into() {
                            source.numbers.insert(name, number);
                        }
                    }
                }
                _ => {}
            }
            at += 1;
        }
        source.follow();
        // One can be made of another. Few are more than two deep.
        for _ in 0..2 {
            for (name, range) in &aliases {
                if budget.is_spent() {
                    return source;
                }
                let says = source.says_within(range.clone(), 0);
                if !says.is_empty() {
                    source.aliases.insert(name, says);
                }
            }
        }
        source
    }

    /// `use rustls::crypto; use crypto::hash;` is a longer way to say
    /// `rustls::crypto::hash`.
    fn follow(&mut self) {
        let mut longer = HashMap::new();
        for import in self.imports.values().flatten() {
            let (first, rest) = import.target.split_once("::").unwrap_or_default();
            let Some(of) = self.imports.get(first).and_then(|all| all.first()) else {
                continue;
            };
            if of.target != first && of.target != import.target {
                let target = format!("{}::{rest}", of.target);
                let _ = self.budget.spend(target.len());
                longer.insert(import.target.clone(), target);
            }
            if self.budget.is_spent() {
                return;
            }
        }
        for import in self.imports.values_mut().flatten() {
            if let Some(target) = longer.get(&import.target) {
                import.target.clone_from(target);
            }
        }
    }

    fn kind(&self, at: usize) -> Option<Kind<'a>> {
        self.tokens.get(at).map(|token| token.kind)
    }

    fn next(&self, at: usize) -> (Option<Kind<'a>>, Option<Kind<'a>>, Option<Kind<'a>>) {
        (self.kind(at), self.kind(at + 1), self.kind(at + 2))
    }

    /// The first token like this after one, or where the search ends.
    fn until(&self, at: usize, is: impl Fn(Kind<'a>) -> bool) -> usize {
        let end = self.tokens.len().min(at + MAX_INSIDE);
        let found = (at..end).find(|at| self.kind(*at).is_some_and(&is));
        let found = found.unwrap_or(end);
        let _ = self.budget.spend(found.saturating_sub(at));
        found
    }

    /// Where the braces that open at each place close.
    fn pairs(&self) -> Vec<usize> {
        let mut pairs = vec![self.tokens.len(); self.tokens.len()];
        let mut open = Vec::new();
        for (at, token) in self.tokens.iter().enumerate() {
            match token.kind {
                Kind::Sign(b'{') => open.push(at),
                Kind::Sign(b'}') => {
                    if let Some(start) = open.pop() {
                        pairs[start] = at;
                    }
                }
                _ => {}
            }
        }
        pairs
    }

    fn import(&mut self, name: &'a str, target: String, at: usize, around: &Around) {
        let _ = self.budget.spend(target.len());
        if self.budget.is_spent() {
            return;
        }
        self.imports.entry(name).or_default().push(Import {
            target,
            around: around.0.clone(),
            is_public: around.1,
            line: self.tokens[at].line,
        });
    }

    /// Reads one branch of a `use` line, and returns where it ends.
    fn take_in(
        &mut self,
        mut at: usize,
        path: &mut Vec<&'a str>,
        around: &Around,
        depth: usize,
    ) -> usize {
        if self.budget.is_spent() {
            return self.tokens.len();
        }
        let before = path.len();
        while let Some(kind) = self.kind(at) {
            match kind {
                Kind::Word(word) if path.len() < MAX_PATH => {
                    at += 1;
                    if word != "self" || path.is_empty() {
                        path.push(word);
                    }
                    if self.kind(at) == Some(Kind::Path) {
                        continue;
                    }
                    let name = match (self.kind(at), self.kind(at + 1)) {
                        (Some(Kind::Word("as")), Some(Kind::Word(name))) => {
                            at += 2;
                            Some(name)
                        }
                        _ => path.last().copied(),
                    };
                    if let Some(name) = name {
                        self.import(name, path.join("::"), at - 1, around);
                    }
                    break;
                }
                Kind::Path => at += 1,
                Kind::Sign(b'$')
                    if path
                        .first()
                        .is_some_and(|of| is_crate(of) || tls::is_crate(of)) =>
                {
                    self.open = Some(BY_MACRO);
                    break;
                }
                Kind::Sign(b'*') => {
                    // Every name is looked for in all of them.
                    if path.first().is_some_and(|first| tls::is_crate(first))
                        && !tls::is_harmless(path)
                    {
                        self.open = Some(tls::GLOB);
                    }
                    if path
                        .first()
                        .is_some_and(|first| PUBLIC_NAMES.crates.contains(*first))
                    {
                        let path = path.join("::");
                        let _ = self.budget.spend(path.len());
                        if matches!(
                            path.as_str(),
                            "pqcrypto" | "pqcrypto::kem" | "pqcrypto::sign"
                        ) || path.starts_with("pqcrypto::kem::")
                            || path.starts_with("pqcrypto::sign::")
                            || pqcrypto_parameter(&path)
                        {
                            self.open = Some("cannot resolve pqcrypto wildcard imports");
                        }
                        self.globs.insert(path);
                    }
                    at += 1;
                    break;
                }
                Kind::Sign(b'{') if depth < MAX_DEPTH => {
                    at += 1;
                    while !matches!(self.kind(at), None | Some(Kind::Sign(b'}'))) {
                        let start = at;
                        at = self.take_in(at, path, around, depth + 1);
                        at += usize::from(self.kind(at) == Some(Kind::Sign(b',')));
                        if at == start {
                            break;
                        }
                    }
                    at += 1;
                    break;
                }
                _ => break,
            }
        }
        path.truncate(before);
        at
    }

    /// Where the bracket that opens here closes. `None` if that is far away, or
    /// if it only looks like a bracket.
    fn close(&self, at: usize) -> Option<usize> {
        let Some(Kind::Sign(open)) = self.kind(at) else {
            return None;
        };
        let mut depth = 0_usize;
        for index in at..self.tokens.len().min(at + MAX_INSIDE) {
            let Kind::Sign(sign) = self.tokens[index].kind else {
                continue;
            };
            let arrow = index > 0 && self.kind(index - 1) == Some(Kind::Sign(b'-'));
            match (open, sign) {
                (b'<', b'<') | (b'(', b'(') | (b'[', b'[') | (b'{', b'{') => depth += 1,
                (b'<', b'>') if !arrow => depth -= 1,
                (b'(', b')') | (b'[', b']') | (b'{', b'}') => depth -= 1,
                (b'<', b'{' | b'}' | b';' | b'|') => return None,
                _ => {}
            }
            if depth == 0 {
                let _ = self.budget.spend(index - at);
                return Some(index);
            }
        }
        let _ = self.budget.spend(MAX_INSIDE);
        None
    }

    /// The arguments that can be split without reading a type or a macro.
    fn work_args(&self, open: usize, end: usize) -> Option<Vec<Range<usize>>> {
        let mut arguments = Vec::new();
        let (mut start, mut depth) = (open + 1, 0_usize);
        for at in open + 1..end {
            self.budget.spend(1)?;
            match self.kind(at)? {
                Kind::Sign(b'(' | b'[' | b'{') => depth += 1,
                Kind::Sign(b')' | b']' | b'}') => depth = depth.checked_sub(1)?,
                Kind::Sign(b',') if depth == 0 => {
                    arguments.push(start..at);
                    start = at + 1;
                }
                Kind::Path if depth == 0 && self.kind(at + 1) == Some(Kind::Sign(b'<')) => {
                    return None
                }
                _ => {}
            }
        }
        if start < end {
            arguments.push(start..end);
        }
        (depth == 0).then_some(arguments)
    }

    fn work_number(&self, mut range: Range<usize>) -> Option<u64> {
        self.budget.spend(range.len() + 1)?;
        while range.len() >= 3
            && self.kind(range.start) == Some(Kind::Sign(b'('))
            && self.kind(range.end - 1) == Some(Kind::Sign(b')'))
        {
            range = range.start + 1..range.end - 1;
        }
        let number = |at| match self.kind(at)? {
            Kind::Number(number) => Some(number),
            Kind::Word(name) => self.numbers.get(name).copied().map(u64::from),
            _ => None,
        };
        let start = range.start;
        match range.len() {
            1 => number(start),
            4 if self.kind(start + 1) == Some(Kind::Sign(b'<'))
                && self.kind(start + 2) == Some(Kind::Sign(b'<')) =>
            {
                let bits = u32::try_from(number(start + 3)?).ok()?;
                number(start)?.checked_mul(1_u64.checked_shl(bits)?)
            }
            _ => None,
        }
    }

    fn password_work(
        &self,
        path: &str,
        open: usize,
        end: Option<usize>,
    ) -> Option<(&'static str, WorkParameters)> {
        let (algorithm, keys, default): (_, &[(&str, usize)], _) = match path {
            "bcrypt::hash" | "bcrypt::hash_with_result" | "bcrypt::hash_with_salt" => {
                ("bcrypt", &[("cost", 1)], false)
            }
            "pbkdf2::pbkdf2"
            | "pbkdf2::pbkdf2_hmac"
            | "pbkdf2::pbkdf2_array"
            | "pbkdf2::pbkdf2_hmac_array" => ("PBKDF2", &[("iterations", 2)], false),
            "openssl::pkcs5::pbkdf2_hmac" => ("PBKDF2", &[("iterations", 2)], false),
            "ring::pbkdf2::derive" | "aws_lc_rs::pbkdf2::derive" => {
                ("PBKDF2", &[("iterations", 1)], false)
            }
            "openssl::pkcs5::scrypt" => ("scrypt", &[("n", 2), ("r", 3), ("p", 4)], false),
            "scrypt::Params::new" | "scrypt::Params::new_with_output_len" => {
                ("scrypt", &[("n", 0), ("r", 1), ("p", 2)], false)
            }
            "scrypt::Params::default" | "scrypt::Params::recommended" => {
                ("scrypt", &[("n", 0), ("r", 1), ("p", 2)], true)
            }
            "argon2::Params::new" => (
                "Argon2",
                &[("memory-kib", 0), ("passes", 1), ("lanes", 2)],
                false,
            ),
            "argon2::Params::default" | "argon2::Argon2::default" => (
                "Argon2",
                &[("memory-kib", 0), ("passes", 1), ("lanes", 2)],
                true,
            ),
            _ => return None,
        };
        let arguments = end
            .and_then(|end| self.work_args(open, end))
            .unwrap_or_default();
        let work = keys
            .iter()
            .map(|&(key, slot)| {
                let number = arguments
                    .get(slot)
                    .and_then(|arg| self.work_number(arg.clone()));
                let number = if path.starts_with("scrypt::Params::") && key == "n" {
                    number.and_then(|log| 1_u64.checked_shl(u32::try_from(log).ok()?))
                } else {
                    number
                };
                let value = if default {
                    WorkValue::Default
                } else {
                    number.map_or(WorkValue::AtRuntime, WorkValue::Number)
                };
                (key, value)
            })
            .collect();
        Some((algorithm, work))
    }

    fn written(&self, mut at: usize) -> Option<Written<'a>> {
        let (mut parts, mut inside) = (Vec::new(), Vec::new());
        while let Some(Kind::Word(word)) = self.kind(at) {
            if parts.len() >= MAX_PATH {
                break;
            }
            parts.push(word);
            at += 1;
            let path = self.kind(at) == Some(Kind::Path);
            let opens = at + usize::from(path);
            if self.kind(opens) == Some(Kind::Sign(b'<')) {
                if let Some(end) = self.close(opens) {
                    inside.push(opens + 1..end);
                    at = end + 1;
                    if self.kind(at) == Some(Kind::Path) {
                        at += 1;
                        continue;
                    }
                    break;
                }
            }
            if !path || !matches!(self.kind(at + 1), Some(Kind::Word(_))) {
                break;
            }
            at += 1;
        }
        (!parts.is_empty()).then_some(Written {
            parts,
            inside,
            end: at,
        })
    }

    /// The whole paths that this one can stand for, seen from here.
    fn resolve(&self, parts: &[&'a str], at: usize) -> Vec<String> {
        let join = |first: &str| {
            let rest = parts[1..].iter();
            rest.fold(first.to_owned(), |path, part| path + "::" + part)
        };
        let is_from_root = at > 0
            && self.kind(at - 1) == Some(Kind::Path)
            && !matches!(
                at.checked_sub(2).and_then(|at| self.kind(at)),
                Some(Kind::Word(_) | Kind::Sign(b'>'))
            );
        let imports = self.imports.get(parts[0]).filter(|_| !is_from_root);
        let around = |import: &&Import| import.around.contains(&at) || import.around.start == 0;
        let nearest = imports.and_then(|imports| {
            let near = imports.iter().filter(around);
            near.map(|import| import.around.len()).min()
        });
        if let (Some(imports), Some(nearest)) = (imports, nearest) {
            let near = imports.iter().filter(around);
            return near
                .filter(|import| import.around.len() == nearest)
                .map(|import| join(&import.target))
                .collect();
        }
        if parts.len() > 1 && (is_from_root || !self.modules.contains(parts[0])) {
            return vec![join(parts[0])];
        }
        Vec::new()
    }

    /// Whether this path begins with the name of such a crate.
    fn is_of_crate(&self, written: &Written<'a>, at: usize, is: impl Fn(&str) -> bool) -> bool {
        let same = self.imports.get(written.parts[0]).map_or(0, Vec::len);
        if self.budget.spend(64 + 64 * same).is_none() {
            return false;
        }
        let paths = self.resolve(&written.parts, at);
        let _ = self.budget.spend(paths.iter().map(String::len).sum());
        let is_there = |path: &String| is(path.split("::").next().unwrap_or_default());
        paths.iter().any(is_there)
            || paths.is_empty() && !self.modules.contains(written.parts[0]) && is(written.parts[0])
    }

    /// What this path says, and how it is called in full.
    fn says(&self, written: &Written<'a>, at: usize) -> (BTreeSet<Says>, String) {
        let mut out = BTreeSet::new();
        // Each of them is looked at, and few files have more than two or three.
        let same = self.imports.get(written.parts[0]).map_or(0, Vec::len);
        let work = 64 + 64 * same + 256 * self.globs.len();
        if self.budget.spend(work).is_none() {
            return (out, String::new());
        }
        let mut name = written.parts.join("::");
        for path in self.resolve(&written.parts, at) {
            let _ = self.budget.spend(path.len());
            let says = says_of(&path);
            if !says.is_empty() || (out.is_empty() && pqcrypto_parameter(&path)) {
                name = path;
                out.extend(says);
            }
        }
        if out.is_empty() && !self.imports.contains_key(written.parts[0]) {
            if let Some(says) = self.aliases.get(written.parts[0]) {
                return (says.clone(), name);
            }
            for glob in &self.globs {
                if self.budget.spend(glob.len() + name.len()).is_none() {
                    break;
                }
                let path = format!("{glob}::{name}");
                // Not what is said of everything in there.
                let of_all = says_of(&format!("{glob}::_"));
                let says: BTreeSet<_> = says_of(&path).difference(&of_all).copied().collect();
                if !says.is_empty() {
                    return (says, path);
                }
            }
        }
        (out, name)
    }

    /// Everything that is said by the paths in these tokens.
    fn says_within(&self, range: Range<usize>, depth: usize) -> BTreeSet<Says> {
        let mut out = BTreeSet::new();
        let mut at = range.start;
        while at < range.end && depth < 8 && !self.budget.is_spent() {
            let Some(written) = self.written(at) else {
                at += 1;
                continue;
            };
            out.extend(self.says(&written, at).0);
            for inside in &written.inside {
                out.extend(self.says_within(inside.clone(), depth + 1));
            }
            at = written.end;
        }
        out
    }

    /// A type as the compiler writes it, without what is in angle brackets.
    /// `crate` and `self` stand for the crate and the module of this file.
    fn full_name(&self, range: Range<usize>, module: &str) -> String {
        let mut at = range.start;
        while at < range.end {
            match self.kind(at) {
                Some(Kind::Word("dyn" | "mut" | "const")) => at += 1,
                Some(Kind::Word(_)) => break,
                _ => at += 1,
            }
        }
        let Some(written) = self.written(at).filter(|written| written.end <= range.end) else {
            return "_".to_owned();
        };
        const PLAIN: &[&str] = &[
            "bool", "char", "f32", "f64", "i8", "i16", "i32", "i64", "i128", "isize", "str", "u8",
            "u16", "u32", "u64", "u128", "usize",
        ];
        // Those that every file has, by where they are defined.
        const COMMON: &[(&str, &str)] = &[
            ("AsMut", "core::convert::AsMut"),
            ("AsRef", "core::convert::AsRef"),
            ("Clone", "core::clone::Clone"),
            ("Default", "core::default::Default"),
            ("Drop", "core::ops::drop::Drop"),
            ("From", "core::convert::From"),
            ("Into", "core::convert::Into"),
            ("Iterator", "core::iter::traits::iterator::Iterator"),
            ("PartialEq", "core::cmp::PartialEq"),
            ("TryFrom", "core::convert::TryFrom"),
            ("TryInto", "core::convert::TryInto"),
        ];
        let first = written.parts[0];
        let path = match self.resolve(&written.parts, at).into_iter().next() {
            _ if PLAIN.contains(&first) => first.to_owned(),
            Some(path) if self.imports.contains_key(first) => path,
            _ if matches!(first, "crate" | "self" | "std" | "core" | "alloc") => {
                written.parts.join("::")
            }
            _ => match COMMON.iter().find(|(name, _)| *name == first) {
                Some((_, path)) => (*path).to_owned(),
                None => format!("{module}::{}", written.parts.join("::")),
            },
        };
        // The compiler names what `std` only hands on by where it is.
        match path.strip_prefix("std::") {
            Some("str::FromStr") => "core::str::traits::FromStr".to_owned(),
            Some(rest)
                if ["fmt", "hash", "ops"].contains(&rest.split("::").next().unwrap_or("")) =>
            {
                format!("core::{rest}")
            }
            _ => path,
        }
    }

    /// What a function or module is in, for the first line of an `impl`.
    fn methods(&self, start: usize, end: usize, module: &str) -> Scope {
        let mut start = start;
        if self.kind(start) == Some(Kind::Sign(b'<')) {
            start = self.close(start).map_or(start, |end| end + 1);
        }
        let end = (start..end)
            .find(|at| self.kind(*at) == Some(Kind::Word("where")))
            .unwrap_or(end);
        let split = (start..end).find(|at| {
            self.kind(*at) == Some(Kind::Word("for")) && self.kind(at + 1) != Some(Kind::Sign(b'<'))
        });
        let name = match split {
            Some(split) => format!(
                "<{} as {}>",
                self.full_name(split + 1..end, module),
                self.full_name(start..split, module)
            ),
            None => format!("<{}>", self.full_name(start..end, module)),
        };
        Scope::Methods(shortened(&name, MAX_NAME).into_owned())
    }
}

/// Something that this file uses, before it is known which crate it is in.
#[derive(serde::Serialize, serde::Deserialize)]
struct Use {
    #[serde(deserialize_with = "found")]
    found: Found,
    line: u32,
    symbol: String,
    caller: String,
    /// It is only the type of a field, a parameter or another name.
    is_type: bool,
    #[serde(deserialize_with = "crate::crypto::work")]
    work: WorkParameters,
}

fn found<'de, D: serde::Deserializer<'de>>(deserializer: D) -> Result<Found, D::Error> {
    let (algorithm, label): (Algorithm, Option<crate::wire::Label>) =
        serde::Deserialize::deserialize(deserializer)?;
    Ok((algorithm, label.map(|one| one.0)))
}

/// The name of the code around, from the innermost function on.
fn caller(scopes: &[Scope]) -> String {
    let mut name = "self".to_owned();
    for scope in scopes {
        match scope {
            Scope::Module(part) | Scope::Function(part) => {
                name.push_str("::");
                name.push_str(part);
            }
            Scope::Methods(of) => name.clone_from(of),
            Scope::Enum | Scope::Other => {}
        }
    }
    name
}

/// What it takes to put their names together.
fn work(scopes: &[Scope]) -> usize {
    let lengths = scopes.iter().map(|scope| match scope {
        Scope::Module(name) | Scope::Methods(name) | Scope::Function(name) => 64 + name.len(),
        Scope::Enum | Scope::Other => 64,
    });
    lengths.sum()
}

/// The module of a file that these are in: `self::a::b`.
fn module(scopes: &[Scope]) -> String {
    let modules = scopes.iter().filter_map(|scope| match scope {
        Scope::Module(name) => Some(name),
        _ => None,
    });
    modules.fold("self".to_owned(), |path, name| path + "::" + name)
}

fn uses(source: &mut Source) -> Option<Vec<Use>> {
    let budget = source.budget;
    let everything = source.says_within(0..source.tokens.len(), 0);
    budget.spend(source.tokens.len() * 32)?;
    let whole = Whole {
        says: everything,
        ..Whole::default()
    };
    let mut out = Vec::new();
    // What each brace is of. The next one can already be known.
    let (mut scopes, mut next): (Vec<Scope>, Option<Scope>) = (Vec::new(), None);
    let mut round = 0_usize;
    let mut at = 0;
    while let Some(kind) = source.kind(at) {
        let line = source.tokens[at].line;
        if budget.is_spent() {
            return None;
        }
        match kind {
            Kind::Sign(b'{') => {
                if scopes.len() >= MAX_SCOPES {
                    return None;
                }
                scopes.push(next.take().unwrap_or(Scope::Other));
                at += 1;
                continue;
            }
            Kind::Sign(b'}') => {
                scopes.pop();
                at += 1;
                continue;
            }
            Kind::Sign(b'(' | b'[') => round += 1,
            Kind::Sign(b')' | b']') => round = round.saturating_sub(1),
            Kind::Sign(b';') if round == 0 => next = None,
            Kind::Word("use") => {
                at = source.until(at, |kind| kind == Kind::Sign(b';'));
                continue;
            }
            // The name it gives is no use of it.
            Kind::Word("type") if matches!(source.kind(at + 1), Some(Kind::Word(_))) => {
                at += 2;
                continue;
            }
            Kind::Word(word @ ("mod" | "fn" | "trait" | "enum")) => {
                if let Some(Kind::Word(name)) = source.kind(at + 1) {
                    next = Some(match word {
                        "fn" => Scope::Function(name.to_owned()),
                        "enum" => Scope::Enum,
                        _ => Scope::Module(name.to_owned()),
                    });
                    at += 2;
                    continue;
                }
            }
            // Not one that is a type: `fn f(x: impl Read)`.
            Kind::Word("impl") if round == 0 && next.is_none() => {
                let end = source.until(at, |kind| kind == Kind::Sign(b'{'));
                budget.spend(work(&scopes))?;
                let module = module(&scopes);
                next = Some(source.methods(at + 1, end, &shortened(&module, MAX_NAME)));
            }
            _ => {}
        }
        let before = at.checked_sub(1).and_then(|at| source.kind(at));
        // A method, a field, or a variant: names that are not looked up.
        let is_other = before == Some(Kind::Sign(b'.'))
            || source.kind(at + 1) == Some(Kind::Sign(b':'))
            || matches!(scopes.last(), Some(Scope::Enum))
                && round == 0
                && matches!(before, Some(Kind::Sign(b'{' | b',' | b']')));
        let written = source.written(at).filter(|_| !is_other);
        let Some(written) = written else {
            at += 1;
            continue;
        };
        let is_macro = source.kind(written.end) == Some(Kind::Path)
            && source.kind(written.end + 1) == Some(Kind::Sign(b'$'));
        if is_macro
            && source.is_of_crate(&written, at, |name| is_crate(name) || tls::is_crate(name))
        {
            source.open = Some(BY_MACRO);
        }
        let last = written.parts.last();
        if last.is_some_and(|last| ["fetch", "from_name", "from_nid"].contains(last))
            && source.is_of_crate(&written, at, |name| name == "openssl")
        {
            source.open = Some(BY_NAME);
        }
        let (mut says, mut symbol) = source.says(&written, at);
        if says.is_empty() && pqcrypto_parameter(&symbol) {
            source.open = Some("names an unknown parameter set");
        }
        let qualified = symbol.clone();
        let candidate = written.parts.last().copied().unwrap_or("");
        if ["MlKem", "MlDsa", "Sha2_", "Shake", "Kyber", "Dilithium"]
            .iter()
            .any(|prefix| {
                candidate
                    .strip_prefix(prefix)
                    .is_some_and(|s| s.starts_with(|c: char| c.is_ascii_digit()))
            })
            && source.is_of_crate(&written, at, |root| {
                matches!(root, "ml_kem" | "ml_dsa" | "slh_dsa" | "oqs")
            })
            && !says.iter().any(
                |s| matches!(s,Says::Is(name,_) if !matches!(*name,"ML-KEM"|"ML-DSA"|"SLH-DSA")),
            )
        {
            source.open = Some("names an unknown parameter set");
        }
        if says.is_empty() {
            // What is in its angle brackets counts by itself.
            at += match written.inside.first() {
                Some(inside) => (inside.start - at).max(1),
                None => written.end - at,
            };
            continue;
        }
        let mut within = BTreeSet::new();
        for inside in &written.inside {
            within.extend(source.says_within(inside.clone(), 0));
            budget.spend(inside.len() * 32)?;
            let text = (inside.clone()).filter_map(|at| source.written(at).map(|w| (at, w)));
            let texts: Vec<_> = text
                .map(|(at, written)| source.says(&written, at))
                .filter(|(says, _)| !says.is_empty())
                .map(|(_, name)| name)
                .collect();
            if !texts.is_empty() {
                symbol = format!("{symbol}<{}>", texts.join(", "));
            }
        }
        says.extend(within);
        at = written.end;
        let mut size = None;
        let is_call = source.kind(at) == Some(Kind::Sign(b'('));
        let end = if is_call { source.close(at) } else { None };
        let parameters = if is_call {
            source.password_work(&qualified, at, end)
        } else {
            None
        };
        if let Some(end) = end {
            let numbers: Vec<u32> = (at..end)
                .filter_map(|at| match source.kind(at)? {
                    Kind::Number(number) => number.try_into().ok(),
                    Kind::Word(name) => source.numbers.get(name).copied(),
                    _ => None,
                })
                .collect();
            budget.spend(numbers.len() * 8)?;
            size = key_size(&numbers);
        }
        budget
            .spend(work(&scopes) + next.as_ref().map_or(0, |of| work(std::slice::from_ref(of))))?;
        // The code of a function also has what is said in its first line.
        let caller = match &next {
            Some(scope) => caller(&[&scopes[..], std::slice::from_ref(scope)].concat()),
            None => caller(&scopes),
        };
        let is_inside = scopes.iter().any(|of| matches!(of, Scope::Function(_)));
        let is_type = !is_inside && source.kind(at) != Some(Kind::Sign(b'('));
        for (algorithm, function) in whole.algorithms(&says) {
            let size = size.filter(|_| algorithm.name == "RSA");
            out.push(Use {
                found: (algorithm.with(size), function),
                line,
                symbol: shortened(&symbol, MAX_NAME).into_owned(),
                caller: shortened(&caller, MAX_NAME).into_owned(),
                is_type,
                work: parameters
                    .as_ref()
                    .filter(|(name, _)| *name == algorithm.name)
                    .map_or_else(Box::default, |(_, work)| work.clone()),
            });
        }
        if out.len() > MAX_USES {
            break;
        }
    }
    for import in source.imports.values().flatten() {
        let says = says_of(&import.target);
        if !import.is_public || says.is_empty() {
            continue;
        }
        for found in whole.algorithms(&says) {
            out.push(Use {
                found,
                line: import.line,
                symbol: shortened(&import.target, MAX_NAME).into_owned(),
                caller: "self".to_owned(),
                is_type: true,
                work: Box::default(),
            });
        }
    }
    // In one function the more exact name is enough.
    let mut of: BTreeMap<&str, BTreeSet<Algorithm>> = BTreeMap::new();
    for found in &out {
        of.entry(&found.caller).or_default().insert(found.found.0);
    }
    let less = |found: &Use| {
        let mut others = of[&*found.caller].iter();
        // A cipher can be there by itself, and also as part of another.
        !PIECES.contains(&found.found.0.name)
            && others.any(|other| says_more(other, &found.found.0))
    };
    // Where code asks for it, the type of a field says nothing more.
    let asked = out.iter().filter(|found| !found.is_type);
    let asked: BTreeSet<Algorithm> = asked.map(|found| found.found.0).collect();
    let is_told = |found: &Use| found.is_type && asked.contains(&found.found.0);
    let keep: Vec<_> = out
        .iter()
        .map(|found| !less(found) && !is_told(found))
        .collect();
    let mut keep = keep.into_iter();
    out.retain(|_| keep.next().unwrap_or(true));
    out.sort_by(|a, b| (a.line, &a.symbol).cmp(&(b.line, &b.symbol)));
    Some(out)
}

/// What waits until every `Cargo.toml` is known, since that has the crate's name.
#[derive(Default, serde::Serialize, serde::Deserialize)]
pub(in crate::crypto) struct Later {
    /// By the folder it is in, with a slash at the end.
    #[serde(with = "crate::wire::path_keys")]
    manifests: BTreeMap<String, Manifest>,
    #[serde(with = "crate::wire::path_pairs")]
    uses: Vec<(String, Vec<Use>)>,
    /// Crates that may bring cryptography, and where each was first seen.
    #[serde(with = "crate::wire::path_values")]
    unknown: BTreeMap<String, String>,
}

impl Later {
    pub(in crate::crypto) fn absorb(&mut self, other: Self) {
        let Self {
            manifests,
            uses,
            unknown,
        } = other;
        self.manifests.extend(manifests);
        self.uses.extend(uses);
        for (name, path) in unknown {
            self.unknown.entry(name).or_insert(path);
        }
    }
}

#[derive(Default, serde::Serialize, serde::Deserialize)]
struct Manifest {
    package: String,
    library: Option<String>,
    /// The folder of the library's first file, with a slash at the end.
    #[serde(with = "crate::wire::path")]
    root: String,
    /// Programs with a path of their own.
    programs: Vec<(String, String)>,
}

/// More than anyone reads of one file.
const MAX_USES: usize = 20_000;
const HANDS_ON: &str =
    "hands on a cryptography crate under a name of its own, which is not followed into other files";
const RENAMED: &str = "gives a cryptography crate another name, which is not followed";

const BY_MACRO: &str =
    "has a macro that picks from a cryptography crate by what it is given, which is not followed";
const BY_NAME: &str = "asks OpenSSL for an algorithm by its name or number, which is not followed";
const INCLUDES: &str = "has another file put into its code, which is not followed";

/// Whether it is known what this crate has.
fn is_crate(name: &str) -> bool {
    PUBLIC_NAMES.crates.contains(name)
}

fn plain(name: &str) -> String {
    name.replace('-', "_")
}

pub(in crate::crypto) fn manifest(
    into: &mut Cryptography,
    file: &File,
) -> Result<(), &'static str> {
    let text = std::str::from_utf8(file.bytes).map_err(|_| "is not text")?;
    let mut manifest = Manifest {
        root: "src/".to_owned(),
        ..Manifest::default()
    };
    let (mut section, mut program) = ("", (String::new(), String::new()));
    let mut is_renamed = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            manifest.programs.push(std::mem::take(&mut program));
            section = line.trim_matches(['[', ']']).trim();
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim().trim_matches('"');
        let quoted = |text: &str| Some(text.split('"').nth(1)?.to_owned());
        let value_of = |name: &str| {
            let (_, rest) = value.split_once(name)?;
            quoted(rest.trim_start().strip_prefix('=')?)
        };
        match (section, key) {
            ("package", "name") => manifest.package = quoted(value).unwrap_or_default(),
            ("lib", "name") => manifest.library = quoted(value),
            ("lib", "path") => {
                let path = quoted(value).unwrap_or_default();
                let path = path.trim_start_matches("./");
                manifest.root = path[..path.rfind('/').map_or(0, |at| at + 1)].to_owned();
            }
            ("bin", "name") => program.0 = quoted(value).unwrap_or_default(),
            ("bin", "path") => program.1 = quoted(value).unwrap_or_default(),
            _ if section.contains("dependencies") => {
                let (name, is) = match key {
                    "package" => (
                        section.rsplit('.').next().unwrap_or_default(),
                        quoted(value),
                    ),
                    _ => (key, value_of("package")),
                };
                is_renamed |= is.is_some_and(|is| plain(&is) != plain(name) && may_be(&plain(&is)));
            }
            _ => {}
        }
    }
    manifest.programs.push(program);
    manifest
        .programs
        .retain(|(name, path)| !name.is_empty() && !path.is_empty());
    if is_renamed {
        into.missed(file.path, RENAMED);
    }
    let end = file.path.rfind('/').map_or(0, |at| at + 1);
    if !manifest.package.is_empty() && into.keep(file.path.len() + file.bytes.len()) {
        let folder = file.path[..end].to_owned();
        into.rust.manifests.insert(folder, manifest);
    }
    Ok(())
}

/// Whether a crate is known for cryptography, or is called like one.
fn may_be(name: &str) -> bool {
    is_known(name) || is_telling(name) || tls::is_crate(name)
}

fn is_telling(name: &str) -> bool {
    name.split('_').any(|part| TELLING.contains(&part))
}

pub(in crate::crypto) fn read(into: &mut Cryptography, file: &File) -> Result<(), &'static str> {
    const BROKEN: &str = "is Rust source that could not be taken apart";
    let text = std::str::from_utf8(file.bytes).map_err(|_| BROKEN)?;
    let tokens = tokens(text, file.budget).ok_or(BROKEN)?;
    let mut source = Source::new(tokens.all, file.budget);
    linux_kernel::read(into, file, &source).ok_or(crate::SPENT)?;
    let mut found = uses(&mut source).ok_or(crate::SPENT)?;
    if crate::crypto::libraries::own_source(file.path) {
        file.budget.spend(source.tokens.len()).ok_or(crate::SPENT)?;
        for pair in source.tokens.windows(2) {
            if let [Token {
                kind: Kind::Word(root),
                ..
            }, Token {
                kind: Kind::Path, ..
            }] = pair
            {
                crate::crypto::libraries::import(
                    into,
                    file,
                    crate::crypto::libraries::Kind::Cargo,
                    root,
                );
            }
        }
    }
    for import in source.imports.values().flatten() {
        let first = import.target.split("::").next().unwrap_or_default();
        crate::crypto::libraries::import(into, file, crate::crypto::libraries::Kind::Cargo, first);
        if is_telling(first) && !is_known(first) && !source.modules.contains(first) {
            // These re-exports have source paths only. Keep the warning for
            // imports outside the supported modules.
            if first == "pqcrypto" {
                file.budget.spend(import.target.len()).ok_or(crate::SPENT)?;
                if !says_of(&import.target).is_empty() {
                    continue;
                }
            }
            let unknown = &mut into.rust.unknown;
            unknown
                .entry(first.to_owned())
                .or_insert_with(|| file.path.to_owned());
        }
    }
    let hands_on = source.imports.values().flatten().any(|import| {
        let (first, rest) = import
            .target
            .split_once("::")
            .unwrap_or((&import.target, ""));
        let is_module = !rest.contains("::") && !rest.contains(|c: char| c.is_ascii_uppercase());
        import.is_public
            && (tls::is_crate(first)
                || is_module
                    && PUBLIC_NAMES.crates.contains(first)
                    && says_of(&import.target).is_empty()
                    && !NEUTRAL.contains(&rest)
                    && first != "rand")
    });
    connections(into, file, &source, &tokens.constants, &tokens.lines)?;
    // What is found besides stays, also when this takes too long.
    let tls = tls::read(into, file, &source);
    let includes = tokens.includes.then_some(INCLUDES);
    let hands_on = hands_on.then_some(HANDS_ON);
    for why in [hands_on, includes, source.open].into_iter().flatten() {
        into.missed(file.path, why);
    }
    for mark in marks::find(&tokens.constants, &[]) {
        let line = tokens.lines.partition_point(|(at, _)| *at <= mark.at);
        found.push(Use {
            found: (algorithm(mark.name).expect("marks have known names"), None),
            line: tokens.lines[line.saturating_sub(1)].1,
            symbol: format!("the constants of {}", mark.name),
            caller: String::new(),
            is_type: false,
            work: Box::default(),
        });
    }
    if found.len() > MAX_USES {
        found.truncate(MAX_USES);
        into.missed(file.path, super::MORE_PLACES);
    }
    let size = found.iter().map(|found| {
        size_of::<Use>() + found.symbol.len() + found.caller.len() + size_of_val(&*found.work)
    });
    if !into.keep(file.path.len() + size.sum::<usize>()) {
        return Err(super::MORE_PLACES);
    }
    if !found.is_empty() {
        into.rust.uses.push((file.path.to_owned(), found));
    }
    tls
}

/// Crates that bring TLS themselves, and use it if an address says so.
const CLIENTS: &[&str] = &[
    "attohttpc",
    "awc",
    "isahc",
    "minreq",
    "reqwest",
    "surf",
    "ureq",
];

/// Of the crate openssl, for one that connects and for one that others connect to.
const CLIENT: &[&str] = &["SslConnector", "connect", "tls_client"];
const SERVER: &[&str] = &["SslAcceptor", "tls_server"];
/// It can accept anything.
const ACCEPT: &[&str] = &["accept"];

/// Whether the method that begins here takes any certificate, which it does if all it
/// does is to say so. Nothing if it is only declared.
fn accepts(source: &Source, at: usize) -> Option<bool> {
    const WORDS: &[&str] = &[
        "Ok",
        "ServerCertVerified",
        "assertion",
        "client",
        "danger",
        "return",
        "rustls",
        "tokio_rustls",
        "verify",
    ];
    let (mut depth, mut inside, mut says, mut only) = (0_usize, false, false, true);
    for token in &source.tokens[at..] {
        if source.budget.spend(1).is_none() {
            break;
        }
        match token.kind {
            Kind::Sign(b'{') if depth == 0 => {
                inside = true;
                depth = 1;
            }
            Kind::Sign(b'(' | b'[' | b'{') => depth += 1,
            Kind::Sign(b')' | b']' | b'}') => {
                depth = depth.saturating_sub(1);
                if inside && depth == 0 {
                    return Some(says && only);
                }
            }
            Kind::Sign(b';') if depth == 0 => return None,
            Kind::Word(word) if inside => {
                says |= word == "assertion";
                only &= WORDS.contains(&word);
            }
            _ => {}
        }
    }
    Some(false)
}

/// Whether what `set_verify` is given asks for a certificate:
/// `SslVerifyMode::PEER | SslVerifyMode::FAIL_IF_NO_PEER_CERT`.
fn is_peer(source: &Source, at: usize) -> Option<bool> {
    let (mut peer, mut none) = (false, false);
    for at in at..at + 16 {
        match source.kind(at)? {
            Kind::Sign(b')' | b',') if peer != none => return Some(peer),
            Kind::Word("PEER") => peer = true,
            Kind::Word("NONE") => none = true,
            Kind::Word("SslVerifyMode" | "FAIL_IF_NO_PEER_CERT" | "CLIENT_ONCE")
            | Kind::Word("openssl" | "ssl" | "boring")
            | Kind::Path
            | Kind::Sign(b'|') => {}
            _ => return None,
        }
    }
    None
}

/// Whether the path that begins here is called, and makes or asks for a connection:
/// `ureq::get(…)`, `reqwest::blocking::Client::new()`. `start` is what its first word
/// stands for.
fn connects(source: &Source, at: usize, start: &str) -> bool {
    const TYPES: &[&str] = &[
        "Agent",
        "AgentBuilder",
        "Client",
        "ClientBuilder",
        "HttpClient",
        "HttpClientBuilder",
        "Request",
        "RequestBuilder",
        "Session",
    ];
    let mut path: Vec<&str> = start.split("::").collect();
    let mut at = at + 1;
    while path.len() < 16 && source.kind(at) == Some(Kind::Path) {
        // `Client::<A>::new()` and the like are no names.
        if let Some(Kind::Word(word)) = source.kind(at + 1) {
            path.push(word);
        }
        at += 2;
    }
    let is_lower = |name: &&str| name.starts_with(|c: char| c.is_ascii_lowercase());
    let Some((last, before)) = path.split_last() else {
        return false;
    };
    source.kind(at) == Some(Kind::Sign(b'('))
        && is_lower(last)
        && match before.last() {
            Some(of) => is_lower(of) || TYPES.contains(of),
            None => false,
        }
}

/// Whether an argument of the call that opens here is `true` or `false`, and nothing
/// else.
fn given(source: &Source, open: usize, wanted: usize) -> Option<bool> {
    let (mut depth, mut index, mut at) = (0_usize, 0, open + 1);
    while index < wanted {
        source.budget.spend(1)?;
        match source.kind(at)? {
            Kind::Sign(b'(' | b'[' | b'{') => depth += 1,
            Kind::Sign(b')' | b']' | b'}') => depth = depth.checked_sub(1)?,
            Kind::Sign(b',') if depth == 0 => index += 1,
            _ => {}
        }
        at += 1;
    }
    match (source.kind(at)?, source.kind(at + 1)?) {
        (Kind::Word("true"), Kind::Sign(b')' | b',')) => Some(true),
        (Kind::Word("false"), Kind::Sign(b')' | b',')) => Some(false),
        _ => None,
    }
}

/// The connections of a file that sends something with one of the [`CLIENTS`]. An address
/// isn't followed to where it is used: that one stands in the same file is enough.
fn connections(
    into: &mut Cryptography,
    file: &File,
    source: &Source,
    constants: &[u8],
    lines: &[(usize, u32)],
) -> Result<(), &'static str> {
    file.budget.spend(source.tokens.len()).ok_or(crate::SPENT)?;
    let imported = source.imports.values().flatten();
    let mut named = imported.map(|import| import.target.split("::").next().unwrap_or_default());
    let is_client = |name: &str| CLIENTS.contains(&name) && !source.modules.contains(name);
    let mut client = named.find(|name| is_client(name));
    let (mut sends, mut checks) = (false, Vec::new());
    // What a program does itself in place of the check of rustls.
    let (mut takes_own, mut has_own) = (false, false);
    let mut server = None;
    let has = |wanted: &[&str]| {
        let mut tokens = source.tokens.iter();
        tokens.any(|token| matches!(token.kind, Kind::Word(word) if wanted.contains(&word)))
    };
    for (at, token) in source.tokens.iter().enumerate() {
        let Kind::Word(word) = token.kind else {
            continue;
        };
        let after = |by: usize| source.kind(at + by);
        let before = at.checked_sub(1).and_then(|at| source.kind(at));
        let is_method = before == Some(Kind::Sign(b'.'));
        let in_path = before == Some(Kind::Path);
        if !is_method && !in_path {
            let imported = source.imports.get(word).into_iter().flatten();
            let imported = imported.map(|import| &*import.target);
            for start in imported.chain(is_client(word).then_some(word)) {
                file.budget.spend(start.len() + 8).ok_or(crate::SPENT)?;
                let first = start.split("::").next().unwrap_or_default();
                if let Some(known) = CLIENTS.iter().find(|name| **name == first) {
                    let connects = is_client(first) && connects(source, at, start);
                    sends |= connects;
                    client = client.or(connects.then_some(known));
                }
            }
        }
        if word == "verify_server_cert" && before == Some(Kind::Word("fn")) {
            match accepts(source, at) {
                Some(true) => checks.push((Checks::Off, token.line, word)),
                Some(false) => into.missed(file.path, MAYBE),
                None => continue,
            }
            has_own = true;
        }
        let is_option = match word {
            "DANGER_ACCEPT_INVALID_CERTS" => Some(Checks::Off),
            "DANGER_ACCEPT_INVALID_HOSTS" => Some(Checks::HostnameOff),
            _ => None,
        };
        // `SslOption::DANGER_ACCEPT_INVALID_CERTS` of isahc.
        if let Some(off) = is_option.filter(|_| in_path && client.is_some()) {
            checks.push((off, token.line, word));
        }
        let is_call = after(1) == Some(Kind::Sign(b'('));
        sends |= is_method && is_call && matches!(word, "send" | "execute" | "call");
        let is_call = is_call && (is_method || in_path);
        takes_own |= is_call
            && matches!(
                word,
                "with_custom_certificate_verifier" | "set_certificate_verifier"
            );
        // Of the crate openssl. What a server doesn't want to see is no check left out.
        let takes_function = matches!(word, "set_verify_callback" | "set_custom_verify_callback");
        if is_call && (word == "set_verify" || takes_function) {
            let (server, accepts) = *server.get_or_insert_with(|| {
                let client = has(CLIENT);
                (has(SERVER) && !client, has(ACCEPT) && !client)
            });
            if server {
                continue;
            }
            match is_peer(source, at + 2).filter(|_| is_method) {
                // The function has the last word on every certificate.
                Some(true) if takes_function => into.missed(file.path, MAYBE),
                Some(true) => {}
                Some(false) if accepts => into.missed(file.path, MAYBE),
                Some(false) => checks.push((Checks::Off, token.line, word)),
                None => into.missed(file.path, MAYBE),
            }
            continue;
        }
        if is_call && matches!(word, "set_verify_hostname" | "verify_hostname") {
            match given(source, at + 1, usize::from(in_path)) {
                Some(false) => checks.push((Checks::HostnameOff, token.line, word)),
                Some(true) => {}
                None => into.missed(file.path, MAYBE),
            }
            continue;
        }
        let off = match word {
            "danger_accept_invalid_certs" | "tls_danger_accept_invalid_certs"
            // Of ureq 3.
            | "disable_verification" => Checks::Off,
            "danger_accept_invalid_hostnames" | "tls_danger_accept_invalid_hostnames" => {
                Checks::HostnameOff
            }
            _ => continue,
        };
        // `ClientBuilder::danger_accept_invalid_certs(builder, true)`
        let value = match (is_method, in_path) {
            (true, _) if is_call => given(source, at + 1, 0),
            (_, true) if is_call => given(source, at + 1, 1),
            // Handed on for others to call, or with types before what it is given.
            (_, true) => None,
            (true, _) if after(1) == Some(Kind::Path) => None,
            _ => continue,
        };
        match value {
            Some(true) => checks.push((off, token.line, word)),
            Some(false) => {}
            None => into.missed(file.path, MAYBE),
        }
    }
    if takes_own && !has_own {
        into.missed(file.path, MAYBE);
    }
    let place = |line: u32, symbol: &str| Occurrence {
        evidence: Evidence::Source,
        location: file.path.to_owned(),
        line: Some(line),
        symbol: symbol.to_owned(),
        caller: None,
        source: None,
    };
    for (off, line, symbol) in checks {
        into.found_checked(off, place(line, symbol));
    }
    let Some(client) = client.filter(|_| sends) else {
        return Ok(());
    };
    let (mut any, mut last) = (false, 0);
    for (at, line) in lines {
        let text = &constants[(*at).min(constants.len())..];
        let is_tls = is_tls(text);
        any |= is_tls || text.starts_with(b"http:");
        if is_tls && last != *line {
            into.found_checked(Checks::Unseen, place(*line, client));
            last = *line;
        }
    }
    if !any {
        into.missed(file.path, ADDRESS);
    }
    Ok(())
}

/// The name of the crate that a file is in, and the modules it is in there.
fn place(manifests: &BTreeMap<String, Manifest>, path: &str) -> (String, Vec<String>) {
    let mut folder = path;
    let known = loop {
        let Some(at) = folder.trim_end_matches('/').rfind('/') else {
            break manifests.get_key_value("");
        };
        folder = &folder[..=at];
        if let Some(found) = manifests.get_key_value(folder) {
            break Some(found);
        }
    };
    let unknown = Manifest {
        package: "crate".to_owned(),
        root: "src/".to_owned(),
        ..Manifest::default()
    };
    let (folder, manifest) = known.map_or(("", &unknown), |(folder, of)| (&**folder, of));
    let file = &path[folder.len()..];
    // Without its manifest, what is before the last `src` can't be told.
    let file = match known {
        Some(_) => file,
        None => file.rfind("src/").map_or(file, |at| &file[at..]),
    };
    if let Some((name, _)) = manifest.programs.iter().find(|(_, path)| path == file) {
        return (plain(name), Vec::new());
    }
    let parts: Vec<_> = file.trim_end_matches(".rs").split('/').collect();
    let library = plain(manifest.library.as_deref().unwrap_or(&manifest.package));
    let modules = |parts: &[&str]| {
        let end = parts.len() - usize::from(matches!(parts.last(), Some(&"mod" | &"main")));
        parts[..end].iter().map(|part| (*part).to_owned()).collect()
    };
    match parts[..] {
        ["src", "main"] => return (plain(&manifest.package), Vec::new()),
        ["build"] => return ("build_script_build".to_owned(), Vec::new()),
        ["src", "bin", name, ref rest @ ..] => return (plain(name), modules(rest)),
        ["tests" | "examples" | "benches", name, ref rest @ ..] => {
            return (plain(name), modules(rest))
        }
        _ => {}
    }
    let file = file.strip_prefix(&*manifest.root).unwrap_or(file);
    let parts: Vec<_> = file.trim_end_matches(".rs").split('/').collect();
    match parts[..] {
        ["lib"] => (library, Vec::new()),
        ref parts => (library, modules(parts)),
    }
}

/// A caller with the names of its crate and modules in place of `crate`, `self`
/// and `super`.
fn spelled(caller: &str, name: &str, modules: &[String]) -> String {
    let mut out = String::new();
    for piece in caller.split_inclusive(['<', '>', ' ']) {
        let mut rest = piece;
        let mut depth = modules.len();
        let mut is_here = rest == "self";
        while let Some((first, after)) = rest.split_once("::") {
            match first {
                "crate" => depth = 0,
                "self" => {}
                "super" => depth = depth.saturating_sub(1),
                _ => break,
            }
            is_here = true;
            rest = after;
        }
        if is_here {
            out.push_str(name);
            for module in &modules[..depth] {
                out.push_str("::");
                out.push_str(module);
            }
            if rest != "self" {
                out.push_str("::");
            }
        }
        if rest != "self" {
            out.push_str(rest);
        }
    }
    out
}

pub(in crate::crypto) fn finish(into: &mut Cryptography) {
    let later = std::mem::take(&mut into.rust);
    for (path, uses) in later.uses {
        let (name, modules) = place(&later.manifests, &path);
        for of in uses {
            let caller = Some(spelled(&of.caller, &name, &modules)).filter(|c| !c.is_empty());
            let (algorithm, function) = of.found;
            into.found_with_work(
                algorithm,
                function,
                Occurrence {
                    evidence: Evidence::Source,
                    location: path.clone(),
                    line: Some(of.line),
                    symbol: of.symbol,
                    caller,
                    source: None,
                },
                of.work,
            );
        }
    }
    let own: BTreeSet<_> = later
        .manifests
        .values()
        .map(|of| plain(of.library.as_deref().unwrap_or(&of.package)))
        .collect();
    for (name, path) in later.unknown {
        if !own.contains(&name) {
            into.missed(
                &path,
                format!("uses a crate that may bring cryptography of its own: {name}"),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each algorithm that is found, with its line and who asks for it.
    fn found(source: &str) -> Vec<(String, u32, String)> {
        let budget = Budget::new(1 << 30);
        budget.begin(source.len());
        let tokens = tokens(source, &budget).unwrap();
        let uses = uses(&mut Source::new(tokens.all, &budget)).unwrap();
        let rows = uses.into_iter().map(|of| {
            let caller = spelled(&of.caller, "app", &["net".to_owned()]);
            (of.found.0.full_name(), of.line, caller)
        });
        let mut rows: Vec<_> = rows.collect();
        rows.sort();
        rows.dedup();
        rows
    }

    fn row(name: &str, line: u32, caller: &str) -> (String, u32, String) {
        (name.to_owned(), line, caller.to_owned())
    }

    #[test]
    fn a_use_has_its_line_and_its_caller() {
        let source = "use sha2::{Digest, Sha256};
            struct A;
            impl A {
                fn one(&self) { Sha256::digest(b\"x\"); }
            }
            impl crate::Hashes for A { fn two() { let _ = Sha256::new(); } }
            mod inner { fn three() { sha1::Sha1::digest(b\"\"); } }";
        assert_eq!(
            found(source),
            [
                row("SHA-1", 7, "app::net::inner::three"),
                row("SHA-256", 4, "<app::net::A>::one"),
                row("SHA-256", 6, "<app::net::A as app::Hashes>::two"),
            ]
        );
    }

    #[test]
    fn what_is_in_angle_brackets_belongs_to_the_type() {
        let source = "use hmac::{Hmac, Mac}; use sha2::Sha512;
            type Code = Hmac<Sha512>;
            fn f(key: &[u8]) { let mut mac = <Code as Mac>::new_from_slice(key); }
            fn g() { cbc::Encryptor::<aes::Aes256>::new(); }";
        let found = found(source);
        assert!(
            found.contains(&row("HMAC-SHA-512", 3, "app::net::f")),
            "{found:?}"
        );
        assert!(
            found.contains(&row("AES-CBC-256", 4, "app::net::g")),
            "{found:?}"
        );
        assert!(found.iter().all(|(name, ..)| name != "HMAC"), "{found:?}");
    }

    #[test]
    fn the_size_of_a_key_can_have_a_name() {
        let source = "const BITS: usize = 3_072;
            fn f() { rsa::RsaPrivateKey::new(&mut rng, BITS); }
            fn g() { openssl::rsa::Rsa::generate(0x800); }";
        let names: Vec<_> = found(source).into_iter().map(|row| row.0).collect();
        assert_eq!(names, ["RSA-2048", "RSA-3072"]);
    }

    #[test]
    fn a_name_counts_where_it_was_brought_in() {
        let source = "mod a { use sha1::Sha1 as Hash; fn f() { Hash::new(); } }
            mod b { use sha2::Sha256 as Hash; fn f() { Hash::new(); } }
            mod c { struct Sha256; fn f() { Sha256::new(); } }
            mod d { use ring::digest::*; fn f() { digest(&SHA384); } }";
        assert_eq!(
            found(source),
            [
                row("SHA-1", 1, "app::net::a::f"),
                row("SHA-256", 2, "app::net::b::f"),
                row("SHA-384", 4, "app::net::d::f"),
            ]
        );
    }

    #[test]
    fn comments_texts_and_methods_name_nothing() {
        let source = r##"// md5::compute(1)
            /* sha1::Sha1 /* in */ sha1::Sha1::new() */
            fn f<'a>(x: &'a str) { x.sha2(); let _ = ("md5::Md5", 'x', '\'', b'"', r#"sha1::Sha1"#); }
            use aes_gcm::aead::OsRng; fn g() { OsRng.fill(); }"##;
        assert_eq!(found(source), []);
    }

    #[test]
    fn a_file_can_begin_with_what_is_not_rust() {
        let code = "fn f() { md5::compute(1); }";
        for first in [
            "#!/usr/bin/env -S sh -c \"\n",
            "\u{feff}\n",
            "\u{feff}#!/bin/x '\n",
        ] {
            let row = [row("MD5", 2, "app::net::f")];
            assert_eq!(found(&format!("{first}{code}")), row, "{first}");
        }
        assert_eq!(
            found("#![doc = \"\n\"] use md5::compute;fn f(){compute(1)}").len(),
            1
        );
        assert_eq!(found(&format!("\u{feff}use md5::compute; {code}")).len(), 1);
    }

    #[test]
    fn a_crate_can_be_reached_through_another() {
        let source = "use aes_gcm::{aes::Aes192, AesGcm};
            fn f() { AesGcm::<Aes192, U12>::new(key); }
            use ring::signature; use signature::ED25519; fn g() { h(&ED25519); }";
        let names: Vec<_> = found(source).into_iter().map(|row| row.0).collect();
        assert_eq!(names, ["AES-GCM-192", "Ed25519"]);
    }

    #[test]
    fn a_file_belongs_to_a_crate_and_module() {
        let manifest = Manifest {
            package: "my-app".to_owned(),
            library: Some("core_of_it".to_owned()),
            root: "src/".to_owned(),
            programs: vec![("tool".to_owned(), "src/t.rs".to_owned())],
        };
        let manifests = [("a/".to_owned(), manifest)].into();
        for (path, expected) in [
            ("a/src/main.rs", "my_app"),
            ("a/src/lib.rs", "core_of_it"),
            ("a/src/t.rs", "tool"),
            ("a/src/x/mod.rs", "core_of_it::x"),
            ("a/src/x/y.rs", "core_of_it::x::y"),
            ("a/src/bin/z.rs", "z"),
            ("a/tests/it.rs", "it"),
            ("b/src/x.rs", "crate::x"),
        ] {
            let (name, modules) = place(&manifests, path);
            assert_eq!(spelled("self", &name, &modules), expected, "{path}");
        }
    }
}
