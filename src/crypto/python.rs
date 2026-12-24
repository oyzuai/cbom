//! Python programs and packages, from their source, which is what they are
//! shipped as. Every file is read by Python's own grammar, and names are then
//! followed through all files: from where `sha256` is written to the call that
//! asks `hashlib` for it.
//!
//! What a program asks for is told by the libraries that Python programs use for
//! cryptography. What is asked of one of them and isn't known here is reported,
//! and so is code that a program only makes when it runs.

mod ask;
mod flow;
mod lexer;
mod libraries;
mod module;
mod parser;

use super::{settings, Cryptography, File, Look};
use aho_corasick::AhoCorasick;
use flow::Program;
use module::{Builder, Module};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    rc::Rc,
    sync::LazyLock,
};

/// A text of a program by its number.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug)]
struct Sym(u32);

#[derive(Default)]
struct Names {
    numbers: HashMap<Rc<str>, Sym>,
    texts: Vec<Rc<str>>,
    size: usize,
}

impl Names {
    fn of(&mut self, text: &str) -> Sym {
        if let Some(known) = self.numbers.get(text) {
            return *known;
        }
        let number = Sym(self.texts.len() as u32);
        let text: Rc<str> = text.into();
        self.size += text.len() + 64;
        self.texts.push(text.clone());
        self.numbers.insert(text, number);
        number
    }

    fn text(&self, name: Sym) -> &str {
        &self.texts[name.0 as usize]
    }
}

/// What waits until all files are known.
#[derive(Default)]
pub(super) struct Later {
    names: Names,
    modules: Vec<Module>,
    /// Every name in the files that are only read for what others take from
    /// them: what they call isn't known.
    loose: HashSet<Sym>,
    /// The sources, to tell whether a compiled file is of one.
    sources: HashMap<String, Source>,
    /// Compiled files with the source that they say they are made from.
    compiled: Vec<(String, String, MadeFrom)>,
    /// Libraries for cryptography that a package needs, with who says so.
    needs: BTreeSet<(&'static str, String)>,
}

struct Source {
    length: usize,
    /// Its digest as each version of Python writes it into a compiled file.
    digests: [u64; HASHED_BY.len()],
}

/// What a compiled file says about its source.
enum MadeFrom {
    Length(usize),
    Digest { version: usize, digest: u64 },
}

/// The versions of Python from 3.8 on by the number that starts their compiled
/// files, and the rounds of SipHash that they take the digest of a source with.
const HASHED_BY: [(u16, usize); 7] = [
    (3413, 2),
    (3425, 2),
    (3439, 2),
    (3495, 1),
    (3531, 1),
    (3571, 1),
    (3627, 1),
];

/// Longer than any source that a person or a program writes for Python.
const MAX_SOURCE: usize = 8 << 20;
const DAMAGED: &str = "is not Python 3 that can be read";
const COMPILED: &str = "is compiled Python without its source, which is not read yet";
const FULL: &str = "is past the limit on how much Python is followed";

/// Whether the file is Python, also if its name doesn't say so.
pub(super) fn is_source(bytes: &[u8], extension: &str) -> bool {
    if matches!(extension, "py" | "pyw") {
        return true;
    }
    let line = bytes
        .split(|byte| *byte == b'\n')
        .next()
        .unwrap_or_default();
    line.starts_with(b"#!") && crate::contains(&line[..line.len().min(200)], b"python")
}

/// What installers and builders write about a package, beside its code.
pub(super) fn is_about_package(path: &str, bytes: &[u8]) -> bool {
    let mut parts = path.rsplit('/');
    let name = parts.next().unwrap_or_default().to_ascii_lowercase();
    let folder = parts.next().unwrap_or_default().to_ascii_lowercase();
    let folder = folder.as_str();
    if folder.ends_with(".dist-info") {
        return matches!(
            name.as_str(),
            "metadata" | "record" | "wheel" | "top_level.txt"
        );
    }
    if folder.ends_with(".egg-info") || folder == "egg-info" {
        return matches!(name.as_str(), "pkg-info" | "sources.txt" | "top_level.txt");
    }
    // A source package has one more, beside its code.
    name == "pkg-info" && bytes.starts_with(b"Metadata-Version:")
}

/// The libraries that the package needs and that ask for cryptography.
pub(super) fn needs(into: &mut Cryptography, file: &File) {
    let text = String::from_utf8_lossy(file.bytes);
    // The rest is a text for people.
    for line in text.lines().take_while(|line| !line.is_empty()) {
        let Some(need) = line.strip_prefix("Requires-Dist:") else {
            continue;
        };
        if need.contains("extra ==") || need.contains("extra==") {
            continue;
        }
        let is_name = |c: &char| c.is_ascii_alphanumeric() || "-_.".contains(*c);
        let name: String = need.trim().chars().take_while(is_name).collect();
        if let Some(library) = libraries::provided_by(&name) {
            into.python.needs.insert((library, file.path.to_owned()));
        }
    }
}

/// A compiled file says from which source it was made, by its digest or by how
/// long it was.
pub(super) fn compiled(into: &mut Cryptography, file: &File) -> Look {
    let (folder, name) = file.path.rsplit_once('/').unwrap_or(("", file.path));
    let source = folder.strip_suffix("__pycache__").and_then(|folder| {
        let stem = name.split('.').next()?;
        Some(format!("{folder}{stem}.py"))
    });
    match (source, made_from(file.bytes)) {
        (Some(source), Some(made)) if into.keep(file.path.len() + source.len() + 64) => {
            into.python
                .compiled
                .push((file.path.to_owned(), source, made));
            Ok(())
        }
        _ => Err(COMPILED.into()),
    }
}

fn made_from(bytes: &[u8]) -> Option<MadeFrom> {
    let (start, _) = bytes.split_first_chunk::<16>()?;
    let field = |at: usize| u32::from_le_bytes([0, 1, 2, 3].map(|next| start[at + next]));
    if field(4) == 0 {
        return Some(MadeFrom::Length(field(12) as usize));
    }
    // The first bit says that a digest follows, and the second one whether
    // Python looks at it.
    let version = HASHED_BY
        .iter()
        .position(|(number, _)| magic(*number) == field(0))?;
    (field(4) & !2 == 1).then(|| MadeFrom::Digest {
        version,
        digest: u64::from(field(12)) << 32 | u64::from(field(8)),
    })
}

/// The number of a version as a compiled file starts with it.
fn magic(number: u16) -> u32 {
    let [low, high] = number.to_le_bytes();
    u32::from_le_bytes([low, high, b'\r', b'\n'])
}

/// SipHash with that many rounds for each word, and two more at the end.
fn sip_hash(rounds: usize, key: u64, bytes: &[u8]) -> u64 {
    let mut v = [
        key ^ 0x736f_6d65_7073_6575,
        0x646f_7261_6e64_6f6d,
        key ^ 0x6c79_6765_6e65_7261,
        0x7465_6462_7974_6573_u64,
    ];
    let mix = |v: &mut [u64; 4], rounds: usize| {
        for _ in 0..rounds {
            v[0] = v[0].wrapping_add(v[1]);
            v[1] = v[1].rotate_left(13) ^ v[0];
            v[0] = v[0].rotate_left(32);
            v[2] = v[2].wrapping_add(v[3]);
            v[3] = v[3].rotate_left(16) ^ v[2];
            v[0] = v[0].wrapping_add(v[3]);
            v[3] = v[3].rotate_left(21) ^ v[0];
            v[2] = v[2].wrapping_add(v[1]);
            v[1] = v[1].rotate_left(17) ^ v[2];
            v[2] = v[2].rotate_left(32);
        }
    };
    let (words, rest) = bytes.as_chunks::<8>();
    let mut last = [0; 8];
    last[..rest.len()].copy_from_slice(rest);
    last[7] = bytes.len() as u8;
    for word in words.iter().chain([&last]) {
        let word = u64::from_le_bytes(*word);
        v[3] ^= word;
        mix(&mut v, rounds);
        v[0] ^= word;
    }
    v[2] ^= 0xff;
    mix(&mut v, rounds + 2);
    v[0] ^ v[1] ^ v[2] ^ v[3]
}

/// The text of a source, whatever it is written in. Encodings in which a byte of
/// ASCII can be a part of another letter could hide what is there.
fn decoded(bytes: &[u8]) -> Result<String, String> {
    let bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    let declared = bytes.split(|byte| *byte == b'\n').take(2).find_map(|line| {
        let line = String::from_utf8_lossy(line.trim_ascii_start());
        let line = line.strip_prefix('#')?;
        let after = &line[line.find("coding")? + "coding".len()..];
        let after = after.strip_prefix([':', '='])?.trim_start();
        let is_name = |c: &char| c.is_ascii_alphanumeric() || "-_.".contains(*c);
        let name: String = after.chars().take_while(is_name).collect();
        Some(name.to_ascii_lowercase().replace('_', "-"))
    });
    let name = declared.unwrap_or_else(|| "utf-8".to_owned());
    let text = match name.as_str() {
        "utf-8" | "utf8" | "utf-8-sig" | "u8" => std::str::from_utf8(bytes).ok().map(str::to_owned),
        "ascii" | "us-ascii" | "latin-1" | "latin1" | "l1" | "koi8-r" | "koi8-u" => {
            Some(bytes.iter().copied().map(char::from).collect())
        }
        name if ["iso-8859-", "iso8859-", "cp125", "windows-125"]
            .iter()
            .any(|start| name.starts_with(start)) =>
        {
            Some(bytes.iter().copied().map(char::from).collect())
        }
        _ => return Err("is written in an encoding that is not read".to_owned()),
    };
    text.filter(|text| !text.contains('\0'))
        .ok_or_else(|| DAMAGED.to_owned())
}

/// Python takes some letters for others, so that a name can be `hashlib` and
/// look like it, and still have none of its letters.
fn has_double_letters(text: &str) -> bool {
    text.chars().any(|letter| {
        matches!(letter, '\u{aa}' | '\u{ba}' | '\u{17f}' | '\u{1d2c}'..='\u{1d6a}'
            | '\u{2071}'..='\u{209c}' | '\u{2100}'..='\u{2188}' | '\u{2c7c}' | '\u{2c7d}'
            | '\u{fb00}'..='\u{fb06}' | '\u{ff21}'..='\u{ff5a}' | '\u{1d400}'..='\u{1d7ff}')
    })
}

/// Whether anything in it could be about cryptography, or about code that is only
/// made when it runs. A file without any of these words is only read for the
/// names that others take from it.
fn names_cryptography(text: &str) -> bool {
    static WORDS: LazyLock<AhoCorasick> = LazyLock::new(|| {
        AhoCorasick::builder()
            .ascii_case_insensitive(true)
            .build([
                "hashlib",
                "hashes",
                "hasher",
                "hash_",
                "_hash",
                "hmac",
                "md5",
                "md4",
                "md2",
                "sha1",
                "sha2",
                "sha3",
                "sha5",
                "sha_",
                "shake",
                "blake",
                "ripemd",
                "crypt",
                "cipher",
                "aes",
                "rsa",
                "dsa",
                "ecdh",
                "25519",
                "ed448",
                "x448",
                "ssl",
                "tls",
                "nacl",
                "sodium",
                "jwt",
                "jws",
                "jwe",
                "jose",
                "paramiko",
                "ssh",
                "passlib",
                "argon",
                "pbkdf",
                "hkdf",
                "kdf",
                "secrets",
                "fernet",
                "itsdangerous",
                "otp",
                "gnupg",
                "pgp",
                "kyber",
                "ml-kem",
                "mlkem",
                "ml-dsa",
                "mldsa",
                "dilithium",
                "oqs",
                "salsa",
                "chacha",
                "poly1305",
                "s256",
                "s384",
                "s512",
                "uuid3",
                "uuid5",
                "rc4",
                "arc4",
                "arc2",
                "pydes",
                "des3",
                "triple",
                "blowfish",
                "secp",
                "p-256",
                "nist",
                "tink",
                "ecies",
                "keccak",
                "certif",
                "signing",
                "d76aa478",
                "5a827999",
                "428a2f98",
                "243f6a88",
                "8000000080008008",
                "0x77",
                "32-byte k",
                "exec(",
                "exec (",
                "eval(",
                "eval (",
                "__import__",
                "import_module",
                "__dict__",
            ])
            .expect("a few fixed words")
    });
    WORDS.is_match(text)
}

pub(super) fn read(into: &mut Cryptography, file: &File) -> Look {
    let text = decoded(file.bytes)?;
    source(into, file, &text)?;
    let path = file.path.to_owned();
    let known = Source {
        length: file.bytes.len(),
        digests: HASHED_BY
            .map(|(number, rounds)| sip_hash(rounds, u64::from(magic(number)), file.bytes)),
    };
    into.python.sources.insert(path, known);
    Ok(())
}

/// The code of a notebook is a program from its first cell to its last.
pub(super) fn notebook(into: &mut Cryptography, file: &File) -> Look {
    const WRONG: &str = "is not a notebook that can be read";
    let book: Value = serde_json::from_slice(file.bytes).map_err(|_| WRONG)?;
    let language = book["metadata"]["kernelspec"]["language"]
        .as_str()
        .or_else(|| book["metadata"]["language_info"]["name"].as_str());
    if language.is_some_and(|language| !language.eq_ignore_ascii_case("python")) {
        return Err("is a notebook in a language that is not read yet".into());
    }
    let mut text = String::new();
    let mut other = false;
    for cell in book["cells"].as_array().ok_or(WRONG)? {
        if cell["cell_type"] != "code" {
            continue;
        }
        let whole = match &cell["source"] {
            Value::String(whole) => whole.clone(),
            Value::Array(lines) => lines.iter().filter_map(Value::as_str).collect(),
            _ => return Err(WRONG.into()),
        };
        if whole.trim_start().starts_with("%%") {
            other = true;
            continue;
        }
        for line in whole.lines() {
            // Commands for the notebook, and for a shell.
            let command = line.trim_start().starts_with(['%', '!', '?']) || line.ends_with('?');
            if command {
                other |= settings::word(line.as_bytes()).is_some();
                // A block has to have something in it.
                let blanks = line.len() - line.trim_start().len();
                text.push_str(&line[..blanks]);
                text.push_str("pass");
            } else {
                text.push_str(line);
            }
            text.push('\n');
        }
    }
    if other {
        into.missed(file.path, "is a notebook with commands that are not read");
    }
    source(into, file, &text)
}

fn source(into: &mut Cryptography, file: &File, text: &str) -> Look {
    if text.len() > MAX_SOURCE {
        return Err("is more Python in one file than is read".into());
    }
    let tokens = lexer::tokens(text).map_err(|_| DAMAGED)?;
    let mut words = tokens
        .iter()
        .filter(|token| token.kind == lexer::Kind::Name);
    if !text.is_ascii()
        && words.any(|word| has_double_letters(&text[word.start as usize..word.end as usize]))
    {
        into.missed(
            file.path,
            "has letters that Python takes for others, so a name in it may not be told",
        );
    }
    let names = &mut into.python.names;
    let before = names.size + into.python.loose.len() * 2 * size_of::<Sym>();
    let body = parser::parse(text, &tokens, names).map_err(|_| DAMAGED)?;
    let light = !names_cryptography(text);
    if light {
        let words = tokens
            .iter()
            .filter(|token| token.kind == lexer::Kind::Name);
        let words = words.map(|word| names.of(&text[word.start as usize..word.end as usize]));
        into.python.loose.extend(words);
    }
    drop(tokens);
    let mut parts: Vec<_> = file.path.split('/').map(str::to_owned).collect();
    let last = parts.pop().unwrap_or_default();
    let stem = last.rsplit_once('.').map_or(&*last, |(stem, _)| stem);
    let is_package = stem == "__init__";
    if !is_package {
        parts.push(stem.to_owned());
    }
    let is_installed = |part: &String| {
        matches!(
            part.as_str(),
            "site-packages" | "dist-packages" | "_vendor" | "vendored"
        ) || part.strip_prefix("python").is_some_and(|version| {
            version.contains('.') && version.starts_with(|c: char| c.is_ascii_digit())
        })
    };
    let known = |part: &String| {
        !into.packages.is_empty()
            && into
                .packages
                .contains(&part.to_lowercase().replace('_', "-"))
    };
    let folders = &parts[..parts.len().saturating_sub(usize::from(!is_package))];
    let installed = folders.iter().any(|part| is_installed(part) || known(part));
    let module = Module {
        path: file.path.to_owned(),
        parts,
        is_package,
        installed,
        nodes: Vec::new(),
        lists: Vec::new(),
        calls: Vec::new(),
        scopes: Vec::new(),
        defs: HashMap::new(),
        stars: Vec::new(),
        imports: Vec::new(),
        mentions: Vec::new(),
        constants: Vec::new(),
        runs: Vec::new(),
    };
    let module = Builder::new(module, names, light).file(body);
    let after = into.python.names.size + into.python.loose.len() * 2 * size_of::<Sym>();
    let size = module.size() + after - before;
    if !into.keep(size) {
        return Err(FULL.into());
    }
    into.python.modules.push(module);
    Ok(())
}

/// What all files together ask for.
pub(super) fn finish(into: &mut Cryptography) {
    let mut later = std::mem::take(&mut into.python);
    for (path, source, made) in &later.compiled {
        let is_of = |source: &Source| match *made {
            MadeFrom::Length(length) => source.length == length,
            MadeFrom::Digest { version, digest } => source.digests[version] == digest,
        };
        if !later.sources.get(source).is_some_and(is_of) {
            into.missed(path, COMPILED);
        }
    }
    if later.modules.is_empty() && later.needs.is_empty() {
        return;
    }
    let modules = std::mem::take(&mut later.modules);
    // The code of a library is mostly in files that aren't Python.
    let packages: HashSet<&[String]> = modules
        .iter()
        .filter(|module| module.is_package)
        .map(|module| &module.parts[..])
        .collect();
    let mut offered: BTreeMap<&str, Vec<&[String]>> = BTreeMap::new();
    for module in &modules {
        let Some((name, folder)) = module.parts.split_last() else {
            continue;
        };
        if module.is_package && libraries::is_library(name) && !packages.contains(folder) {
            if !offered.contains_key(&**name) {
                into.missed(&module.path, super::LIBRARY);
            }
            offered.entry(name).or_default().push(&module.parts);
        }
    }
    for (library, path) in &later.needs {
        if !offered.contains_key(library) {
            into.missed(
                path,
                format!("needs the cryptography library {library}, which is not in the artifact"),
            );
        }
    }
    let offered: Vec<_> = offered.into_values().flatten().collect();
    let program = Program::new(&modules, &mut later.names, later.loose);
    ask::everything(into, program, &offered);
}
