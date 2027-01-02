//! Direct names in Zig 0.17.1 lib/std/crypto.zig and in unstripped builds.
//! No Zig code, including comptime expressions, runs during a scan.

use super::{
    algorithms::{named, tls, Algorithm},
    native::{self, Meaning},
    Cryptography, Evidence, File, Occurrence, SourceCall,
};
use std::collections::{HashMap, HashSet};

const LIMIT: &str = "has more Zig source than could be followed";
const OPEN: &str = "selects cryptography in Zig that could not be followed";
const DAMAGED: &str = "has incomplete or unreadable Zig source";

/// Never display arbitrary compiler-generated generic arguments.
pub(super) fn linked(symbol: &str) -> Option<(Algorithm, &'static str)> {
    let name = symbol.strip_prefix("crypto.")?;
    if name.len() > 512 {
        return None;
    }
    let (algorithm, label) =
        if name.starts_with("aes_gcm.AesGcm(crypto.aes.") && name.contains(".Aes256).") {
            (
                named("AES-GCM")?.with(Some("256")),
                "crypto.aes_gcm.Aes256Gcm",
            )
        } else if name.starts_with("aes_gcm.AesGcm(crypto.aes.") && name.contains(".Aes128).") {
            (
                named("AES-GCM")?.with(Some("128")),
                "crypto.aes_gcm.Aes128Gcm",
            )
        } else if name.starts_with("25519.ed25519.Ed25519.") {
            (named("Ed25519")?, "crypto.25519.ed25519.Ed25519")
        } else if name.starts_with("25519.x25519.X25519.") {
            (named("X25519")?, "crypto.25519.x25519.X25519")
        } else if name.starts_with("argon2.") {
            (named("Argon2")?, "crypto.argon2")
        } else if name.starts_with("ml_kem.Kyber(.{") {
            let (_, args) = name.split_once(".ml_kem = true, .k = ")?;
            match args.split_once(',')?.0 {
                "2" => (named("ML-KEM-512")?, "crypto.ml_kem.MLKem512"),
                "3" => (named("ML-KEM-768")?, "crypto.ml_kem.MLKem768"),
                "4" => (named("ML-KEM-1024")?, "crypto.ml_kem.MLKem1024"),
                _ => return None,
            }
        } else if name.starts_with("sha2.Sha2x32(") && name.contains("},256).") {
            (named("SHA-256")?, "crypto.sha2.Sha256")
        } else {
            return None;
        };
    Some((algorithm, label))
}

fn choice(path: &str) -> Option<Algorithm> {
    let family = path.strip_prefix("std.crypto.")?;
    if family == "tls.Client.init" {
        return Some(tls());
    }
    let (ty, method) = family.rsplit_once('.')?;
    let supported = match family.split('.').next()? {
        "hash" => matches!(method, "hash" | "init" | "initKdf" | "initContext"),
        "aead" => matches!(method, "encrypt" | "decrypt"),
        "sign" => matches!(
            method,
            "generate" | "generateDeterministic" | "fromBytes" | "sign" | "verify"
        ),
        "dh" => matches!(
            method,
            "generate" | "generateDeterministic" | "scalarmult" | "recoverPublicKey"
        ),
        "kem" => matches!(
            method,
            "generate" | "generateDeterministic" | "fromBytes" | "encaps" | "decaps"
        ),
        "pwhash" => matches!(method, "kdf" | "strHash" | "strVerify" | "hash" | "verify"),
        _ => false,
    };
    if !supported {
        return None;
    }
    let ty = ty
        .strip_suffix(".KeyPair")
        .or_else(|| ty.strip_suffix(".PublicKey"))
        .unwrap_or(ty);
    let name = match ty {
        "hash.Md5" => "MD5",
        "hash.Sha1" => "SHA-1",
        "hash.sha2.Sha224" => "SHA-224",
        "hash.sha2.Sha256" => "SHA-256",
        "hash.sha2.Sha384" => "SHA-384",
        "hash.sha2.Sha512" => "SHA-512",
        "hash.sha3.Sha3_224" => "SHA3-224",
        "hash.sha3.Sha3_256" => "SHA3-256",
        "hash.sha3.Sha3_384" => "SHA3-384",
        "hash.sha3.Sha3_512" => "SHA3-512",
        "hash.sha3.Shake128" => "SHAKE128",
        "hash.sha3.Shake256" => "SHAKE256",
        "hash.Blake3" => "BLAKE3",
        "hash.blake2.Blake2b256" | "hash.blake2.Blake2b512" => "BLAKE2b",
        "hash.blake2.Blake2s256" => "BLAKE2s",
        "aead.aes_gcm.Aes128Gcm" => return Some(named("AES-GCM")?.with(Some("128"))),
        "aead.aes_gcm.Aes256Gcm" => return Some(named("AES-GCM")?.with(Some("256"))),
        "aead.chacha_poly.ChaCha20Poly1305" => "ChaCha20-Poly1305",
        "aead.chacha_poly.XChaCha20Poly1305" => "XChaCha20-Poly1305",
        "sign.Ed25519" => "Ed25519",
        "dh.X25519" => "X25519",
        "kem.ml_kem.MLKem512" => "ML-KEM-512",
        "kem.ml_kem.MLKem768" => "ML-KEM-768",
        "kem.ml_kem.MLKem1024" => "ML-KEM-1024",
        "pwhash.argon2" => "Argon2",
        "pwhash.scrypt" => "scrypt",
        "pwhash.bcrypt" => "bcrypt",
        _ => return None,
    };
    named(name)
}

#[derive(Clone, Copy)]
struct Token<'a> {
    text: &'a str,
    line: u32,
}

fn tokens(source: &str) -> Result<Vec<Token<'_>>, &'static str> {
    let bytes = source.as_bytes();
    let mut out = Vec::new();
    let (mut i, mut line) = (0, 1);
    while let Some(&b) = bytes.get(i) {
        if b.is_ascii_whitespace() {
            line += u32::from(b == b'\n');
            i += 1;
            continue;
        }
        let start = i;
        i += 1;
        if matches!(b, b'/' | b'\\') && bytes.get(i) == Some(&b) {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        } else if matches!(b, b'"' | b'\'') {
            loop {
                let c = *bytes.get(i).ok_or(DAMAGED)?;
                i += 1;
                if c == b {
                    break;
                }
                if c == b'\n' {
                    return Err(DAMAGED);
                }
                if c == b'\\' {
                    i += 1;
                }
            }
        } else if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'@') {
            while bytes
                .get(i)
                .is_some_and(|c| c.is_ascii_alphanumeric() || *c == b'_')
            {
                i += 1;
            }
        } else if !b.is_ascii() {
            return Err(DAMAGED);
        }
        if out.len() == 500_000 {
            return Err(LIMIT);
        }
        out.push(Token {
            text: &source[start..i],
            line,
        });
    }
    Ok(out)
}

fn word<'a>(all: &[Token<'a>], i: usize) -> &'a str {
    all.get(i).map_or("", |t| t.text)
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Origin {
    #[default]
    Other,
    Standard,
    Hmac,
    Shadow,
}

#[derive(Default)]
struct Alias {
    path: String,
    origin: Origin,
}

impl AsRef<str> for Alias {
    fn as_ref(&self) -> &str {
        &self.path
    }
}

type Aliases<'a> = Vec<HashMap<&'a str, Alias>>;

fn path<T: AsRef<str>>(
    all: &[Token],
    i: usize,
    aliases: &[HashMap<&str, T>],
) -> Option<(String, usize)> {
    let first = word(all, i);
    let (mut name, mut end) = if first == "@import"
        && word(all, i + 1) == "("
        && word(all, i + 2) == "\"std\""
        && word(all, i + 3) == ")"
    {
        ("std".to_owned(), i + 4)
    } else {
        let value = aliases
            .iter()
            .rev()
            .find_map(|scope| scope.get(first))?
            .as_ref();
        if value.is_empty() {
            return None;
        }
        (value.to_owned(), i + 1)
    };
    while word(all, end) == "." && !word(all, end + 1).is_empty() {
        let next = word(all, end + 1);
        if next == "@"
            || name.len() + next.len() > 192
            || !next.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
        {
            return Some((String::new(), end));
        }
        name.push('.');
        name.push_str(next);
        end += 2;
    }
    Some((name, end))
}

// These operations require a direct file-level standard library import
// and, optionally, one alias of its signing namespace. Keep the roots
// separate from general aliases so a type or method alias cannot qualify.
struct Namespaces<'a> {
    roots: HashMap<&'a str, String>,
    ambiguous: HashSet<&'a str>,
}

fn namespaces<'a>(
    file: &File,
    all: &[Token<'a>],
    entries: &[usize],
) -> Result<Namespaces<'a>, &'static str> {
    let at = |i| word(all, i);
    let mut bindings = HashMap::new();
    for &i in entries {
        let start = value(all, i);
        if at(i) != "const" || at(start - 1) != "=" || at(i + 1) == "_" {
            continue;
        }
        let direct = (start..start + 5)
            .map(at)
            .eq(["@import", "(", "\"std\"", ")", ";"]);
        let sign = (start + 1..start + 6)
            .map(at)
            .eq([".", "crypto", ".", "sign", ";"]);
        if direct || sign {
            file.budget.spend(192).ok_or(LIMIT)?;
            bindings.insert(at(i + 1), i);
        }
    }

    let mut roots = HashMap::new();
    let mut ambiguous = HashSet::new();
    if bindings.is_empty() {
        return Ok(Namespaces { roots, ambiguous });
    }
    // Require every other spelling to be a dotted use or a member.
    // This excludes parameters, captures and rebindings without guessing
    // where a function signature ends. Escaped identifiers can alias names.
    file.budget
        .spend(all.len() + file.bytes.len())
        .ok_or(LIMIT)?;
    for (i, token) in all.iter().enumerate() {
        if token.text == "@" && at(i + 1).starts_with('"') {
            ambiguous.extend(bindings.keys().copied());
            break;
        }
        if let Some(&index) = bindings.get(token.text) {
            if i != index + 1 && at(i + 1) != "." && (i == 0 || at(i - 1) != ".") {
                ambiguous.insert(token.text);
            }
        }
    }
    for (&name, &i) in &bindings {
        let base = at(value(all, i));
        if base == "@import" {
            roots.insert(name, "std".to_owned());
        } else if bindings
            .get(base)
            .is_some_and(|&j| at(value(all, j)) == "@import")
        {
            roots.insert(name, "std.crypto.sign".to_owned());
            if ambiguous.contains(base) {
                ambiguous.insert(name);
            }
        }
    }
    Ok(Namespaces { roots, ambiguous })
}

fn hmac(ty: &str) -> Option<Algorithm> {
    named(match ty {
        "auth.hmac.HmacMd5" => "HMAC-MD5",
        "auth.hmac.HmacSha1" => "HMAC-SHA-1",
        "auth.hmac.sha2.HmacSha224" => "HMAC-SHA-224",
        "auth.hmac.sha2.HmacSha256" => "HMAC-SHA-256",
        "auth.hmac.sha2.HmacSha384" => "HMAC-SHA-384",
        "auth.hmac.sha2.HmacSha512" => "HMAC-SHA-512",
        _ => return None,
    })
}

impl Namespaces<'_> {
    fn operation(&self, all: &[Token], i: usize) -> Option<(String, usize, Algorithm)> {
        if !matches!(word(all, i + 2), "crypto" | "mldsa" | "ecdsa")
            || !self.roots.contains_key(word(all, i))
        {
            return None;
        }
        let (raw, end) = path(all, i, std::slice::from_ref(&self.roots))?;
        if word(all, end) != "(" {
            return None;
        }
        let (ty, method) = raw.strip_prefix("std.crypto.")?.rsplit_once('.')?;
        let algorithm = match method {
            "create" | "init" => hmac(ty)?,
            "generate" | "generateDeterministic" => match ty.strip_suffix(".KeyPair")? {
                "sign.mldsa.MLDSA44" => named("ML-DSA-44")?,
                "sign.mldsa.MLDSA65" => named("ML-DSA-65")?,
                "sign.mldsa.MLDSA87" => named("ML-DSA-87")?,
                "sign.ecdsa.EcdsaP256Sha256" | "sign.ecdsa.EcdsaP256Sha3_256" => {
                    named("ECDSA")?.with(Some("P-256"))
                }
                "sign.ecdsa.EcdsaP384Sha384" | "sign.ecdsa.EcdsaP384Sha3_384" => {
                    named("ECDSA")?.with(Some("P-384"))
                }
                "sign.ecdsa.EcdsaSecp256k1Sha256" | "sign.ecdsa.EcdsaSecp256k1Sha256oSha256" => {
                    named("ECDSA-secp256k1")?
                }
                _ => return None,
            },
            _ => return None,
        };
        Some((raw, end, algorithm))
    }
}

fn include(all: &[Token]) -> bool {
    all.windows(4).any(|w| {
        w[0].text == "@cInclude"
            && w[1].text == "("
            && w[3].text == ")"
            && [
                "\"openssl/",
                "\"sodium.h\"",
                "\"sodium/",
                "\"mbedtls/",
                "\"wolfssl/",
            ]
            .iter()
            .any(|prefix| w[2].text.starts_with(prefix))
    })
}

fn value(all: &[Token], i: usize) -> usize {
    let at = |j| word(all, j);
    if at(i + 2) == ":" && at(i + 3) == "type" && at(i + 4) == "=" {
        i + 5
    } else {
        i + 3
    }
}

fn bind<'a>(
    file: &File,
    all: &[Token<'a>],
    i: usize,
    scopes: &mut Aliases<'a>,
    open: &mut bool,
) -> Result<(), &'static str> {
    let at = |j| word(all, j);
    let value = value(all, i);
    let mut alias = Alias::default();
    if at(value) == "@cImport" {
        let scope = all[value..]
            .iter()
            .take(128)
            .take_while(|t| t.text != "}")
            .count();
        file.budget.spend(scope).ok_or(LIMIT)?;
        if include(&all[value..value + scope]) {
            alias.path = "C".to_owned();
        } else {
            *open = true;
        }
    } else if let Some((name, end)) = path(all, value, scopes) {
        if at(end) == ";" && at(i) == "const" {
            let direct_std = at(value) == "@import";
            if direct_std && name == "std" {
                alias.origin = Origin::Standard;
            } else if name.strip_prefix("std.crypto.").and_then(hmac).is_some()
                && (direct_std
                    || scopes
                        .iter()
                        .rev()
                        .find_map(|scope| scope.get(at(value)))
                        .is_some_and(|base| base.origin == Origin::Standard))
            {
                alias.origin = Origin::Hmac;
            }
            alias.path = name;
        } else if name == "std.http.Client" {
            alias.path = name;
        }
    }
    file.budget
        .spend(alias.path.len() + scopes.len() + 64)
        .ok_or(LIMIT)?;
    scopes.last_mut().unwrap().insert(at(i + 1), alias);
    Ok(())
}

// File and container declarations are visible before their spelling. Function
// locals instead enter scope at the statement that declares them.
fn declarations(file: &File, all: &[Token]) -> Result<HashMap<usize, Vec<usize>>, &'static str> {
    file.budget
        .spend(file.bytes.len() + 8 * all.len())
        .ok_or(LIMIT)?;
    let mut result = HashMap::<usize, Vec<usize>>::new();
    let mut stack = vec![Some(0)];
    let mut parameters = Vec::new();
    let mut container = false;
    let mut count = 0;
    for (i, t) in all.iter().enumerate() {
        match t.text {
            "{" => {
                if stack.len() == 64 {
                    return Err(LIMIT);
                }
                stack.push(container.then_some(i + 1));
            }
            "}" => {
                stack.pop();
                if stack.is_empty() {
                    return Err(DAMAGED);
                }
            }
            "const" | "var" if matches!(word(all, i + 2), "=" | ":") => {
                count += 1;
                if count > 32_768 {
                    return Err(LIMIT);
                }
                if let Some(&Some(scope)) = stack.last() {
                    result.entry(scope).or_default().push(i);
                }
            }
            _ => {}
        }
        // A tagged container can have parameters before its opening brace.
        container = match t.text {
            "struct" | "union" | "enum" | "opaque" => true,
            "(" => {
                if parameters.len() == 64 {
                    return Err(LIMIT);
                }
                parameters.push(container);
                false
            }
            ")" => parameters.pop().unwrap_or(false),
            _ => false,
        };
    }
    Ok(result)
}

// A direct alias depends on at most one other declaration. Consume each
// dependency once, innermost first, without recursing on user input.
fn resolve<'a>(
    file: &File,
    all: &[Token<'a>],
    entries: Option<Vec<usize>>,
    scopes: &mut Aliases<'a>,
    open: &mut bool,
) -> Result<(), &'static str> {
    let Some(entries) = entries else {
        return Ok(());
    };
    file.budget.spend(96 * entries.len()).ok_or(LIMIT)?;
    let mut pending: HashMap<_, _> = entries.iter().map(|&i| (word(all, i + 1), i)).collect();
    let mut chain = Vec::new();
    for i in entries {
        let mut next = pending.remove(word(all, i + 1));
        while let Some(index) = next {
            chain.push(index);
            next = pending.remove(word(all, value(all, index)));
        }
        while let Some(index) = chain.pop() {
            bind(file, all, index, scopes, open)?;
        }
    }
    Ok(())
}

struct Function<'a> {
    name: &'a str,
    end: usize,
    parameters: Vec<(usize, &'a str)>,
}

#[derive(Default)]
struct ScopeStarts<'a> {
    functions: HashMap<usize, Function<'a>>,
    captures: HashMap<usize, Vec<&'a str>>,
    unbraced: HashSet<&'a str>,
}

fn identifier(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn captures<'a>(
    file: &File,
    all: &[Token<'a>],
    pairs: &[usize],
    start: usize,
    scopes: &mut ScopeStarts<'a>,
) -> Result<(), &'static str> {
    let Some(before) = start.checked_sub(1) else {
        return Ok(());
    };
    let at = |i| word(all, i);
    let begins = match at(before) {
        ")" => matches!(at(pairs[before].saturating_sub(1)), "if" | "while" | "for"),
        "else" | "catch" | "errdefer" => true,
        ">" => before > 0 && at(before - 1) == "=",
        _ => false,
    };
    if !begins {
        return Ok(());
    }
    let mut names = Vec::new();
    let mut i = start + 1;
    loop {
        i += usize::from(at(i) == "*");
        let name = at(i);
        if !identifier(name) {
            return Ok(());
        }
        file.budget.spend(16 + name.len()).ok_or(LIMIT)?;
        names.push(name);
        i += 1;
        match at(i) {
            "|" => break,
            "," => i += 1,
            _ => return Ok(()),
        }
    }
    if at(i + 1) == "{" {
        scopes.captures.insert(i + 1, names);
    } else {
        scopes.unbraced.extend(names);
    }
    Ok(())
}

fn scope_starts<'a>(file: &File, all: &[Token<'a>]) -> Result<ScopeStarts<'a>, &'static str> {
    file.budget.spend(12 * all.len()).ok_or(LIMIT)?;
    let mut pairs = vec![0; all.len()];
    let mut brackets = Vec::new();
    for (i, token) in all.iter().enumerate() {
        match token.text {
            "(" | "[" | "{" => brackets.push(i),
            ")" | "]" | "}" => {
                let Some(open) = brackets.pop() else {
                    return Err(DAMAGED);
                };
                if !matches!(
                    (word(all, open), token.text),
                    ("(", ")") | ("[", "]") | ("{", "}")
                ) {
                    return Err(DAMAGED);
                }
                pairs[open] = i;
                pairs[i] = open;
            }
            _ => {}
        }
    }
    if !brackets.is_empty() {
        return Err(DAMAGED);
    }

    let mut scopes = ScopeStarts::default();
    for (start, token) in all.iter().enumerate() {
        if token.text == "|" {
            captures(file, all, &pairs, start, &mut scopes)?;
        }
        let name = word(all, start + 1);
        if token.text != "fn" || !identifier(name) || word(all, start + 2) != "(" {
            continue;
        }
        file.budget.spend(64).ok_or(LIMIT)?;
        let close = pairs[start + 2];
        let mut i = start + 3;
        let mut parameters = Vec::new();
        let mut parameter = None;
        while i <= close {
            file.budget.spend(2).ok_or(LIMIT)?;
            match word(all, i) {
                ":" if i > start + 3 => parameter = Some(word(all, i - 1)),
                "," | ")" => {
                    if let Some(parameter) = parameter.take() {
                        file.budget.spend(16 + parameter.len()).ok_or(LIMIT)?;
                        parameters.push((i, parameter));
                    }
                }
                _ => {}
            }
            i = i.max(pairs[i]) + 1;
        }
        // Parenthesized type expressions and error sets belong to the
        // signature. Only the declaration's own body ends its scope.
        let mut type_body = false;
        let end = loop {
            file.budget.spend(2).ok_or(LIMIT)?;
            match word(all, i) {
                "error" | "struct" | "union" | "enum" | "opaque" => type_body = true,
                "{" if !type_body => break pairs[i] + 1,
                "{" => type_body = false,
                ";" => break i + 1,
                "fn" if word(all, i + 1) != "(" && word(all, i + 2) == "(" => break i,
                "" | "}" | "," => break i,
                _ => {}
            }
            i = i.max(pairs[i]) + 1;
        };
        scopes.functions.insert(
            start,
            Function {
                name,
                end,
                parameters,
            },
        );
    }
    Ok(scopes)
}

fn hmac_call(
    all: &[Token],
    start: usize,
    scopes: &Aliases<'_>,
    unclear: bool,
) -> SourceCall<(String, Algorithm)> {
    let at = |i| word(all, i);
    if at(start + 1) != "." || at(start + 2) != "init" || at(start + 3) != "(" {
        return SourceCall::Unrelated;
    }
    let mut bindings = scopes.iter().rev().filter_map(|scope| scope.get(at(start)));
    let Some(alias) = bindings.next() else {
        return SourceCall::Unrelated;
    };
    if alias.origin == Origin::Shadow && bindings.any(|older| older.origin == Origin::Hmac) {
        return SourceCall::Unresolved(OPEN);
    }
    if alias.origin != Origin::Hmac {
        return SourceCall::Unrelated;
    }
    if unclear {
        return SourceCall::Unresolved(OPEN);
    }
    match alias.path.strip_prefix("std.crypto.").and_then(hmac) {
        Some(algorithm) => SourceCall::Resolved((format!("{}.init", alias.path), algorithm)),
        None => SourceCall::Unresolved(OPEN),
    }
}

pub(super) fn read(into: &mut Cryptography, file: &File) -> Result<(), &'static str> {
    file.budget.spend(file.bytes.len()).ok_or(LIMIT)?;
    let source = std::str::from_utf8(file.bytes).map_err(|_| DAMAGED)?;

    let all = tokens(source)?;
    let at = |i| word(&all, i);
    let mut scopes = vec![HashMap::new()];

    let mut open = false;
    let (mut starts, incomplete) = match scope_starts(file, &all) {
        Ok(starts) => (starts, false),
        Err(DAMAGED) => (ScopeStarts::default(), true),
        Err(reason) => return Err(reason),
    };
    let mut active = Vec::<(Function<'_>, usize)>::new();
    let escaped = all
        .windows(2)
        .any(|pair| pair[0].text == "@" && pair[1].text.starts_with('"'));
    let mut declarations = declarations(file, &all)?;
    let qualified = namespaces(file, &all, declarations.get(&0).map_or(&[], Vec::as_slice))?;
    let mut containers = vec![true];
    resolve(file, &all, declarations.remove(&0), &mut scopes, &mut open)?;
    for (i, t) in all.iter().enumerate() {
        file.budget
            .spend(t.text.len() + scopes.len() + 32)
            .ok_or(LIMIT)?;
        while active.last().is_some_and(|(function, _)| function.end <= i) {
            active.pop();
            scopes.pop();
        }
        if let Some(function) = starts.functions.remove(&i) {
            if scopes.len() >= 64 {
                return Err(LIMIT);
            }
            scopes.push(HashMap::new());
            active.push((function, 0));
        }
        if let Some((function, parameter)) = active.last_mut() {
            if let Some(&(_, name)) = function
                .parameters
                .get(*parameter)
                .filter(|(at, _)| *at == i)
            {
                scopes.last_mut().unwrap().insert(
                    name,
                    Alias {
                        origin: Origin::Shadow,
                        ..Alias::default()
                    },
                );
                *parameter += 1;
            }
        }
        match t.text {
            "{" => {
                if scopes.len() >= 64 {
                    return Err(LIMIT);
                }
                scopes.push(HashMap::new());
                let entries = declarations.remove(&(i + 1));
                containers.push(entries.is_some());
                resolve(file, &all, entries, &mut scopes, &mut open)?;
                if let Some(names) = starts.captures.remove(&i) {
                    scopes
                        .last_mut()
                        .unwrap()
                        .extend(names.into_iter().map(|name| {
                            (
                                name,
                                Alias {
                                    origin: Origin::Shadow,
                                    ..Alias::default()
                                },
                            )
                        }));
                }
            }
            "}" => {
                if scopes.len() == 1 {
                    return Err(DAMAGED);
                }
                scopes.pop();
                containers.pop();
            }
            "const" | "var"
                if containers.last() == Some(&false) && matches!(at(i + 2), "=" | ":") =>
            {
                bind(file, &all, i, &mut scopes, &mut open)?;
            }
            "@field" | "@typeInfo" if at(i + 1) == "(" => {
                if let Some((base, end)) = path(&all, i + 2, &scopes) {
                    let literal = at(end + 1);
                    let known_other = literal.starts_with('"')
                        && !literal.contains('\\')
                        && literal != "\"crypto\""
                        && at(end + 2) == ")";
                    if base == "std.crypto"
                        || base.starts_with("std.crypto.")
                        || (base == "std" && t.text == "@field" && !known_other)
                    {
                        open = true;
                    }
                }
            }
            _ => {}
        }
        if i > 0 && at(i - 1) == "." {
            continue;
        }
        let place = |symbol: &str| Occurrence {
            evidence: Evidence::Source,
            location: file.path.to_owned(),
            line: Some(t.line),
            symbol: symbol.to_owned(),
            caller: None,
            source: None,
        };
        let unclear = escaped || incomplete || starts.unbraced.contains(t.text);
        match hmac_call(&all, i, &scopes, unclear) {
            SourceCall::Resolved((symbol, algorithm)) => {
                let caller = active.last().map(|(function, _)| function.name);
                file.budget
                    .spend(64 + symbol.len() + caller.map_or(0, str::len))
                    .ok_or(LIMIT)?;
                into.found(
                    algorithm,
                    None,
                    Occurrence {
                        caller: caller.map(super::name),
                        ..place(&symbol)
                    },
                );
                continue;
            }
            SourceCall::Unresolved(_) => {
                open = true;
                continue;
            }
            SourceCall::Unrelated => {}
        }
        let resolved = path(&all, i, &scopes);
        if let Some((raw, end, algorithm)) = qualified.operation(&all, i) {
            file.budget.spend(raw.len() + 64).ok_or(LIMIT)?;
            if !qualified.ambiguous.contains(t.text)
                && resolved
                    .as_ref()
                    .is_some_and(|(name, stop)| *name == raw && *stop == end)
            {
                into.found(algorithm, None, place(&raw));
                continue;
            }
            open = true;
        }
        let Some((name, end)) = resolved else {
            continue;
        };
        if name.is_empty() {
            open = true;
            continue;
        }
        if at(end) != "(" {
            continue;
        }
        file.budget.spend(name.len() + 64).ok_or(LIMIT)?;
        if name.starts_with("std.crypto.") {
            if let Some(algorithm) = choice(&name) {
                into.found(algorithm, None, place(&name));
            } else {
                open = true;
            }
        } else if let Some(c) = name.strip_prefix("C.") {
            match native::function(c) {
                Some(Meaning::Uses(known)) => {
                    for (algorithm, function) in known {
                        into.found(algorithm, function, place(c));
                    }
                }
                Some(Meaning::Chooses(0, by)) => {
                    let Some(value) = at(end + 1)
                        .strip_prefix('"')
                        .and_then(|s| s.strip_suffix('"'))
                        .filter(|s| s.len() <= 128)
                    else {
                        open = true;
                        continue;
                    };
                    let choices = native::by_argument(Err(value), by);
                    open |= choices.is_empty();
                    for (algorithm, function) in choices {
                        into.found(algorithm, function, place(c));
                    }
                }
                Some(Meaning::Tls(_)) => {
                    into.found(tls(), None, place(c));
                }
                _ => open = true,
            }
        } else if matches!(
            name.as_str(),
            "std.http.Client.fetch" | "std.http.Client.request"
        ) {
            let n = all[end..]
                .iter()
                .take(96)
                .take_while(|t| t.text != ";")
                .count();
            let args = &all[end..end + n];
            file.budget.spend(args.len()).ok_or(LIMIT)?;
            let value = args
                .windows(3)
                .find(|w| matches!((w[0].text, w[1].text), ("url", "=") | ("parse", "(")))
                .map(|w| w[2].text);
            match value {
                Some(url) if url.starts_with("\"https://") => {
                    into.found(tls(), None, place(&name));
                }
                Some(url) if url.starts_with("\"http://") => {}
                _ => open = true,
            }
        }
    }
    if scopes.len() != active.len() + 1 {
        return Err(DAMAGED);
    }
    if open {
        return Err(OPEN);
    }
    Ok(())
}
