//! Direct names in Zig 0.17.1 lib/std/crypto.zig and in unstripped builds.
//! No Zig code, including comptime expressions, runs during a scan.

use super::{
    algorithms::{named, tls, Algorithm},
    native::{self, Meaning},
    Cryptography, Evidence, File, Occurrence,
};
use std::collections::HashMap;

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
    if ty.starts_with("auth.hmac.") && matches!(method, "create" | "init") {
        return named(match ty {
            "auth.hmac.HmacMd5" => "HMAC-MD5",
            "auth.hmac.HmacSha1" => "HMAC-SHA-1",
            "auth.hmac.sha2.HmacSha224" => "HMAC-SHA-224",
            "auth.hmac.sha2.HmacSha256" => "HMAC-SHA-256",
            "auth.hmac.sha2.HmacSha384" => "HMAC-SHA-384",
            "auth.hmac.sha2.HmacSha512" => "HMAC-SHA-512",
            _ => return None,
        });
    }
    if ty.starts_with("sign.mldsa.") || ty.starts_with("sign.ecdsa.") {
        if !matches!(method, "generate" | "generateDeterministic") {
            return None;
        }
        return match ty.strip_suffix(".KeyPair")? {
            "sign.mldsa.MLDSA44" => named("ML-DSA-44"),
            "sign.mldsa.MLDSA65" => named("ML-DSA-65"),
            "sign.mldsa.MLDSA87" => named("ML-DSA-87"),
            "sign.ecdsa.EcdsaP256Sha256" | "sign.ecdsa.EcdsaP256Sha3_256" => {
                Some(named("ECDSA")?.with(Some("P-256")))
            }
            "sign.ecdsa.EcdsaP384Sha384" | "sign.ecdsa.EcdsaP384Sha3_384" => {
                Some(named("ECDSA")?.with(Some("P-384")))
            }
            "sign.ecdsa.EcdsaSecp256k1Sha256" | "sign.ecdsa.EcdsaSecp256k1Sha256oSha256" => {
                named("ECDSA-secp256k1")
            }
            _ => None,
        };
    }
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

type Aliases<'a> = Vec<HashMap<&'a str, String>>;

fn path(all: &[Token], i: usize, aliases: &Aliases) -> Option<(String, usize)> {
    let first = word(all, i);
    let (mut name, mut end) = if first == "@import"
        && word(all, i + 1) == "("
        && word(all, i + 2) == "\"std\""
        && word(all, i + 3) == ")"
    {
        ("std".to_owned(), i + 4)
    } else {
        let value = aliases.iter().rev().find_map(|scope| scope.get(first))?;
        if value.is_empty() {
            return None;
        }
        (value.clone(), i + 1)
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
    let mut alias = String::new();
    if at(value) == "@cImport" {
        let scope = all[value..]
            .iter()
            .take(128)
            .take_while(|t| t.text != "}")
            .count();
        file.budget.spend(scope).ok_or(LIMIT)?;
        if include(&all[value..value + scope]) {
            alias = "C".to_owned();
        } else {
            *open = true;
        }
    } else if let Some((name, end)) = path(all, value, scopes) {
        if at(end) == ";" && at(i) == "const" || name == "std.http.Client" {
            alias = name;
        }
    }
    file.budget.spend(alias.len() + 64).ok_or(LIMIT)?;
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

// A comptime parameter can hide a type alias in later parameter types,
// in the return type and throughout the body. Collect only names that
// would otherwise resolve to a standard-library alias.
fn hidden_parameters<'a>(
    file: &File,
    all: &[Token<'a>],
    start: usize,
    scopes: &Aliases<'a>,
) -> Result<HashMap<&'a str, String>, &'static str> {
    let mut hidden = HashMap::new();
    let mut depth = 0;
    for j in start..all.len() {
        file.budget.spend(1).ok_or(LIMIT)?;
        match word(all, j) {
            "(" | "[" | "{" => depth += 1,
            ")" | "]" | "}" if depth == 0 => break,
            ")" | "]" | "}" => depth -= 1,
            name if depth == 0 && word(all, j + 1) == ":" => {
                file.budget.spend(name.len() + 64).ok_or(LIMIT)?;
                let alias = scopes.iter().rev().find_map(|scope| scope.get(name));
                if alias.is_some_and(|a| {
                    a == "std" || a.starts_with("std.crypto.") || a == "std.crypto"
                }) {
                    hidden.insert(name, String::new());
                }
            }
            _ => {}
        }
    }
    Ok(hidden)
}

pub(super) fn read(into: &mut Cryptography, file: &File) -> Result<(), &'static str> {
    file.budget.spend(file.bytes.len()).ok_or(LIMIT)?;
    let source = std::str::from_utf8(file.bytes).map_err(|_| DAMAGED)?;

    let all = tokens(source)?;
    let at = |i| word(&all, i);
    let mut scopes = vec![HashMap::new()];

    let mut open = false;
    let mut declarations = declarations(file, &all)?;
    let mut containers = vec![true];
    let mut parameters = Vec::new();
    resolve(file, &all, declarations.remove(&0), &mut scopes, &mut open)?;
    for (i, t) in all.iter().enumerate() {
        file.budget
            .spend(t.text.len() + scopes.len() + 32)
            .ok_or(LIMIT)?;
        match t.text {
            "fn" if at(i + 2) == "(" => {
                let hidden = hidden_parameters(file, &all, i + 3, &scopes)?;
                if !hidden.is_empty() {
                    if scopes.len() >= 64 {
                        return Err(LIMIT);
                    }
                    open = true;
                    scopes.push(hidden);
                    containers.push(false);
                    parameters.push(scopes.len());
                }
            }
            "{" => {
                if scopes.len() >= 64 {
                    return Err(LIMIT);
                }
                scopes.push(HashMap::new());
                let entries = declarations.remove(&(i + 1));
                containers.push(entries.is_some());
                resolve(file, &all, entries, &mut scopes, &mut open)?;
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
        // Error sets and initializers in a signature have braces of their
        // own. Keep the mask until the enclosing declaration ends.
        if parameters.last() == Some(&scopes.len())
            && (t.text == ";"
                || t.text == "}"
                    && matches!(
                        at(i + 1),
                        "" | "}"
                            | "fn"
                            | "pub"
                            | "export"
                            | "extern"
                            | "inline"
                            | "noinline"
                            | "const"
                            | "var"
                            | "threadlocal"
                            | "test"
                            | "comptime"
                    ))
        {
            parameters.pop();
            scopes.pop();
            containers.pop();
        }
        if i > 0 && at(i - 1) == "." {
            continue;
        }
        let Some((name, end)) = path(&all, i, &scopes) else {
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
        let place = |symbol: &str| Occurrence {
            evidence: Evidence::Source,
            location: file.path.to_owned(),
            line: Some(t.line),
            symbol: symbol.to_owned(),
            caller: None,
            source: None,
        };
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
    if scopes.len() != 1 {
        return Err(DAMAGED);
    }
    if open {
        return Err(OPEN);
    }
    Ok(())
}
