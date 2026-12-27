//! Names passed to the Linux Crypto API, as documented in crypto/architecture.html.

use super::{
    algorithms::{hmac, named, Algorithm},
    name, Cryptography, Evidence, File, Occurrence,
};
use crate::{turned, Budget, SPENT};

pub(super) mod source_code;

pub(super) const FAMILY: u16 = 38;
pub(super) const CHOSEN: &str = "asks the kernel for an algorithm that is chosen when it runs";
pub(super) const UNREAD: &str = "names a Linux kernel algorithm that could not be read";
pub(super) const MAX_TEXT: usize = 127;
const MAX_DEPTH: u8 = 8;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Class {
    Block,
    Skcipher,
    Hash,
    Aead,
    Rng,
}

pub(super) fn class(text: &[u8]) -> Option<Class> {
    lookup(text, CLASSES)
}

const CLASSES: &[(&[u8], Class)] = &[
    (&turned(b"skcipher"), Class::Skcipher),
    (&turned(b"hash"), Class::Hash),
    (&turned(b"aead"), Class::Aead),
    (&turned(b"rng"), Class::Rng),
];

const ATOMS: &[(&[u8], &str)] = &[
    (&turned(b"aes"), "AES"),
    (&turned(b"des"), "DES"),
    (&turned(b"des3_ede"), "3DES"),
    (&turned(b"chacha20"), "ChaCha20"),
    (&turned(b"camellia"), "Camellia"),
    (&turned(b"serpent"), "Serpent"),
    (&turned(b"twofish"), "Twofish"),
    (&turned(b"sm4"), "SM4"),
    (&turned(b"blowfish"), "Blowfish"),
    (&turned(b"cast5"), "CAST5"),
    (&turned(b"cast6"), "CAST6"),
    (&turned(b"md5"), "MD5"),
    (&turned(b"sha1"), "SHA-1"),
    (&turned(b"sha224"), "SHA-224"),
    (&turned(b"sha256"), "SHA-256"),
    (&turned(b"sha384"), "SHA-384"),
    (&turned(b"sha512"), "SHA-512"),
    (&turned(b"sha3-256"), "SHA3-256"),
    (&turned(b"sha3-384"), "SHA3-384"),
    (&turned(b"sha3-512"), "SHA3-512"),
    (&turned(b"sm3"), "SM3"),
    (&turned(b"rmd160"), "RIPEMD-160"),
    (&turned(b"wp512"), "Whirlpool"),
    (&turned(b"blake2b-160"), "BLAKE2b"),
    (&turned(b"blake2b-256"), "BLAKE2b"),
    (&turned(b"blake2b-384"), "BLAKE2b"),
    (&turned(b"blake2b-512"), "BLAKE2b"),
    (&turned(b"ghash"), "GHASH"),
    (&turned(b"poly1305"), "Poly1305"),
    (&turned(b"drbg_nopr_sha256"), "DRBG"),
    (&turned(b"drbg_pr_sha256"), "DRBG"),
    (&turned(b"jitterentropy_rng"), "Jitterentropy RNG"),
];

const MODES: &[(&[u8], &str)] = &[
    (&turned(b"cbc"), "cbc"),
    (&turned(b"ecb"), "ecb"),
    (&turned(b"ctr"), "ctr"),
    (&turned(b"cfb"), "cfb"),
    (&turned(b"ofb"), "ofb"),
    (&turned(b"xts"), "xts"),
    (&turned(b"gcm"), "gcm"),
    (&turned(b"ccm"), "ccm"),
];

#[derive(Clone, Copy)]
enum Template {
    Hmac,
    Cmac,
    Authenc,
    Rfc4106,
    Rfc7539,
    Rfc3686,
    Cts,
    Essiv,
    Seqiv,
}

const TEMPLATES: &[(&[u8], Template)] = &[
    (&turned(b"hmac"), Template::Hmac),
    (&turned(b"cmac"), Template::Cmac),
    (&turned(b"authenc"), Template::Authenc),
    (&turned(b"rfc4106"), Template::Rfc4106),
    (&turned(b"rfc7539"), Template::Rfc7539),
    (&turned(b"rfc3686"), Template::Rfc3686),
    (&turned(b"cts"), Template::Cts),
    (&turned(b"essiv"), Template::Essiv),
    (&turned(b"seqiv"), Template::Seqiv),
];

fn lookup<T: Copy>(text: &[u8], table: &[(&[u8], T)]) -> Option<T> {
    table.iter().find_map(|(turned, value)| {
        let turned = std::hint::black_box(*turned);
        (turned.len() == text.len() && turned.iter().zip(text).all(|(a, b)| !a == *b))
            .then_some(*value)
    })
}

#[derive(Clone, Copy)]
pub(super) struct Selection {
    first: Algorithm,
    second: Option<Algorithm>,
    pub(super) class: Class,
}

impl Selection {
    fn one(first: Algorithm, class: Class) -> Self {
        Self {
            first,
            second: None,
            class,
        }
    }

    pub(super) fn algorithms(self) -> impl Iterator<Item = Algorithm> {
        [Some(self.first), self.second].into_iter().flatten()
    }

    fn mode(self, mode: &str) -> Option<Self> {
        if self.class != Class::Block {
            return None;
        }
        let class = match mode {
            "gcm" | "ccm" if self.first.name == "AES" => Class::Aead,
            "gcm" | "ccm" => return None,
            "xts" if self.first.name != "AES" => return None,
            _ => Class::Skcipher,
        };
        Some(Self::one(self.first.in_mode(mode), class))
    }
}

pub(super) fn parse(text: &str) -> Option<Selection> {
    if text.is_empty() || text.len() > MAX_TEXT {
        return None;
    }
    let mut rest = text;
    let found = expression(&mut rest, 0)?;
    rest.is_empty().then_some(found)
}

fn expression(rest: &mut &str, depth: u8) -> Option<Selection> {
    if depth == MAX_DEPTH {
        return None;
    }
    let end = rest
        .bytes()
        .take_while(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(*byte, b'-' | b'_')
        })
        .count();
    let (word, after) = rest.split_at(end);
    *rest = after;
    let Some(after) = rest.strip_prefix('(') else {
        return driver(word);
    };
    *rest = after;
    let inner = expression(rest, depth + 1)?;
    let template = lookup(word.as_bytes(), TEMPLATES);
    let found = match template {
        Some(Template::Authenc) if inner.first.primitive == Some("mac") => {
            *rest = rest.strip_prefix(',')?;
            let cipher = expression(rest, depth + 1)?;
            if cipher.class != Class::Skcipher {
                return None;
            }
            Selection {
                first: cipher.first,
                second: Some(inner.first),
                class: Class::Aead,
            }
        }
        Some(Template::Hmac) if inner.first.primitive == Some("hash") => {
            Selection::one(hmac(inner.first.name)?, Class::Hash)
        }
        Some(Template::Cmac) if inner.class == Class::Block => {
            Selection::one(named("CMAC")?, Class::Hash)
        }
        Some(Template::Rfc4106) if inner.first.mode == Some("gcm") => inner,
        Some(Template::Rfc3686) if inner.first.name == "AES-CTR" => inner,
        Some(Template::Cts) if inner.first.mode == Some("cbc") => inner,
        Some(Template::Rfc7539) if inner.first.name == "ChaCha20" => {
            *rest = rest.strip_prefix(',')?;
            let mac = expression(rest, depth + 1)?;
            if mac.first.name != "Poly1305" {
                return None;
            }
            Selection::one(named("ChaCha20-Poly1305")?, Class::Aead)
        }
        Some(Template::Essiv) if inner.class == Class::Skcipher && inner.second.is_none() => {
            *rest = rest.strip_prefix(',')?;
            let digest = expression(rest, depth + 1)?;
            if digest.first.primitive != Some("hash") {
                return None;
            }
            Selection {
                second: Some(digest.first),
                ..inner
            }
        }
        Some(Template::Seqiv) if inner.class == Class::Aead => inner,
        Some(_) => return None,
        None => inner.mode(lookup(word.as_bytes(), MODES)?)?,
    };
    *rest = rest.strip_prefix(')')?;
    Some(found)
}

fn atom(word: &str) -> Option<Selection> {
    let algorithm = named(lookup(word.as_bytes(), ATOMS)?)?;
    let class = match algorithm.primitive? {
        "block-cipher" => Class::Block,
        "hash" | "mac" => Class::Hash,
        "stream-cipher" => Class::Skcipher,
        "drbg" => Class::Rng,
        "other" if algorithm.name == "Jitterentropy RNG" => Class::Rng,
        _ => return None,
    };
    Some(Selection::one(algorithm, class))
}

pub(super) fn checksum(text: &str) -> bool {
    static CRC32C: [u8; 6] = turned(b"crc32c");
    text.as_bytes() == crate::mark(&CRC32C)
}

pub(super) fn name_reason(text: &str) -> &'static str {
    static STDRNG: [u8; 6] = turned(b"stdrng");
    if text.as_bytes() == crate::mark(&STDRNG) {
        CHOSEN
    } else {
        UNREAD
    }
}

fn driver(word: &str) -> Option<Selection> {
    let word = word.strip_prefix("__").unwrap_or(word);
    let base = |word: &str| {
        let (part, suffix) = word.rsplit_once('-')?;
        let suffixes: &[(&[u8], ())] = &[(&turned(b"aesni"), ()), (&turned(b"generic"), ())];
        lookup(suffix.as_bytes(), suffixes)?;
        atom(part)
    };
    if let Some(found) = atom(word).or_else(|| base(word)) {
        return Some(found);
    }
    let (mode, cipher) = word.split_once('-')?;
    atom(cipher)
        .or_else(|| base(cipher))?
        .mode(lookup(mode.as_bytes(), MODES)?)
}

/// Parse a literal without retaining more of the file than a report can hold.
pub(super) fn literal(
    text: &str,
    class: Option<Class>,
    budget: &Budget,
) -> Result<Option<Selection>, &'static str> {
    budget.spend(32 + text.len().min(MAX_TEXT)).ok_or(SPENT)?;
    Ok(parse(text).filter(|selection| class.is_none_or(|class| selection.class == class)))
}

pub(super) fn found(
    into: &mut Cryptography,
    file: &File,
    selection: Selection,
    evidence: Evidence,
    line: Option<u32>,
    how: &str,
    text: &str,
) {
    let symbol = format!("{how}: {}", name(text));
    for algorithm in selection.algorithms() {
        into.found(
            algorithm,
            None,
            Occurrence {
                evidence,
                location: name(file.path),
                line,
                symbol: symbol.clone(),
                caller: None,
                source: None,
            },
        );
    }
}

pub(super) fn source(
    into: &mut Cryptography,
    file: &File,
    text: Option<&str>,
    class: Option<Class>,
    line: u32,
    how: &str,
) -> Result<bool, &'static str> {
    source_code::handled(into, file.path);
    let Some(text) = text else {
        into.missed(file.path, CHOSEN);
        return Ok(false);
    };
    if checksum(text) {
        return Ok(true);
    }
    let Some(selection) = literal(text, class, file.budget)? else {
        into.missed(file.path, name_reason(text));
        return Ok(false);
    };
    found(
        into,
        file,
        selection,
        Evidence::Source,
        Some(line),
        how,
        text,
    );
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_crypto_api_template_and_driver_names() {
        for (text, expected) in [
            ("cbc(aes)", &["AES-CBC"][..]),
            (
                "authenc(hmac(sha256),cbc(aes))",
                &["AES-CBC", "HMAC-SHA-256"],
            ),
            ("seqiv(rfc4106(gcm(aes)))", &["AES-GCM"]),
            ("cbc-aes-aesni", &["AES-CBC"]),
            ("__ecb-aes", &["AES-ECB"]),
        ] {
            let found: Vec<_> = parse(text)
                .unwrap()
                .algorithms()
                .map(Algorithm::full_name)
                .collect();
            assert_eq!(found, expected);
        }
        assert!(parse("cbc(aes),sha1").is_none());
        assert!(parse("authenc(hmac(sha256),cbc(aes)").is_none());
        assert!(parse(&format!("{}gcm(aes){}", "seqiv(".repeat(9), ")".repeat(9))).is_none());
    }

    #[test]
    fn linux_crypto_api_names_for_cipher_and_digest_components() {
        for (text, expected) in [
            ("rfc7539(chacha20,poly1305)", &["ChaCha20-Poly1305"][..]),
            ("cts(cbc(aes))", &["AES-CBC"]),
            ("rfc3686(ctr(aes))", &["AES-CTR"]),
            ("essiv(cbc(aes),sha256)", &["AES-CBC", "SHA-256"]),
            ("cbc(camellia)", &["Camellia-CBC"]),
            ("blake2b-256", &["BLAKE2b"]),
            ("jitterentropy_rng", &["Jitterentropy RNG"]),
        ] {
            let found: Vec<_> = parse(text)
                .unwrap()
                .algorithms()
                .map(Algorithm::full_name)
                .collect();
            assert_eq!(found, expected, "{text}");
        }
        assert_eq!(name_reason("stdrng"), CHOSEN);
        assert!(checksum("crc32c"));
    }
}
