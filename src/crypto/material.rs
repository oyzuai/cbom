//! Certificates and keys, as files of their own, in key stores, and written into
//! programs and settings. Only what kind a private key is gets reported, never
//! any of it.

use super::{
    algorithms::{hash, named, size, Algorithm},
    checks::Checks,
    settings, Cryptography, Evidence, File, Occurrence, Places, MAX_CERTIFICATES, MORE_PLACES,
};
use crate::{finder, Budget};
use aho_corasick::AhoCorasick;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{borrow::Cow, fmt::Write, sync::LazyLock};

pub(crate) mod chrome;
mod plain;
use plain::{is_structure, plain};
pub(super) mod extension;

const UNKNOWN: &str = "its format is not known";
/// Structures in structures. Real ones stay under ten.
const MAX_DEPTH: usize = 24;
/// The largest certificate or key anyone makes is far smaller.
const MAX_BLOCK: usize = 16 << 20;

/// What is kept of structures that had to be written anew, in all.
const MAX_HELD: usize = 4 * MAX_BLOCK;

const SEQUENCE: u8 = 0x30;
const INTEGER: u8 = 0x02;
const BITS: u8 = 0x03;
const OCTETS: u8 = 0x04;
const OID: u8 = 0x06;

/// One value of a DER structure.
#[derive(Clone, Copy)]
struct Item<'a> {
    tag: u8,
    content: &'a [u8],
    /// With its tag and length.
    whole: &'a [u8],
}

/// Reads the values of a DER structure one after the other.
#[derive(Clone, Copy)]
struct Der<'a>(&'a [u8]);

impl<'a> Der<'a> {
    fn item(&mut self) -> Option<Item<'a>> {
        let bytes = self.0;
        let (start, length) = Self::start(bytes)?;
        let end = start.checked_add(length?)?;
        let content = bytes.get(start..end)?;
        self.0 = &bytes[end..];
        Some(Item {
            tag: bytes[0],
            content,
            whole: &bytes[..end],
        })
    }

    /// How long the tag of the first value is. High numbers take more bytes.
    fn tag(bytes: &[u8]) -> Option<usize> {
        if bytes.first()? & 0x1f != 0x1f {
            return Some(1);
        }
        let more = bytes[1..].iter().take(4);
        let last = more.take_while(|byte| **byte & 0x80 != 0).count();
        (last < 4).then_some(last + 2)
    }

    /// Where the content of the first value starts, and how long it is. In BER,
    /// some that hold others leave that open and end with two zeros. `plain`
    /// gives them a length.
    fn start(bytes: &[u8]) -> Option<(usize, Option<usize>)> {
        let tag = Self::tag(bytes)?;
        let first = *bytes.get(tag)?;
        let start = tag + 1;
        if first < 0x80 {
            return Some((start, Some(usize::from(first))));
        }
        let count = usize::from(first & 0x7f);
        if count == 0 {
            return (bytes[0] & 0x20 != 0).then_some((start, None));
        }
        if count > 4 {
            return None;
        }
        let digits = bytes.get(start..start + count)?;
        let length = digits
            .iter()
            .fold(0_usize, |sum, byte| sum << 8 | usize::from(*byte));
        Some((start + count, Some(length)))
    }

    fn of(&mut self, tag: u8) -> Option<&'a [u8]> {
        self.item()
            .filter(|item| item.tag == tag)
            .map(|item| item.content)
    }

    fn only(mut self, tag: u8) -> Option<&'a [u8]> {
        let content = self.of(tag)?;
        self.0.is_empty().then_some(content)
    }

    fn sequence(&mut self) -> Option<Der<'a>> {
        self.of(SEQUENCE).map(Der)
    }

    /// The next value if it has this tag. It stays in place if not.
    fn optional(&mut self, tag: u8) -> Option<&'a [u8]> {
        if self.0.first() == Some(&tag) {
            self.of(tag)
        } else {
            None
        }
    }
}

fn oid(content: &[u8]) -> Option<String> {
    // Real ones have under twenty bytes.
    if content.len() > 64 {
        return None;
    }
    let mut out = String::new();
    let mut value = 0_u64;
    for byte in content {
        value = value
            .checked_mul(128)?
            .checked_add(u64::from(byte & 0x7f))?;
        if byte & 0x80 == 0 {
            if out.is_empty() {
                let first = (value / 40).min(2);
                write!(out, "{first}.{}", value - first * 40).ok()?;
            } else {
                write!(out, ".{value}").ok()?;
            }
            value = 0;
        }
    }
    (!out.is_empty()).then_some(out)
}

fn bits(number: &[u8]) -> Option<&'static str> {
    let zeros = number.iter().take_while(|byte| **byte == 0).count();
    let number = &number[zeros..];
    let first = number.first()?;
    size(i32::try_from(number.len() * 8).ok()? - i32::try_from(first.leading_zeros()).ok()?)
}

/// A curve by its number.
pub(super) fn curve(id: &str) -> Option<&'static str> {
    Some(match id {
        "1.2.840.10045.3.1.1" => "P-192",
        "1.3.132.0.33" => "P-224",
        "1.2.840.10045.3.1.7" => "P-256",
        "1.3.132.0.34" => "P-384",
        "1.3.132.0.35" => "P-521",
        "1.3.132.0.10" => "secp256k1",
        "1.3.36.3.3.2.8.1.1.1" => "brainpoolP160r1",
        "1.3.36.3.3.2.8.1.1.2" => "brainpoolP160t1",
        "1.3.36.3.3.2.8.1.1.3" => "brainpoolP192r1",
        "1.3.36.3.3.2.8.1.1.4" => "brainpoolP192t1",
        "1.3.36.3.3.2.8.1.1.5" => "brainpoolP224r1",
        "1.3.36.3.3.2.8.1.1.6" => "brainpoolP224t1",
        "1.3.36.3.3.2.8.1.1.7" => "brainpoolP256r1",
        "1.3.36.3.3.2.8.1.1.8" => "brainpoolP256t1",
        "1.3.36.3.3.2.8.1.1.9" => "brainpoolP320r1",
        "1.3.36.3.3.2.8.1.1.10" => "brainpoolP320t1",
        "1.3.36.3.3.2.8.1.1.11" => "brainpoolP384r1",
        "1.3.36.3.3.2.8.1.1.12" => "brainpoolP384t1",
        "1.3.36.3.3.2.8.1.1.13" => "brainpoolP512r1",
        "1.3.36.3.3.2.8.1.1.14" => "brainpoolP512t1",
        _ => return None,
    })
}

/// Algorithms that are one and the same as key and as signature.
fn either(id: &str) -> Option<&'static str> {
    Some(match id {
        "1.3.101.112" => "Ed25519",
        "1.3.101.113" => "Ed448",
        "2.16.840.1.101.3.4.3.17" => "ML-DSA-44",
        "2.16.840.1.101.3.4.3.18" => "ML-DSA-65",
        "2.16.840.1.101.3.4.3.19" => "ML-DSA-87",
        "1.2.156.10197.1.301" | "1.2.156.10197.1.501" => "SM2",
        _ => {
            let last = id.strip_prefix("2.16.840.1.101.3.4.3.")?;
            let last: u8 = last.parse().ok()?;
            return (20..=31).contains(&last).then_some("SLH-DSA");
        }
    })
}

/// What a certificate is signed with, or the number of an unknown algorithm.
fn signature(id: &str) -> Result<Vec<Algorithm>, String> {
    let (scheme, digest) = match id {
        "1.2.840.113549.1.1.2" => ("RSASSA-PKCS1", "MD2"),
        "1.2.840.113549.1.1.4" => ("RSASSA-PKCS1", "MD5"),
        "1.2.840.113549.1.1.5" | "1.3.14.3.2.29" => ("RSASSA-PKCS1", "SHA1"),
        "1.2.840.113549.1.1.14" => ("RSASSA-PKCS1", "SHA224"),
        "1.2.840.113549.1.1.11" => ("RSASSA-PKCS1", "SHA256"),
        "1.2.840.113549.1.1.12" => ("RSASSA-PKCS1", "SHA384"),
        "1.2.840.113549.1.1.13" => ("RSASSA-PKCS1", "SHA512"),
        "1.2.840.113549.1.1.10" => ("RSASSA-PSS", ""),
        "1.2.840.10045.4.1" => ("ECDSA", "SHA1"),
        "1.2.840.10045.4.3.1" => ("ECDSA", "SHA224"),
        "1.2.840.10045.4.3.2" => ("ECDSA", "SHA256"),
        "1.2.840.10045.4.3.3" => ("ECDSA", "SHA384"),
        "1.2.840.10045.4.3.4" => ("ECDSA", "SHA512"),
        "1.2.840.10040.4.3" => ("DSA", "SHA1"),
        "2.16.840.1.101.3.4.3.1" => ("DSA", "SHA224"),
        "2.16.840.1.101.3.4.3.2" => ("DSA", "SHA256"),
        "1.2.156.10197.1.501" => ("SM2", "SM3"),
        _ => (either(id).ok_or(id)?, ""),
    };
    Ok(named(scheme).into_iter().chain(hash(digest)).collect())
}

/// The algorithm of a key, from an AlgorithmIdentifier. `modulus` finds the
/// number whose length is the key's size.
fn key_algorithm(
    identifier: &mut Der,
    modulus: impl FnOnce() -> Option<&'static str>,
) -> Result<Algorithm, String> {
    let id = identifier.of(OID).and_then(oid).ok_or("?")?;
    let (name, parameter) = match id.as_str() {
        "1.2.840.113549.1.1.1" => ("RSA", modulus()),
        "1.2.840.113549.1.1.10" => ("RSASSA-PSS", modulus()),
        "1.2.840.10045.2.1" => {
            let id = identifier.of(OID).and_then(oid);
            if id.as_deref() == Some("1.2.156.10197.1.301") {
                ("SM2", None)
            } else {
                ("EC", id.as_deref().and_then(curve))
            }
        }
        "1.2.840.10040.4.1" => (
            "DSA",
            identifier
                .sequence()
                .and_then(|mut numbers| bits(numbers.of(INTEGER)?)),
        ),
        "1.2.840.113549.1.3.1" | "1.2.840.10046.2.1" => (
            "DH",
            identifier
                .sequence()
                .and_then(|mut numbers| bits(numbers.of(INTEGER)?)),
        ),
        "1.3.101.110" => ("X25519", None),
        "1.3.101.111" => ("X448", None),
        "2.16.840.1.101.3.4.4.1" => ("ML-KEM-512", None),
        "2.16.840.1.101.3.4.4.2" => ("ML-KEM-768", None),
        "2.16.840.1.101.3.4.4.3" => ("ML-KEM-1024", None),
        other => (either(other).ok_or(other)?, None),
    };
    Ok(named(name).expect("these are all known").with(parameter))
}

/// SubjectPublicKeyInfo.
fn public_key(mut key: Der) -> Option<Result<Algorithm, String>> {
    let mut identifier = key.sequence()?;
    let content = key.of(BITS)?;
    Some(key_algorithm(&mut identifier, || {
        bits(Der(content.get(1..)?).sequence()?.of(INTEGER)?)
    }))
}

fn certificate_key(mut spki: Der) -> Option<Result<Algorithm, String>> {
    let mut key = public_key(spki)?;
    if let Some(algorithm) = key
        .as_mut()
        .ok()
        .filter(|algorithm| algorithm.name == "EC" && algorithm.parameter.is_none())
    {
        let mut identifier = spki.sequence()?;
        identifier.of(OID)?;
        if identifier
            .only(SEQUENCE)
            .and_then(|domain| chrome::p256_parameters(Der(domain)))
            .is_some()
        {
            algorithm.parameter = Some("P-256");
        }
    }
    Some(key)
}

#[derive(serde::Serialize, serde::Deserialize)]
pub(super) struct Certificate {
    subject: String,
    issuer: String,
    serial: String,
    not_before: Option<String>,
    not_after: Option<String>,
    key: Result<Algorithm, String>,
    signature: Result<Vec<Algorithm>, String>,
    pub(super) chrome: Option<chrome::Details>,
    chrome_unread: bool,
}

impl Certificate {
    fn read(der: &[u8], budget: &Budget) -> Option<Result<Self, &'static str>> {
        let mut certificate = Der(der).sequence()?;
        let mut body = certificate.sequence()?;
        let mut outer = certificate.sequence()?;
        let outer_id = outer.of(OID)?;
        let signed = certificate.of(BITS)?;
        body.optional(0xa0);
        let serial = body.of(INTEGER)?;
        let inner = body.sequence()?;
        let issuer = body.sequence()?;
        let mut validity = body.sequence()?;
        let (from, to) = (validity.item()?, validity.item()?);
        let subject = body.sequence()?;
        let spki = body.sequence()?;
        if budget.spend(der.len()).is_none() {
            return Some(Err(crate::SPENT));
        }
        let key = certificate_key(spki)?;
        let signature = signature(&oid(outer_id)?);
        let ecdsa = signature
            .as_ref()
            .is_ok_and(|algorithms| algorithms.iter().any(|algorithm| algorithm.name == "ECDSA"));
        let curve = key.as_ref().ok().filter(|algorithm| algorithm.name == "EC");
        let chrome = if certificate.0.is_empty()
            && chrome::valid_oid(outer_id)
            && (!ecdsa || (inner.only(OID) == Some(outer_id) && outer.0.is_empty()))
        {
            chrome::Details::read(
                body,
                issuer.0,
                subject.0,
                spki.0,
                curve.and_then(|algorithm| algorithm.parameter),
                ecdsa.then_some(signed),
            )
        } else {
            None
        };
        let chrome_unread = chrome.is_none()
            && (ecdsa
                || curve
                    .is_some_and(|algorithm| matches!(algorithm.parameter, None | Some("P-256"))));
        let serial = serial
            .strip_prefix(&[0])
            .filter(|rest| !rest.is_empty())
            .unwrap_or(serial);
        Some(Ok(Self {
            subject: super::name(&distinguished(subject)),
            issuer: super::name(&distinguished(issuer)),
            serial: hexadecimal(serial.get(..64).unwrap_or(serial)),
            not_before: time(from),
            not_after: time(to),
            key,
            signature,
            chrome,
            chrome_unread,
        }))
    }

    pub(super) fn render(&self, fingerprint: &str) -> Value {
        let mut algorithms: Vec<_> = self
            .signature
            .iter()
            .flatten()
            .map(|a| a.full_name())
            .collect();
        algorithms.extend(self.key.as_ref().ok().map(|a| a.full_name()));
        algorithms.dedup();
        let mut out = json!({"kind": "certificate", "name": self.subject,
            "subject": self.subject, "issuer": self.issuer, "serial": self.serial,
            "fingerprint": fingerprint, "algorithms": algorithms});
        if let Some(time) = &self.not_before {
            out["not_before"] = json!(time);
        }
        if let Some(time) = &self.not_after {
            out["not_after"] = json!(time);
        }
        out
    }
}

fn hexadecimal(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, byte| {
        // Writing to a string can't fail.
        let _ = write!(out, "{byte:02x}");
        out
    })
}

/// `C=US, O=Example, CN=example.com`.
fn distinguished(mut names: Der) -> String {
    let mut parts = Vec::new();
    while let Some(set) = names.of(0x31) {
        let Some(mut pair) = Der(set).sequence() else {
            break;
        };
        let (Some(id), Some(value)) = (pair.of(OID).and_then(oid), pair.item()) else {
            break;
        };
        let key = match id.as_str() {
            "2.5.4.3" => "CN",
            "2.5.4.5" => "serialNumber",
            "2.5.4.6" => "C",
            "2.5.4.7" => "L",
            "2.5.4.8" => "ST",
            "2.5.4.10" => "O",
            "2.5.4.11" => "OU",
            "1.2.840.113549.1.9.1" => "emailAddress",
            "0.9.2342.19200300.100.1.25" => "DC",
            other => other,
        };
        let value = if value.tag == 0x1e {
            let letters = value
                .content
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u16::from_be_bytes(*pair));
            char::decode_utf16(letters)
                .map(|letter| letter.unwrap_or('?'))
                .collect()
        } else {
            String::from_utf8_lossy(value.content).into_owned()
        };
        let value: String = value
            .chars()
            .filter(|c| !c.is_control())
            .take(256)
            .collect();
        parts.push(format!("{key}={value}"));
    }
    if parts.is_empty() {
        "(no name)".to_owned()
    } else {
        parts.join(", ")
    }
}

/// `YYMMDDHHMMSSZ` or `YYYYMMDDHHMMSSZ` as RFC 3339, if it is a real time.
fn time(item: Item) -> Option<String> {
    let text = std::str::from_utf8(item.content).ok()?.strip_suffix('Z')?;
    if !text.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    let text = match (item.tag, text.len()) {
        (0x17, 12) if *text < *"50" => format!("20{text}"),
        (0x17, 12) => format!("19{text}"),
        (0x18, 14) => text.to_owned(),
        _ => return None,
    };
    let part = |at: usize| text[at..at + 2].parse::<u8>().unwrap_or(99);
    let real = (1..=12).contains(&part(4))
        && (1..=31).contains(&part(6))
        && part(8) < 24
        && part(10) < 60
        && part(12) < 60;
    real.then(|| {
        format!(
            "{}-{}-{}T{}:{}:{}Z",
            &text[..4],
            &text[4..6],
            &text[6..8],
            &text[8..10],
            &text[10..12],
            &text[12..14]
        )
    })
}

/// A private key that no password protects.
fn private_key(der: &[u8]) -> Option<Result<Algorithm, String>> {
    let mut key = Der(der).sequence()?;
    let version = key.of(INTEGER)?;
    if !matches!(version, [0] | [1]) {
        return None;
    }
    let next = key.item()?;
    match next.tag {
        SEQUENCE => {
            let content = key.of(OCTETS)?;
            Some(key_algorithm(&mut Der(next.content), || {
                let mut numbers = Der(content).sequence()?;
                numbers.of(INTEGER)?;
                bits(numbers.of(INTEGER)?)
            }))
        }
        // SEC 1.
        OCTETS => {
            let on = key.optional(0xa0).and_then(|named| Der(named).of(OID));
            let on = on.and_then(oid);
            Some(Ok(named("EC")?.with(on.as_deref().and_then(curve))))
        }
        // PKCS #1 has nine numbers, and the older form for DSA has six.
        INTEGER => {
            let size = bits(next.content);
            let mut count = 2;
            while key.of(INTEGER).is_some() {
                count += 1;
            }
            match count {
                9.. => Some(Ok(named("RSA")?.with(size))),
                6 => Some(Ok(named("DSA")?.with(size))),
                _ => None,
            }
        }
        _ => None,
    }
}

/// A private key behind a password.
fn encrypted_key(der: &[u8]) -> Option<Algorithm> {
    let mut key = Der(der).sequence()?;
    let id = key.sequence()?.of(OID).and_then(oid)?;
    key.of(OCTETS)?;
    scheme(&id)
}

fn scheme(id: &str) -> Option<Algorithm> {
    match id {
        "1.2.840.113549.1.5.13" => named("PBES2"),
        _ if id.starts_with("1.2.840.113549.1.5.") => named("PBES1"),
        _ if id.starts_with("1.2.840.113549.1.12.1.") => named("PBES1"),
        _ => None,
    }
}

fn place(file: &File, symbol: &str) -> Occurrence {
    Occurrence {
        evidence: Evidence::Certificate,
        location: file.path.to_owned(),
        line: None,
        symbol: symbol.to_owned(),
        caller: None,
        source: None,
    }
}

pub(super) fn key(
    into: &mut Cryptography,
    file: &File,
    algorithm: &str,
    what: &'static str,
    encrypted: bool,
) {
    key_at(into, algorithm, what, encrypted, place(file, what));
}

/// A key that is written in this place.
pub(super) fn key_at(
    into: &mut Cryptography,
    algorithm: &str,
    what: &'static str,
    encrypted: bool,
    place: Occurrence,
) {
    let path = place.location.clone();
    let places = into.keys.entry((algorithm.to_owned(), what, encrypted));
    if !places
        .or_default()
        .add(place, Checks::Unseen, &mut into.kept)
    {
        into.missed(&path, MORE_PLACES);
    }
}

fn unknown(into: &mut Cryptography, file: &File, id: &str) {
    into.missed(
        file.path,
        format!("has a certificate or key with the algorithm {id}, which is not known"),
    );
}

fn known_key(
    into: &mut Cryptography,
    file: &File,
    algorithm: Result<Algorithm, String>,
    what: &'static str,
) {
    match algorithm {
        Ok(algorithm) => {
            into.found(algorithm, None, place(file, what));
            key(into, file, &algorithm.full_name(), what, false);
        }
        Err(id) => unknown(into, file, &id),
    }
}

fn locked_key(into: &mut Cryptography, file: &File, scheme: Algorithm) {
    into.found(scheme, None, place(file, "private-key"));
    key(into, file, "Encrypted", "private-key", true);
    into.missed(file.path, "has a private key behind a password");
}

/// An algorithm that something is signed with.
pub(super) fn used(into: &mut Cryptography, file: &File, name: &str, symbol: &str) {
    if let Some(algorithm) = named(name) {
        into.found(algorithm, None, place(file, symbol));
    }
}

pub(super) fn certificate(into: &mut Cryptography, file: &File, der: &[u8]) -> bool {
    let Some(certificate) = Certificate::read(der, file.budget) else {
        return false;
    };
    let certificate = match certificate {
        Ok(certificate) => certificate,
        Err(reason) => {
            into.missed(file.path, reason);
            return true;
        }
    };
    if certificate.chrome_unread {
        into.missed(
            file.path,
            "has a certificate with extensions or a signature that could not be read",
        );
    }
    let fingerprint = hexadecimal(&Sha256::digest(der));
    let at = place(file, &certificate.subject);
    if !into.certificates.contains_key(&fingerprint) && into.certificates.len() >= MAX_CERTIFICATES
    {
        into.missed(file.path, "has more certificates than are listed");
        return true;
    }
    match &certificate.key {
        Ok(algorithm) => {
            into.found(*algorithm, None, at.clone());
            if algorithm.name == "EC" && algorithm.parameter.is_none() {
                into.missed(
                    file.path,
                    "has a certificate with an elliptic curve that is not known",
                );
            }
        }
        Err(id) => unknown(into, file, id),
    }
    match &certificate.signature {
        Ok(algorithms) => {
            for algorithm in algorithms {
                into.found(*algorithm, None, at.clone());
            }
        }
        Err(id) => unknown(into, file, id),
    }
    let (_, places) = into
        .certificates
        .entry(fingerprint)
        .or_insert_with(|| (certificate, Places::default()));
    if !places.add(at, Checks::Unseen, &mut into.kept) {
        into.missed(file.path, MORE_PLACES);
    }
    true
}

/// Who signed something, from what goes with it (PKCS #7).
pub(super) fn message(into: &mut Cryptography, file: &File, der: &[u8]) -> bool {
    let seen = open(into, file, der, 0, MAX_HELD);
    if seen.found && seen.unread {
        into.missed(
            file.path,
            "has a structure with certificates or keys, and a part of it could not be read",
        );
    }
    seen.found
}

/// What was in a structure.
#[derive(Clone, Copy, Default)]
struct Seen {
    found: bool,
    /// It has a part that could not be read.
    unread: bool,
}

impl Seen {
    fn add(&mut self, other: Self) {
        self.found |= other.found;
        self.unread |= other.unread;
    }
}

/// Looks through a structure that can be in BER. `room` is how much may be kept
/// of it and of those around it.
fn open(into: &mut Cryptography, file: &File, der: &[u8], depth: usize, room: usize) -> Seen {
    if der.len() > room {
        return hunt(into, file, der, depth, room);
    }
    let Some(plain) = plain(file.budget, der) else {
        into.missed(file.path, crate::SPENT);
        return Seen {
            found: true,
            unread: false,
        };
    };
    let room = match &plain {
        Cow::Borrowed(_) => room,
        Cow::Owned(kept) => room.saturating_sub(kept.len()),
    };
    hunt(into, file, &plain, depth, room)
}

/// Everything in a structure that is a certificate or a key: signatures and
/// key stores hold them several levels down.
fn hunt(into: &mut Cryptography, file: &File, der: &[u8], depth: usize, room: usize) -> Seen {
    let mut seen = Seen::default();
    let mut rest = Der(der);
    while let Some(item) = rest.item() {
        if item.tag == SEQUENCE {
            if certificate(into, file, item.whole) {
                seen.found = true;
                continue;
            }
            if let Some(scheme) = encrypted_key(item.whole) {
                locked_key(into, file, scheme);
                seen.found = true;
                continue;
            }
            if let Some(algorithm) = private_key(item.whole) {
                known_key(into, file, algorithm, "private-key");
                seen.found = true;
                continue;
            }
            // What PKCS #7 keeps behind a password.
            let mut parts = Der(item.content);
            if parts.of(OID).and_then(oid).as_deref() == Some("1.2.840.113549.1.7.6") {
                into.missed(file.path, "has certificates or keys behind a password");
                seen.found = true;
                continue;
            }
        }
        let text = item.tag == OCTETS && item.content.first() == Some(&SEQUENCE);
        if item.tag & 0x20 == 0 && !text {
            continue;
        }
        if depth == MAX_DEPTH {
            seen.unread |= !text || is_structure(item.content);
        } else if text {
            // Any bytes can begin like this.
            let mut inner = open(into, file, item.content, depth + 1, room);
            inner.unread &= inner.found || is_structure(item.content);
            seen.add(inner);
        } else {
            // Texts in pieces that `plain` could not join.
            seen.unread |= match item.tag & !0x20 {
                BITS => true,
                OCTETS => !are_pieces(item.content),
                _ => false,
            };
            seen.add(hunt(into, file, item.content, depth + 1, room));
        }
    }
    // Some fill the space behind a structure with zeros.
    seen.unread |= rest.0.iter().any(|byte| *byte != 0);
    seen
}

/// If these are the pieces of a text that is no structure.
fn are_pieces(content: &[u8]) -> bool {
    let mut rest = Der(content);
    let mut first = None;
    while let Some(piece) = rest.of(OCTETS) {
        first = first.or(piece.first());
    }
    rest.0.is_empty() && first != Some(&SEQUENCE)
}

/// A file that isn't text, code or an archive.
pub(super) fn binary(into: &mut Cryptography, file: &File) -> Result<(), &'static str> {
    let bytes = file.bytes;
    if bytes.starts_with(&[0xfe, 0xed, 0xfe, 0xed]) || bytes.starts_with(&[0xce; 4]) {
        return java_store(into, file).ok_or("is a Java key store that could not be read");
    }
    if bytes.len() <= MAX_BLOCK && is_structure(bytes) {
        if let Some(algorithm) = Der(bytes).sequence().and_then(public_key) {
            known_key(into, file, algorithm, "public-key");
            return Ok(());
        }
        if message(into, file, bytes) {
            return Ok(());
        }
    }
    // Such as a script that unpacks what stands behind it.
    if settings::is_text(&bytes[..bytes.len().min(256)]) {
        return Err("begins as text and goes on as something else, which is not read");
    }
    Err(UNKNOWN)
}

/// JKS and JCEKS. Their certificates can be read without the password.
fn java_store(into: &mut Cryptography, file: &File) -> Option<()> {
    let mut rest = file.bytes;
    let mut take = |count: usize| {
        let (taken, after) = rest.split_at_checked(count)?;
        rest = after;
        Some(taken)
    };
    let long = |bytes: &[u8]| Some(u32::from_be_bytes(bytes.try_into().ok()?) as usize);
    let short = |bytes: &[u8]| Some(usize::from(u16::from_be_bytes(bytes.try_into().ok()?)));
    take(4)?;
    let version = long(take(4)?)?;
    let entries = long(take(4)?)?;
    let mut locked = false;
    for _ in 0..entries {
        let kind = long(take(4)?)?;
        let alias = short(take(2)?)?;
        take(alias + 8)?;
        let certificates = match kind {
            1 => {
                locked = true;
                let length = long(take(4)?)?;
                take(length)?;
                long(take(4)?)?
            }
            2 => 1,
            _ => return None,
        };
        for _ in 0..certificates {
            if version == 2 {
                let name = short(take(2)?)?;
                take(name)?;
            }
            let length = long(take(4)?)?;
            if !certificate(into, file, take(length)?) {
                return None;
            }
        }
    }
    if locked {
        key(into, file, "Encrypted", "private-key", true);
        into.missed(file.path, "has a private key behind a password");
    }
    Some(())
}

static MARKS: LazyLock<AhoCorasick> =
    LazyLock::new(|| finder(&["-----BEGIN ", "-----END ", "ssh-", "ecdsa-"]));

/// What is anywhere in a file, so that nobody has to look for it again.
#[derive(Default)]
pub(super) struct Marks {
    /// The beginning of a certificate or key.
    pub pem: bool,
    /// The beginning of an algorithm's name in SSH.
    pub ssh: bool,
}

/// Certificates and keys in PEM, wherever they are written. Programs that read
/// PEM contain its first line without anything after it, which is no key.
pub(super) fn embedded(into: &mut Cryptography, file: &File, is_text: bool) -> Marks {
    let mut begun: Option<usize> = None;
    let mut marks = Marks::default();
    for found in MARKS.find_iter(file.bytes) {
        match found.pattern().as_usize() {
            0 => {
                marks.pem = true;
                begun = Some(found.end());
                continue;
            }
            1 => {}
            _ => {
                marks.ssh = true;
                continue;
            }
        }
        let Some(start) = begun
            .take()
            .filter(|start| found.start() - start <= MAX_BLOCK)
        else {
            continue;
        };
        let rest = &file.bytes[start..found.start()];
        let head = &rest[..rest.len().min(64)];
        let Some(end) = head.windows(5).position(|window| window == b"-----") else {
            continue;
        };
        if let Ok(label) = std::str::from_utf8(&head[..end]) {
            block(into, file, label, &rest[end + 5..], is_text);
        }
    }
    marks
}

fn block(into: &mut Cryptography, file: &File, label: &str, body: &[u8], is_text: bool) {
    // Go calls the keys of its own tests so, and programs do ship them.
    let label = match label {
        "RSA TESTING KEY" => "RSA PRIVATE KEY",
        "TESTING KEY" => "PRIVATE KEY",
        label => label,
    };
    // The older way to protect a key says so in lines before it.
    let locked = body.windows(9).position(|window| window == b"ENCRYPTED");
    if label.ends_with("PRIVATE KEY") && locked.is_some() {
        key(into, file, "Encrypted", "private-key", true);
        into.missed(file.path, "has a private key behind a password");
        return;
    }
    if label.starts_with("PGP ") && body.len() > 64 {
        into.missed(file.path, "has an OpenPGP block, which is not read yet");
        return;
    }
    let Some(der) = base64(body).filter(|der| !der.is_empty()) else {
        // Programs put these lines together from pieces. A text doesn't.
        if is_text {
            into.missed(file.path, format!("has a {label:?} that could not be read"));
        }
        return;
    };
    let read = match label {
        "CERTIFICATE" | "X509 CERTIFICATE" => certificate(into, file, &der),
        // A certificate with what it is trusted for behind it.
        "TRUSTED CERTIFICATE" => {
            let item = Der(&der).item();
            item.is_some_and(|item| certificate(into, file, item.whole))
        }
        "PUBLIC KEY" => match Der(&der).sequence().and_then(public_key) {
            Some(algorithm) => {
                known_key(into, file, algorithm, "public-key");
                true
            }
            None => false,
        },
        "RSA PUBLIC KEY" => {
            let size = Der(&der)
                .sequence()
                .and_then(|mut key| bits(key.of(INTEGER)?));
            let algorithm = named("RSA").map(|rsa| rsa.with(size));
            known_key(into, file, algorithm.ok_or(String::new()), "public-key");
            size.is_some()
        }
        "PRIVATE KEY" | "RSA PRIVATE KEY" | "EC PRIVATE KEY" | "DSA PRIVATE KEY" => {
            match private_key(&der) {
                Some(algorithm) => {
                    known_key(into, file, algorithm, "private-key");
                    true
                }
                None => false,
            }
        }
        "ENCRYPTED PRIVATE KEY" => match encrypted_key(&der) {
            Some(scheme) => {
                locked_key(into, file, scheme);
                true
            }
            None => false,
        },
        "OPENSSH PRIVATE KEY" => open_ssh(into, file, &der).is_some(),
        "DH PARAMETERS" => match Der(&der)
            .sequence()
            .and_then(|mut dh| bits(dh.of(INTEGER)?))
        {
            Some(size) => {
                let algorithm = named("DH").expect("known").with(Some(size));
                into.found(algorithm, None, place(file, "DH PARAMETERS"));
                true
            }
            None => false,
        },
        "PKCS7" | "CMS" => message(into, file, &der),
        "CERTIFICATE REQUEST" | "NEW CERTIFICATE REQUEST" => {
            let request = Der(&der).sequence().and_then(|mut request| {
                let mut body = request.sequence()?;
                body.of(INTEGER)?;
                body.sequence()?;
                public_key(body.sequence()?)
            });
            match request {
                Some(algorithm) => {
                    known_key(into, file, algorithm, "public-key");
                    true
                }
                None => false,
            }
        }
        // It only names a curve, and the key beside it does too.
        "EC PARAMETERS" => true,
        _ => {
            into.missed(
                file.path,
                format!("has a block of {label:?}, which is not read yet"),
            );
            true
        }
    };
    if !read {
        into.missed(file.path, format!("has a {label:?} that could not be read"));
    }
}

pub(crate) fn base64(body: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(body.len() / 4 * 3);
    let (mut value, mut count) = (0_u32, 0);
    let mut bytes = body.iter().copied().peekable();
    while let Some(byte) = bytes.next() {
        let digit = match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => break,
            b'\n' | b'\r' | b' ' | b'\t' => continue,
            // A line end as source code and settings write it.
            b'\\' if matches!(bytes.peek(), Some(b'n' | b'r')) => {
                bytes.next();
                continue;
            }
            _ => return None,
        };
        value = value << 6 | u32::from(digit);
        count += 1;
        if count == 4 {
            out.extend(&value.to_be_bytes()[1..]);
            (value, count) = (0, 0);
        }
    }
    match count {
        0 => {}
        2 => out.push((value >> 4) as u8),
        3 => out.extend([(value >> 10) as u8, (value >> 2) as u8]),
        _ => return None,
    }
    Some(out)
}

/// Text or bytes with their length before them, as SSH writes everything.
fn ssh_text<'a>(rest: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (length, after) = rest.split_first_chunk::<4>()?;
    let length = usize::try_from(u32::from_be_bytes(*length)).ok()?;
    let (text, after) = after.split_at_checked(length)?;
    *rest = after;
    Some(text)
}

fn ssh_algorithm(mut key: &[u8]) -> Option<Algorithm> {
    let kind = std::str::from_utf8(ssh_text(&mut key)?).ok()?;
    let (name, parameter) = match kind {
        "ssh-rsa" => {
            ssh_text(&mut key)?;
            ("RSA", bits(ssh_text(&mut key)?))
        }
        "ssh-dss" => ("DSA", bits(ssh_text(&mut key)?)),
        "ssh-ed25519" | "sk-ssh-ed25519@openssh.com" => ("Ed25519", None),
        "ecdsa-sha2-nistp256" | "sk-ecdsa-sha2-nistp256@openssh.com" => ("ECDSA", Some("P-256")),
        "ecdsa-sha2-nistp384" => ("ECDSA", Some("P-384")),
        "ecdsa-sha2-nistp521" => ("ECDSA", Some("P-521")),
        _ => return None,
    };
    Some(named(name)?.with(parameter))
}

fn open_ssh(into: &mut Cryptography, file: &File, content: &[u8]) -> Option<()> {
    let mut rest = content.strip_prefix(b"openssh-key-v1\0")?;
    let cipher = ssh_text(&mut rest)?;
    ssh_text(&mut rest)?;
    ssh_text(&mut rest)?;
    let (_, after) = rest.split_first_chunk::<4>()?;
    rest = after;
    let algorithm = ssh_algorithm(ssh_text(&mut rest)?)?;
    into.found(algorithm, None, place(file, "private-key"));
    let encrypted = cipher != b"none";
    key(into, file, &algorithm.full_name(), "private-key", encrypted);
    Some(())
}

/// A line of `authorized_keys`, a `.pub` file or a setting: its algorithm and
/// comment. What follows a key in quotes or behind a `=` can be anything, also
/// a password, and is never taken for a comment.
pub(super) fn ssh_key(line: &[u8]) -> Option<(Algorithm, String)> {
    // No key is as short as most lines.
    if line.len() < 40 {
        return None;
    }
    let line = std::str::from_utf8(line).ok()?;
    let is_end = |c: char| c.is_ascii_whitespace() || matches!(c, '"' | '\'');
    let mut words = line.split(is_end).filter(|word| !word.is_empty());
    while let Some(word) = words.next() {
        // `key=ssh-ed25519 AAAA...`
        let name = word.rsplit('=').next().unwrap_or(word);
        let is_name = ["ssh-", "ecdsa-sha2-", "sk-ssh-", "sk-ecdsa-"]
            .iter()
            .any(|start| name.starts_with(start));
        if !is_name {
            continue;
        }
        // Options before a key can begin with the same letters.
        let mut next = words.clone();
        let Some(key) = next.next() else { break };
        let Some(algorithm) = base64(key.as_bytes()).and_then(|key| ssh_algorithm(&key)) else {
            continue;
        };
        let at = name.as_ptr() as usize - line.as_ptr() as usize;
        let is_plain = name == word && !is_quoted(&line[..at]);
        let comment = next.next().filter(|_| is_plain).unwrap_or("public-key");
        return Some((algorithm, comment.to_owned()));
    }
    None
}

/// Whether a quote is still open at the end of this, or ends right there.
fn is_quoted(before: &str) -> bool {
    let mut open = None;
    let mut is_escaped = false;
    for c in before.chars() {
        match (open, c) {
            _ if is_escaped => {}
            (None, '"' | '\'') => open = Some(c),
            (Some(quote), c) if c == quote => open = None,
            _ => {}
        }
        is_escaped = c == '\\' && !is_escaped;
    }
    open.is_some() || before.ends_with(['"', '\''])
}
