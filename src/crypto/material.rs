//! Certificates and keys, as files of their own, in key stores, and written into
//! programs and settings. Key identities come from public key fields.

use super::{
    algorithms::{hash, named, size, Algorithm},
    checks::Checks,
    name, settings, Cryptography, Evidence, File, Occurrence, Places, MAX_CERTIFICATES, MAX_NAME,
    MORE_PLACES,
};
use crate::{finder, Budget};
use aho_corasick::AhoCorasick;
use eccoxide::curve::sec2::{p224r1, p256r1, p384r1, p521r1};
use num_bigint::BigUint;
use pkcs1::der::{asn1::ObjectIdentifier, Decode, Encode};
use pkcs8::PrivateKeyInfo;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{borrow::Cow, collections::BTreeSet, fmt::Write, sync::LazyLock};

pub(crate) mod chrome;
mod plain;
use plain::{is_structure, plain};
pub(super) mod extension;
mod identity;
use identity::{Fingerprint, DSA, EC, ED25519, RSA};

const UNKNOWN: &str = "its format is not known";
/// Structures in structures. Real ones stay under ten.
const MAX_DEPTH: usize = 24;
/// The largest certificate or key anyone makes is far smaller.
const MAX_BLOCK: usize = 16 << 20;

/// What is kept of structures that had to be written anew, in all.
const MAX_HELD: usize = 4 * MAX_BLOCK;
pub(super) const MAX_KEYS: usize = 20_000;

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

#[derive(Debug)]
pub(crate) struct ServerCertificate {
    pub(crate) fingerprint: String,
    pub(crate) public_fingerprint: Option<String>,
    pub(crate) key_algorithm: Option<Algorithm>,
    pub(crate) rsa_pss_digests: [bool; 2],
    pub(crate) algorithms: Vec<String>,
    pub(crate) gaps: [Option<&'static str>; 3],
}

/// Keep only cryptographic evidence from a certificate presented by a peer.
pub(crate) fn server_certificate(der: &[u8]) -> Option<ServerCertificate> {
    let certificate = Certificate::read(der, &Budget::of(1 << 17))?.ok()?;
    let key_algorithm = certificate.key.algorithm.as_ref().ok().copied();
    let mut algorithms = certificate
        .signature
        .iter()
        .flatten()
        .copied()
        .map(Algorithm::full_name)
        .collect::<Vec<_>>();
    algorithms.extend(key_algorithm.map(Algorithm::full_name));
    algorithms.sort_unstable();
    algorithms.dedup();
    let unread_algorithm = certificate.signature.is_err()
        || certificate.key.algorithm.is_err()
        || certificate.key.unread;
    let unknown_curve = certificate.key.unknown_curve();
    Some(ServerCertificate {
        fingerprint: crate::contents::sha256(der),
        key_algorithm: key_algorithm.filter(|_| certificate.key.fingerprint.is_some()),
        rsa_pss_digests: certificate.rsa_pss_digests,
        public_fingerprint: certificate
            .key
            .fingerprint
            .map(|key| key.as_str().to_owned()),
        algorithms,
        gaps: [
            unknown_curve.then_some("certificate has an elliptic curve that is not known"),
            (certificate.chrome_unread || !certificate.signature_framed)
                .then_some("certificate has extensions or a signature that could not be read"),
            unread_algorithm.then_some("some certificate algorithms or keys could not be read"),
        ],
    })
}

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
    size(bit_length(number)?)
}

pub(super) fn bit_length(number: &[u8]) -> Option<i32> {
    let zeros = number.iter().take_while(|byte| **byte == 0).count();
    let number = &number[zeros..];
    let first = number.first()?;
    Some(i32::try_from(number.len() * 8).ok()? - i32::try_from(first.leading_zeros()).ok()?)
}

/// An RSA public key in PKCS #1 or SubjectPublicKeyInfo form.
pub(super) fn rsa_public_bits(bytes: &[u8]) -> Option<i32> {
    let mut fields = Der(Der(bytes).only(SEQUENCE)?);
    if let Some(header) = fields.optional(SEQUENCE) {
        let mut header = Der(header);
        if oid(header.of(OID)?)?.as_str() != "1.2.840.113549.1.1.1"
            || !(header.0.is_empty() || header.0 == [5, 0])
        {
            return None;
        }
        let public = fields.only(BITS)?.strip_prefix(&[0])?;
        fields = Der(Der(public).only(SEQUENCE)?);
    }
    let modulus = fields.of(INTEGER)?;
    bit_length(fields.only(INTEGER)?)?;
    bit_length(modulus)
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

#[derive(serde::Serialize, serde::Deserialize)]
struct KeyInfo {
    algorithm: Result<Algorithm, String>,
    fingerprint: Option<Fingerprint>,
    unread: bool,
}

impl KeyInfo {
    fn unknown_curve(&self) -> bool {
        self.algorithm
            .as_ref()
            .is_ok_and(|algorithm| algorithm.name == "EC" && algorithm.parameter.is_none())
    }
}

/// SubjectPublicKeyInfo.
fn public_key(mut key: Der) -> Option<KeyInfo> {
    let mut identifier = key.sequence()?;
    let content = key.of(BITS)?.strip_prefix(&[0])?;
    if !key.0.is_empty() {
        return None;
    }
    let mut algorithm_der = identifier;
    let algorithm = key_algorithm(&mut algorithm_der, || {
        bits(Der(content).sequence()?.of(INTEGER)?)
    });
    let id = identifier.of(OID)?;
    let fingerprint = identity::public(id, identifier.0, content);
    Some(KeyInfo {
        algorithm,
        fingerprint,
        unread: false,
    })
}

fn certificate_key(mut spki: Der) -> Option<KeyInfo> {
    let mut key = public_key(spki)?;
    if let Some(algorithm) = key
        .algorithm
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

fn rsa_pss_digests(mut spki: Der) -> Option<[bool; 2]> {
    use pkcs1::der::asn1::AnyRef;

    let mut identifier = spki.sequence()?;
    identifier.of(OID)?;
    if identifier.0.is_empty() {
        return Some([true; 2]);
    }
    let parameters = pkcs1::RsaPssParams::from_der(identifier.0).ok()?;
    let mask = parameters.mask_gen.parameters?;
    let mgf1 = ObjectIdentifier::new_unwrap("1.2.840.113549.1.1.8");
    if parameters.mask_gen.oid != mgf1
        || [parameters.hash, mask].iter().any(|identifier| {
            identifier
                .parameters
                .is_some_and(|value| value != AnyRef::NULL)
        })
    {
        return None;
    }
    Some(
        [
            (ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.1"), 32),
            (ObjectIdentifier::new_unwrap("2.16.840.1.101.3.4.2.2"), 48),
        ]
        .map(|(digest, salt)| {
            parameters.hash.oid == digest && mask.oid == digest && parameters.salt_len <= salt
        }),
    )
}

#[derive(serde::Serialize, serde::Deserialize)]
pub(super) struct Certificate {
    subject: String,
    issuer: String,
    serial: String,
    #[serde(skip)]
    nonnegative_serial: bool,
    not_before: Option<String>,
    not_after: Option<String>,
    key: KeyInfo,
    signature: Result<Vec<Algorithm>, String>,
    #[serde(skip)]
    signature_framed: bool,
    #[serde(skip)]
    rsa_pss_digests: [bool; 2],
    pub(super) chrome: Option<chrome::Details>,
    chrome_unread: bool,
}

impl Certificate {
    fn read(der: &[u8], budget: &Budget) -> Option<Result<Self, &'static str>> {
        let mut top = Der(der);
        let mut certificate = top.sequence()?;
        let mut body = certificate.sequence()?;
        let mut outer = certificate.sequence()?;
        let outer_identifier = outer.0;
        let outer_id = outer.of(OID)?;
        let signed = certificate.of(BITS)?;
        if !top.0.is_empty() || !certificate.0.is_empty() {
            return None;
        }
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
        let mut parameters = outer;
        let signature_framed = matches!(signed, [0, _, ..])
            && inner.0 == outer_identifier
            && chrome::valid_oid(outer_id)
            && (parameters.0.is_empty() || parameters.item().is_some() && parameters.0.is_empty());
        let rsa_pss_digests = if key
            .algorithm
            .as_ref()
            .is_ok_and(|key| key.name == "RSASSA-PSS")
        {
            rsa_pss_digests(spki).unwrap_or_default()
        } else {
            [false; 2]
        };
        let ecdsa = signature
            .as_ref()
            .is_ok_and(|algorithms| algorithms.iter().any(|algorithm| algorithm.name == "ECDSA"));
        let curve = key
            .algorithm
            .as_ref()
            .ok()
            .filter(|algorithm| algorithm.name == "EC");
        let chrome = if chrome::valid_oid(outer_id)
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
        let nonnegative_serial = matches!(serial, [0..=127, ..]);
        let serial = serial
            .strip_prefix(&[0])
            .filter(|rest| !rest.is_empty())
            .unwrap_or(serial);
        Some(Ok(Self {
            subject: super::name(&distinguished(subject)),
            issuer: super::name(&distinguished(issuer)),
            serial: hexadecimal(serial.get(..64).unwrap_or(serial)),
            nonnegative_serial,
            not_before: time(from),
            not_after: time(to),
            key,
            signature,
            signature_framed,
            rsa_pss_digests,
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
        algorithms.extend(self.key.algorithm.as_ref().ok().map(|a| a.full_name()));
        algorithms.dedup();
        let mut out = json!({"kind": "certificate", "name": self.subject,
            "subject": self.subject, "issuer": self.issuer, "serial": self.serial,
            "fingerprint": fingerprint, "algorithms": algorithms});
        if let Some(public) = &self.key.fingerprint {
            out["public_fingerprint"] = json!(public.as_str());
        }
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
fn private_key(file: &File, der: &[u8]) -> Option<KeyInfo> {
    let mut key = Der(der).sequence()?;
    let version = key.of(INTEGER)?;
    if !matches!(version, [0] | [1]) {
        return None;
    }
    let next = key.item()?;
    match next.tag {
        SEQUENCE => {
            let content = key.of(OCTETS)?;
            let algorithm = key_algorithm(&mut Der(next.content), || {
                let mut numbers = Der(content).sequence()?;
                numbers.of(INTEGER)?;
                bits(numbers.of(INTEGER)?)
            });
            let mut identifier = Der(next.content);
            let id = identifier.of(OID)?;
            let parameters = identifier.0;
            let mut unread = false;
            // RFC 5958 allows an outer public field, after optional attributes.
            key.optional(0xa0);
            let explicit = if version == [1] {
                key.optional(0x81)
            } else {
                None
            };
            let fingerprint = if let Some(explicit) = explicit {
                explicit
                    .strip_prefix(&[0])
                    .and_then(|point| identity::public(id, parameters, point))
            } else if matches!(id, RSA | identity::RSA_PSS) {
                let mut numbers = Der(content).sequence()?;
                numbers.of(INTEGER)?;
                let public = identity::rsa(numbers.of(INTEGER)?, numbers.of(INTEGER)?)
                    .and_then(|public| identity::public(id, parameters, &public));
                unread = public.is_none();
                public
            } else if id == EC {
                let mut sec1 = Der(content).sequence()?;
                if sec1.of(INTEGER)? != [1] {
                    return None;
                }
                sec1.of(OCTETS)?;
                sec1_key(&mut sec1, parameters)
            } else if matches!(id, DSA | identity::DH | identity::DH_PUBLIC_NUMBER) {
                let fingerprint = identity::public_integer(file.budget, id, parameters, content)
                    .and_then(|public| identity::public(id, parameters, &public));
                unread = fingerprint.is_none();
                fingerprint
            } else {
                None
            };
            unread |= !key.0.is_empty() || (explicit.is_some() && fingerprint.is_none());
            Some(KeyInfo {
                algorithm,
                fingerprint,
                unread,
            })
        }
        // SEC 1.
        OCTETS => {
            let mut copy = key;
            let on = copy
                .optional(0xa0)
                .and_then(|named| Der(named).of(OID))
                .and_then(oid);
            let algorithm = Ok(named("EC")?.with(on.as_deref().and_then(curve)));
            let fingerprint = sec1_key(&mut key, &[]);
            Some(KeyInfo {
                algorithm,
                fingerprint,
                unread: false,
            })
        }
        // PKCS #1 has nine numbers, and the older form for DSA has six.
        INTEGER => {
            let p = next.content;
            let size = bits(p);
            let fields = key;
            let mut count = 0;
            while count < 7 && key.optional(INTEGER).is_some() {
                count += 1;
            }
            let mut fields = fields;
            let (algorithm, fingerprint) = match count {
                7 => (
                    named("RSA")?.with(size),
                    identity::rsa(p, fields.of(INTEGER)?)
                        .and_then(|public| identity::public(RSA, &[], &public)),
                ),
                4 if key.0.is_empty() => {
                    let params = identity::dsa_params(p, fields.of(INTEGER)?, fields.of(INTEGER)?)?;
                    let public = identity::integer(fields.of(INTEGER)?)?;
                    (
                        named("DSA")?.with(size),
                        identity::public(DSA, &params, &public),
                    )
                }
                _ => return None,
            };
            let unread = fingerprint.is_none();
            Some(KeyInfo {
                algorithm: Ok(algorithm),
                fingerprint,
                unread,
            })
        }
        _ => None,
    }
}

fn sec1_key(key: &mut Der, parameters: &[u8]) -> Option<Fingerprint> {
    let inner = key.optional(0xa0).unwrap_or_default();
    let parameters = if parameters.is_empty() {
        inner
    } else {
        parameters
    };
    let point = Der(key.optional(0xa1)?).of(BITS)?.strip_prefix(&[0])?;
    identity::public(EC, parameters, point)
}

/// A private key behind a password.
fn encrypted_key(der: &[u8]) -> Option<[Option<Algorithm>; 3]> {
    let mut key = Der(der).sequence()?;
    let id = key.sequence()?.of(OID).and_then(oid)?;
    key.of(OCTETS)?;
    scheme(&id)
}

fn scheme(id: &str) -> Option<[Option<Algorithm>; 3]> {
    let (hash, cipher, bits) = match id {
        "1.2.840.113549.1.5.13" => return Some([named("PBES2"), None, None]),
        // PKCS #5 (RFC 8018, A.3) and PKCS #12 (RFC 7292, C).
        "1.2.840.113549.1.5.1" => ("MD2", "DES-CBC", None),
        "1.2.840.113549.1.5.3" => ("MD5", "DES-CBC", None),
        "1.2.840.113549.1.5.4" => ("MD2", "RC2-CBC", None),
        "1.2.840.113549.1.5.6" => ("MD5", "RC2-CBC", None),
        "1.2.840.113549.1.5.10" => ("SHA-1", "DES-CBC", None),
        "1.2.840.113549.1.5.11" => ("SHA-1", "RC2-CBC", None),
        "1.2.840.113549.1.12.1.1" => ("SHA-1", "RC4", Some("128")),
        "1.2.840.113549.1.12.1.2" => ("SHA-1", "RC4", Some("40")),
        "1.2.840.113549.1.12.1.3" => ("SHA-1", "3DES-CBC", None),
        "1.2.840.113549.1.12.1.4" => ("SHA-1", "3DES-CBC", None),
        "1.2.840.113549.1.12.1.5" => ("SHA-1", "RC2-CBC", Some("128")),
        "1.2.840.113549.1.12.1.6" => ("SHA-1", "RC2-CBC", Some("40")),
        _ if id.starts_with("1.2.840.113549.1.5.") || id.starts_with("1.2.840.113549.1.12.1.") => {
            return Some([None; 3]);
        }
        _ => return None,
    };
    let (base, mode) = cipher
        .strip_suffix("-CBC")
        .map_or((cipher, ""), |base| (base, "cbc"));
    Some([
        named("PBES1"),
        named(hash),
        named(base).map(|algorithm| algorithm.in_mode(mode).with(bits)),
    ])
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

#[derive(Clone, Copy, Default)]
struct Position {
    offset: usize,
    entry: usize,
}

#[derive(Eq, Ord, PartialEq, PartialOrd, serde::Serialize, serde::Deserialize)]
pub(super) enum KeyId {
    Public(Fingerprint),
    At(
        #[serde(with = "crate::wire::path")] String,
        usize,
        usize,
        String,
    ),
}

#[derive(serde::Serialize, serde::Deserialize)]
pub(super) struct Key {
    algorithm: String,
    encrypted: bool,
    clear: bool,
    places: Places,
}

impl KeyId {
    /// How much is kept for a key with this, without its places.
    pub(super) fn kept(&self) -> usize {
        let text = match self {
            Self::At(location, _, _, symbol) => location.len() + symbol.len(),
            Self::Public(_) => 64,
        };
        size_of::<Key>() + text + MAX_NAME
    }
}

impl Key {
    /// The same key in another layer of an image.
    pub(super) fn absorb(&mut self, other: Self) -> Option<usize> {
        let Self {
            algorithm,
            encrypted,
            clear,
            places,
        } = other;
        // One without a place is only known from a certificate or private key.
        if !places.all.is_empty() && (self.places.all.is_empty() || algorithm < self.algorithm) {
            self.algorithm = algorithm;
        }
        self.encrypted |= encrypted;
        self.clear |= clear;
        self.places.absorb(places)
    }
}

/// A symmetric key is known by where the setting is written.
pub(super) fn key_at(
    into: &mut Cryptography,
    algorithm: &str,
    what: &'static str,
    encrypted: bool,
    place: Occurrence,
) {
    let id = KeyId::At(
        place.location.clone(),
        place.line.unwrap_or(0) as usize,
        0,
        name(&place.symbol),
    );
    let path = place.location.clone();
    save_key(into, algorithm, (what, id), encrypted, &path, Some(place));
}

fn save_key(
    into: &mut Cryptography,
    algorithm: &str,
    identity: (&'static str, KeyId),
    encrypted: bool,
    path: &str,
    at: Option<Occurrence>,
) {
    if !into.keys.contains_key(&identity)
        && (into.keys.len() >= MAX_KEYS || !into.keep(identity.1.kept()))
    {
        into.missed(path, "has more keys than are listed");
        return;
    }
    let key = into.keys.entry(identity).or_insert_with(|| Key {
        algorithm: name(algorithm),
        encrypted: false,
        clear: false,
        places: Places::default(),
    });
    if let Some(at) = at {
        if key.places.all.is_empty() || algorithm < key.algorithm.as_str() {
            key.algorithm = name(algorithm);
        }
        key.encrypted |= encrypted;
        key.clear |= !encrypted;
        if !key
            .places
            .add(at, Checks::Unseen, &mut into.kept, &mut into.dotnet)
        {
            into.missed(path, MORE_PLACES);
        }
    }
}

fn key(
    into: &mut Cryptography,
    file: &File,
    algorithm: &str,
    what: &'static str,
    encrypted: bool,
    fingerprint: Option<Fingerprint>,
    position: Position,
) {
    if let Some(public) = fingerprint.as_ref().filter(|_| what == "private-key") {
        save_key(
            into,
            algorithm,
            ("public-key", KeyId::Public(public.clone())),
            false,
            file.path,
            None,
        );
    }
    let id = fingerprint.map_or_else(
        || {
            KeyId::At(
                file.path.to_owned(),
                position.offset,
                position.entry,
                String::new(),
            )
        },
        KeyId::Public,
    );
    save_key(
        into,
        algorithm,
        (what, id),
        encrypted,
        file.path,
        Some(place(file, what)),
    );
}

pub(super) fn keys(into: &Cryptography, findings: &mut Vec<Value>, named: usize) {
    let certified: BTreeSet<_> = into
        .certificates
        .values()
        .filter_map(|(certificate, _)| certificate.key.fingerprint.as_ref())
        .collect();
    for ((what, id), key) in &into.keys {
        let words = what.replace('-', " ");
        let algorithm = &key.algorithm;
        let mut out = json!({"kind": "key", "name": format!("{algorithm} {words}"),
            "type": what, "algorithm": algorithm, "encrypted": key.encrypted});
        match id {
            KeyId::Public(public) => {
                out["public_fingerprint"] = json!(public.as_str());
                if *what == "private-key" && certified.contains(public) {
                    out["with_certificate"] = json!(true);
                }
            }
            KeyId::At(path, offset, entry, symbol) => {
                out["key_place"] = json!([path, offset, entry, symbol]);
                if *what == "private-key" {
                    out["public_half_missing"] = json!(true);
                }
            }
        }
        if key.encrypted && key.clear {
            out["also_unencrypted"] = json!(true);
        }
        key.places.render(&mut out, named);
        findings.push(out);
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
    info: KeyInfo,
    what: &'static str,
    position: Position,
) {
    if info.unread {
        into.missed(file.path, "has a public key that could not be read");
    }
    match info.algorithm {
        Ok(algorithm) => {
            into.found(algorithm, None, place(file, what));
            key(
                into,
                file,
                &algorithm.full_name(),
                what,
                false,
                info.fingerprint,
                position,
            );
        }
        Err(id) => unknown(into, file, &id),
    }
}

fn locked_key(
    into: &mut Cryptography,
    file: &File,
    scheme: [Option<Algorithm>; 3],
    position: Position,
) {
    let [scheme, hash, cipher] = scheme;
    if let Some(algorithm) = scheme {
        into.found_password_scheme(algorithm, place(file, "private-key"));
    }
    for algorithm in [hash, cipher].into_iter().flatten() {
        into.found(algorithm, None, place(file, "private-key"));
    }
    key(into, file, "Encrypted", "private-key", true, None, position);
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
    match &certificate.key.algorithm {
        Ok(algorithm) => {
            into.found(*algorithm, None, at.clone());
            if let Some(public) = &certificate.key.fingerprint {
                save_key(
                    into,
                    &algorithm.full_name(),
                    ("public-key", KeyId::Public(public.clone())),
                    false,
                    file.path,
                    None,
                );
            }
            if certificate.key.unknown_curve() {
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
                into.found(algorithm.for_signature(), None, at.clone());
            }
        }
        Err(id) => unknown(into, file, id),
    }
    let (_, places) = into
        .certificates
        .entry(fingerprint)
        .or_insert_with(|| (certificate, Places::default()));
    if !places.add(at, Checks::Unseen, &mut into.kept, &mut into.dotnet) {
        into.missed(file.path, MORE_PLACES);
    }
    true
}

/// Who signed something, from what goes with it (PKCS #7).
pub(super) fn message(into: &mut Cryptography, file: &File, der: &[u8]) -> bool {
    message_at(into, file, der, 0)
}

fn message_at(into: &mut Cryptography, file: &File, der: &[u8], offset: usize) -> bool {
    let mut position = Position { offset, entry: 0 };
    let seen = open(into, file, der, 0, MAX_HELD, &mut position);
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
fn open(
    into: &mut Cryptography,
    file: &File,
    der: &[u8],
    depth: usize,
    room: usize,
    position: &mut Position,
) -> Seen {
    if der.len() > room {
        return hunt(into, file, der, depth, room, position);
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
    hunt(into, file, &plain, depth, room, position)
}

/// Everything in a structure that is a certificate or a key: signatures and
/// key stores hold them several levels down.
fn hunt(
    into: &mut Cryptography,
    file: &File,
    der: &[u8],
    depth: usize,
    room: usize,
    position: &mut Position,
) -> Seen {
    let mut seen = Seen::default();
    let mut rest = Der(der);
    while let Some(item) = rest.item() {
        if file.budget.spend(1).is_none() {
            into.missed(file.path, crate::SPENT);
            return Seen {
                found: true,
                ..seen
            };
        }
        if item.tag == SEQUENCE {
            if certificate(into, file, item.whole) {
                seen.found = true;
                continue;
            }
            if let Some(scheme) = encrypted_key(item.whole) {
                locked_key(into, file, scheme, *position);
                position.entry += 1;
                seen.found = true;
                continue;
            }
            if let Some(info) = private_key(file, item.whole) {
                known_key(into, file, info, "private-key", *position);
                position.entry += 1;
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
            let mut inner = open(into, file, item.content, depth + 1, room, position);
            inner.unread &= inner.found || is_structure(item.content);
            seen.add(inner);
        } else {
            // Texts in pieces that `plain` could not join.
            seen.unread |= match item.tag & !0x20 {
                BITS => true,
                OCTETS => !are_pieces(item.content),
                _ => false,
            };
            seen.add(hunt(into, file, item.content, depth + 1, room, position));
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
        if let Some(info) = Der(bytes).sequence().and_then(public_key) {
            file.budget.spend(bytes.len()).ok_or(crate::SPENT)?;
            known_key(into, file, info, "public-key", Position::default());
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
    for entry in 0..entries {
        file.budget.spend(1)?;
        let kind = long(take(4)?)?;
        let alias = short(take(2)?)?;
        take(alias + 8)?;
        let certificates = match kind {
            1 => {
                locked = true;
                let length = long(take(4)?)?;
                take(length)?;
                key(
                    into,
                    file,
                    "Encrypted",
                    "private-key",
                    true,
                    None,
                    Position { offset: 0, entry },
                );
                long(take(4)?)?
            }
            2 => 1,
            3 if file.bytes.starts_with(&[0xce; 4]) => {
                into.missed(
                    file.path,
                    "has a secret key behind a password, and what is behind it was not read",
                );
                key(
                    into,
                    file,
                    "Encrypted",
                    "secret-key",
                    true,
                    None,
                    Position { offset: 0, entry },
                );
                // Its serialized object has no length in the outer store.
                return Some(());
            }
            _ => return None,
        };
        for _ in 0..certificates {
            if version == 2 {
                let name = short(take(2)?)?;
                take(name)?;
            }
            let length = long(take(4)?)?;
            file.budget.spend(length)?;
            if !certificate(into, file, take(length)?) {
                return None;
            }
        }
    }
    if locked {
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

pub(super) enum PemIdentity {
    Certificate(Fingerprint),
    PrivateKey(Fingerprint),
}

/// The first certificate or the private key in a PEM file with a known path.
pub(super) fn pem_identity(file: &File) -> Option<PemIdentity> {
    let rest = file.bytes.strip_prefix(b"-----BEGIN ")?;
    if rest.len() > MAX_BLOCK {
        return None;
    }
    file.budget.spend(rest.len())?;
    let (header, rest) = std::str::from_utf8(rest).ok()?.split_once('\n')?;
    let label = header.trim_end_matches('\r').strip_suffix("-----")?;
    let (body, end) = rest.split_once("\n-----END ")?;
    let end = end.strip_prefix(label)?.strip_prefix("-----")?;
    let end = if end.is_empty() {
        end
    } else {
        end.strip_prefix("\r\n")
            .or_else(|| end.strip_prefix('\n'))?
    };
    let body = body.as_bytes();
    let payload = body
        .iter()
        .copied()
        .filter(|&byte| !matches!(byte, b'\r' | b'\n' | b' ' | b'\t'));
    let length = strict_base64_len(payload)?;
    let der = base64(body).filter(|der| der.len() == length)?;
    match label {
        "CERTIFICATE" => {
            let cert = Certificate::read(&der, file.budget)?.ok()?;
            if !cert.nonnegative_serial {
                return None;
            }
            cert.key.fingerprint.map(PemIdentity::Certificate)
        }
        "PRIVATE KEY" | "RSA PRIVATE KEY" | "EC PRIVATE KEY"
            if der.len() <= 8192 && end.trim_ascii().is_empty() =>
        {
            checked_private_identity(file, label, &der).map(PemIdentity::PrivateKey)
        }
        _ => None,
    }
}

fn checked_private_identity(file: &File, label: &str, der: &[u8]) -> Option<Fingerprint> {
    match label {
        "RSA PRIVATE KEY" => checked_rsa_identity(file.budget, der),
        "EC PRIVATE KEY" => checked_ec_identity(file.budget, der, None),
        _ => {
            let key = PrivateKeyInfo::from_der(der).ok()?;
            if key.public_key.is_some() {
                return None;
            }
            match key.algorithm.oid.as_bytes() {
                RSA if key.algorithm.parameters.is_none_or(|value| value.is_null()) => {
                    checked_rsa_identity(file.budget, key.private_key)
                }
                EC => checked_ec_identity(
                    file.budget,
                    key.private_key,
                    Some(key.algorithm.parameters_oid().ok()?),
                ),
                _ => None,
            }
        }
    }
}

fn checked_ec_identity(
    budget: &Budget,
    der: &[u8],
    outer_curve: Option<ObjectIdentifier>,
) -> Option<Fingerprint> {
    let key = sec1::EcPrivateKey::from_der(der).ok()?;
    let curve = outer_curve.or_else(|| key.parameters?.named_curve())?;
    let parameters = identity::tagged(OID, &[curve.as_bytes()]);
    budget.spend(64 * 1024)?;
    macro_rules! point {
        ($curve:ident) => {{
            let scalar = $curve::Scalar::from_slice(key.private_key)?;
            let point = $curve::Point::mul_base(&scalar).to_affine()?;
            let (x, y) = point.to_coordinate();
            [&[4][..], &x.to_bytes(), &y.to_bytes()].concat()
        }};
    }
    let point = match curve.as_bytes() {
        b"\x2b\x81\x04\x00\x21" => point!(p224r1),
        b"\x2a\x86\x48\xce\x3d\x03\x01\x07" => point!(p256r1),
        b"\x2b\x81\x04\x00\x22" => point!(p384r1),
        b"\x2b\x81\x04\x00\x23" => point!(p521r1),
        _ => return None,
    };
    identity::public(EC, &parameters, &point)
}

/// Read the two-prime form and check the private and CRT fields in RFC 8017.
fn checked_rsa_identity(budget: &Budget, der: &[u8]) -> Option<Fingerprint> {
    let key = pkcs1::RsaPrivateKey::try_from(der).ok()?;
    let width = key.modulus.as_bytes().len();
    let fields = [
        key.modulus,
        key.public_exponent,
        key.private_exponent,
        key.prime1,
        key.prime2,
        key.exponent1,
        key.exponent2,
        key.coefficient,
    ];
    if key.version() != pkcs1::Version::TwoPrime
        || width > 1024
        || fields.iter().any(|field| field.as_bytes().len() > width)
    {
        return None;
    }
    budget.spend(width * width)?;
    let [n, e, d, p, q, dp, dq, coefficient] =
        fields.map(|field| BigUint::from_bytes_be(field.as_bytes()));
    let one = BigUint::from(1_u8);
    if e <= one
        || e.bits() > 31
        || !e.bit(0)
        || !p.bit(0)
        || !q.bit(0)
        || p <= one
        || q <= one
        || d >= n
        || d.bits() <= n.bits() / 2
        || &p * &q != n
        || coefficient >= p
    {
        return None;
    }
    let distance = std::cmp::max(&p, &q) - std::cmp::min(&p, &q);
    let p_minus_one = &p - &one;
    let q_minus_one = &q - &one;
    if distance.bits() <= (n.bits() / 2).saturating_sub(100)
        || &d % &p_minus_one != dp
        || &d % &q_minus_one != dq
        || (&e * &dp) % p_minus_one != one
        || (&e * &dq) % q_minus_one != one
        || (q * coefficient) % p != one
    {
        return None;
    }
    identity::public(RSA, &[], &key.public_key().to_der().ok()?)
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
        let Some(start) = begun.take() else {
            continue;
        };
        if found.start() - start > MAX_BLOCK {
            into.missed(file.path, "has a block that is too large to be a key");
            continue;
        }
        if file.budget.spend(found.start() - start).is_none() {
            into.missed(file.path, crate::SPENT);
            break;
        }
        let rest = &file.bytes[start..found.start()];
        let head = &rest[..rest.len().min(64)];
        let Some(end) = head.windows(5).position(|window| window == b"-----") else {
            continue;
        };
        if let Ok(label) = std::str::from_utf8(&head[..end]) {
            block(into, file, label, &rest[end + 5..], is_text, start);
        }
    }
    marks
}

fn block(
    into: &mut Cryptography,
    file: &File,
    label: &str,
    body: &[u8],
    is_text: bool,
    offset: usize,
) {
    // Go calls the keys of its own tests so, and programs do ship them.
    let label = match label {
        "RSA TESTING KEY" => "RSA PRIVATE KEY",
        "TESTING KEY" => "PRIVATE KEY",
        label => label,
    };
    // The older way to protect a key says so in lines before it.
    let locked = body.windows(9).position(|window| window == b"ENCRYPTED");
    if label.ends_with("PRIVATE KEY") && locked.is_some() {
        key(
            into,
            file,
            "Encrypted",
            "private-key",
            true,
            None,
            Position { offset, entry: 0 },
        );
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
    let position = Position { offset, entry: 0 };
    let read = match label {
        // OpenSSL passes over what is behind a certificate, and puts there what
        // a trusted one is trusted for.
        "CERTIFICATE" | "X509 CERTIFICATE" | "TRUSTED CERTIFICATE" => {
            let mut rest = Der(&der);
            let item = rest.item();
            let read = item.is_some_and(|item| certificate(into, file, item.whole));
            if read && label != "TRUSTED CERTIFICATE" && !rest.0.is_empty() {
                into.missed(file.path, "has bytes behind a certificate");
            }
            read
        }
        "PUBLIC KEY" => match Der(&der).sequence().and_then(public_key) {
            Some(info) => {
                known_key(into, file, info, "public-key", position);
                true
            }
            None => false,
        },
        "RSA PUBLIC KEY" => identity::public(RSA, &[], &der).is_some_and(|fingerprint| {
            let size = Der(&der)
                .sequence()
                .and_then(|mut key| bits(key.of(INTEGER)?));
            let algorithm = Ok(named("RSA").expect("known").with(size));
            let info = KeyInfo {
                algorithm,
                fingerprint: Some(fingerprint),
                unread: false,
            };
            known_key(into, file, info, "public-key", position);
            true
        }),
        "PRIVATE KEY" | "RSA PRIVATE KEY" | "EC PRIVATE KEY" | "DSA PRIVATE KEY" => {
            match private_key(file, &der) {
                Some(info) => {
                    known_key(into, file, info, "private-key", position);
                    true
                }
                None => false,
            }
        }
        "ENCRYPTED PRIVATE KEY" => match encrypted_key(&der) {
            Some(scheme) => {
                locked_key(into, file, scheme, position);
                true
            }
            None => false,
        },
        "OPENSSH PRIVATE KEY" => open_ssh(into, file, &der, position).is_some(),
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
        "PKCS7" | "CMS" => message_at(into, file, &der, offset),
        "CERTIFICATE REQUEST" | "NEW CERTIFICATE REQUEST" => {
            let request = Der(&der).sequence().and_then(|mut request| {
                let mut body = request.sequence()?;
                body.of(INTEGER)?;
                body.sequence()?;
                public_key(body.sequence()?)
            });
            match request {
                Some(info) => {
                    known_key(into, file, info, "public-key", position);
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

pub(super) fn strict_base64_len(bytes: impl Iterator<Item = u8>) -> Option<usize> {
    base64_len(bytes, true)
}

pub(super) fn base64_len(bytes: impl Iterator<Item = u8>, strict: bool) -> Option<usize> {
    let (mut digits, mut pad, mut last) = (0usize, 0, 0);
    for byte in bytes {
        match byte {
            b'=' => pad += 1,
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'+' | b'/' if pad == 0 => {
                digits += 1;
                last = byte;
            }
            _ => return None,
        }
    }
    let valid = match (digits % 4, pad) {
        (0, 0) => true,
        (2 | 3, 0) => !strict,
        (2, 2) => !strict || b"AQgw".contains(&last),
        (3, 1) => !strict || b"AEIMQUYcgkosw048".contains(&last),
        _ => false,
    };
    (digits > 0 && valid).then_some(digits * 3 / 4)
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

/// The wire encodings from RFC 4253, RFC 5656 and RFC 8709.
fn ssh_public(mut key: &[u8], expected: Option<&[u8]>) -> Option<(Algorithm, Fingerprint)> {
    let kind = ssh_text(&mut key)?;
    if expected.is_some_and(|expected| expected != kind) {
        return None;
    }
    let (algorithm, fingerprint) = match kind {
        b"ssh-rsa" => {
            let e = ssh_text(&mut key)?;
            let n = ssh_text(&mut key)?;
            let public = identity::rsa(n, e)?;
            (
                named("RSA")?.with(bits(n)),
                identity::public(RSA, &[], &public)?,
            )
        }
        b"ssh-dss" => {
            let p = ssh_text(&mut key)?;
            let q = ssh_text(&mut key)?;
            let g = ssh_text(&mut key)?;
            let y = identity::integer(ssh_text(&mut key)?)?;
            let params = identity::dsa_params(p, q, g)?;
            (
                named("DSA")?.with(bits(p)),
                identity::public(DSA, &params, &y)?,
            )
        }
        b"ssh-ed25519" | b"sk-ssh-ed25519@openssh.com" | b"ssh-ed448" => {
            let point = ssh_text(&mut key)?;
            if kind.starts_with(b"sk-") {
                ssh_text(&mut key)?;
            }
            let (algorithm, id) = if kind == b"ssh-ed448" {
                ("Ed448", &b"\x2b\x65\x71"[..])
            } else {
                ("Ed25519", ED25519)
            };
            (named(algorithm)?, identity::public(id, &[], point)?)
        }
        b"ecdsa-sha2-nistp256"
        | b"ecdsa-sha2-nistp384"
        | b"ecdsa-sha2-nistp521"
        | b"sk-ecdsa-sha2-nistp256@openssh.com" => {
            let curve = ssh_text(&mut key)?;
            if !kind
                .strip_suffix(b"@openssh.com")
                .unwrap_or(kind)
                .ends_with(curve)
            {
                return None;
            }
            let (name, oid): (&str, &[u8]) = match curve {
                b"nistp256" => ("P-256", b"\x2a\x86\x48\xce\x3d\x03\x01\x07"),
                b"nistp384" => ("P-384", b"\x2b\x81\x04\x00\x22"),
                b"nistp521" => ("P-521", b"\x2b\x81\x04\x00\x23"),
                _ => return None,
            };
            let point = ssh_text(&mut key)?;
            if kind.starts_with(b"sk-") {
                ssh_text(&mut key)?;
            }
            let params = identity::tagged(OID, &[oid]);
            (
                named("ECDSA")?.with(Some(name)),
                identity::public(EC, &params, point)?,
            )
        }
        _ => return None,
    };
    key.is_empty().then_some((algorithm, fingerprint))
}

fn ssh_private(
    into: &mut Cryptography,
    file: &File,
    algorithm: Algorithm,
    fingerprint: Fingerprint,
    encrypted: bool,
    position: Position,
) {
    into.found(algorithm, None, place(file, "private-key"));
    key(
        into,
        file,
        &algorithm.full_name(),
        "private-key",
        encrypted,
        Some(fingerprint),
        position,
    );
}

fn open_ssh(
    into: &mut Cryptography,
    file: &File,
    content: &[u8],
    mut position: Position,
) -> Option<()> {
    static MAGIC: [u8; 15] = crate::turned(b"openssh-key-v1\0");
    let mut rest = content.strip_prefix(crate::mark(&MAGIC).as_slice())?;
    let cipher = ssh_text(&mut rest)?;
    ssh_text(&mut rest)?;
    ssh_text(&mut rest)?;
    let (count, after) = rest.split_first_chunk::<4>()?;
    rest = after;
    let count = u32::from_be_bytes(*count);
    if count == 0 {
        return None;
    }
    for _ in 0..count {
        file.budget.spend(1)?;
        let public = ssh_text(&mut rest)?;
        if let Some((algorithm, fingerprint)) = ssh_public(public, None) {
            ssh_private(
                into,
                file,
                algorithm,
                fingerprint,
                cipher != b"none",
                position,
            );
        } else {
            into.missed(
                file.path,
                "has an OpenSSH public key that could not be read",
            );
            key(
                into,
                file,
                "Unknown",
                "private-key",
                cipher != b"none",
                None,
                position,
            );
        }
        position.entry += 1;
    }
    let private = ssh_text(&mut rest)?;
    (!private.is_empty() && rest.is_empty()).then_some(())
}

/// PuTTY's outer text format gives the public SSH wire blob in its own field.
pub(super) fn putty(into: &mut Cryptography, file: &File) -> Option<Result<(), &'static str>> {
    static MAGIC: [u8; 20] = crate::turned(b"PuTTY-User-Key-File-");
    let body = file.bytes.strip_prefix(crate::mark(&MAGIC).as_slice())?;
    if body.len() > MAX_BLOCK || file.budget.spend(body.len()).is_none() {
        return Some(Err(crate::SPENT));
    }
    let read = read_putty(into, file, body);
    if read.is_none() {
        // It can be another file that only begins like one.
        embedded(into, file, true);
    }
    Some(read.ok_or("has a PuTTY key whose public part could not be read"))
}

fn read_putty(into: &mut Cryptography, file: &File, body: &[u8]) -> Option<()> {
    let mut lines = body
        .split(|byte| matches!(byte, b'\r' | b'\n'))
        .filter(|line| !line.is_empty());
    let first = lines.next()?;
    let (version, kind) = first.split_at_checked(3)?;
    if !matches!(version, b"2: " | b"3: ") {
        return None;
    }
    let cipher = lines.next()?.strip_prefix(b"Encryption: ")?;
    if !matches!(cipher, b"none" | b"aes256-cbc") {
        return None;
    }
    lines.next()?.strip_prefix(b"Comment: ")?;
    let count = line_count(lines.next()?.strip_prefix(b"Public-Lines: ")?)?;
    if count == 0 || count > MAX_BLOCK / 64 {
        return None;
    }
    let mut text = Vec::new();
    for _ in 0..count {
        let line = lines.next()?;
        if !is_putty_line(line) {
            return None;
        }
        text.extend_from_slice(line);
    }
    let (algorithm, public) = ssh_public(&base64(&text)?, Some(kind))?;
    // Confirm the envelope without decoding the private section. Nothing else
    // may stand in it, since nobody would look at that.
    let count = loop {
        let line = lines.next()?;
        if let Some(count) = line.strip_prefix(b"Private-Lines: ") {
            break line_count(count)?;
        }
        let is_known = [&b"Key-Derivation: "[..], b"Argon2-"]
            .iter()
            .any(|start| line.starts_with(start));
        if !is_known {
            return None;
        }
    };
    if count == 0 {
        return None;
    }
    for _ in 0..count {
        if !is_putty_line(lines.next()?) {
            return None;
        }
    }
    lines.next()?.strip_prefix(b"Private-MAC: ")?;
    if lines.next().is_some() {
        return None;
    }
    ssh_private(
        into,
        file,
        algorithm,
        public,
        cipher != b"none",
        Position::default(),
    );
    Some(())
}

fn is_putty_line(line: &[u8]) -> bool {
    line.len() <= 64
        && line
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || b"+/=".contains(&b))
}

fn line_count(text: &[u8]) -> Option<usize> {
    std::str::from_utf8(text).ok()?.parse().ok()
}

/// Whether each line of a file is a public key, with a comment behind it. In any
/// other file what follows a key can be anything, also a password.
fn has_ssh_keys(name: &str) -> bool {
    name.starts_with("authorized_keys") || name == "known_hosts" || name.ends_with(".pub")
}

/// A line of `authorized_keys`, a `.pub` file or a setting.
pub(super) fn ssh_key(into: &mut Cryptography, file: &File, line: &[u8]) -> bool {
    // No key is as short as most lines.
    if line.len() < 40 || line.trim_ascii_start().starts_with(b"#") {
        return false;
    }
    let Ok(line) = std::str::from_utf8(line) else {
        return false;
    };
    let is_end = |c: char| c.is_ascii_whitespace() || matches!(c, '"' | '\'');
    let mut words = line.split(is_end).filter(|word| !word.is_empty());
    let has_keys = file.name() == "authorized_keys" || file.name().ends_with(".pub");
    let (mut is_broken, mut is_damaged) = (false, false);
    while let Some(word) = words.next() {
        // `key=ssh-ed25519 AAAA...`
        let kind = word.rsplit('=').next().unwrap_or(word);
        let is_kind = ["ssh-", "ecdsa-sha2-", "sk-ssh-", "sk-ecdsa-"]
            .iter()
            .any(|start| kind.starts_with(start));
        if !is_kind {
            continue;
        }
        // Options before a key can begin with the same letters.
        let mut next = words.clone();
        let Some(blob) = next.next() else { break };
        if blob.len() > MAX_BLOCK || file.budget.spend(blob.len()).is_none() {
            into.missed(file.path, crate::SPENT);
            return true;
        }
        let Some((algorithm, fingerprint)) =
            base64(blob.as_bytes()).and_then(|public| ssh_public(&public, Some(kind.as_bytes())))
        else {
            is_broken = true;
            // Every key begins like this, and nothing in an option does.
            is_damaged |= blob.starts_with("AAAA");
            continue;
        };
        if is_damaged && has_keys {
            into.missed(file.path, "has an SSH public key that could not be read");
        }
        let behind = blob.as_ptr() as usize + blob.len() - line.as_ptr() as usize;
        let is_comment =
            has_ssh_keys(file.name()) && kind == word && !line[behind..].contains(['"', '\'']);
        let comment = next.next().filter(|_| is_comment).unwrap_or("public-key");
        into.found(algorithm, None, place(file, &name(comment)));
        key(
            into,
            file,
            &algorithm.full_name(),
            "public-key",
            false,
            Some(fingerprint),
            Position::default(),
        );
        return true;
    }
    if is_broken && has_keys {
        into.missed(file.path, "has an SSH public key that could not be read");
    }
    false
}
