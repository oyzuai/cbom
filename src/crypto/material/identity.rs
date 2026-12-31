//! Construct SubjectPublicKeyInfo from public values selected by the readers.

use super::{hexadecimal, plain::push_length, Der, BITS, INTEGER, OID, SEQUENCE};
use crate::Budget;
use num_bigint::BigUint;
use sha2::{Digest, Sha256};

pub(super) const RSA: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01";
pub(super) const RSA_PSS: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x0a";
// OIW elGamalAlgorithm 1.3.14.7.2.1.1.
pub(super) const ELGAMAL: &[u8] = b"\x2b\x0e\x07\x02\x01\x01";
pub(super) const DSA: &[u8] = b"\x2a\x86\x48\xce\x38\x04\x01";
pub(super) const DH: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x03\x01";
pub(super) const DH_PUBLIC_NUMBER: &[u8] = b"\x2a\x86\x48\xce\x3e\x02\x01";
pub(super) const EC: &[u8] = b"\x2a\x86\x48\xce\x3d\x02\x01";
pub(super) const ED25519: &[u8] = b"\x2b\x65\x70";

/// A digest can only be made here, after encoding public key fields as SPKI.
#[derive(Clone, Eq, Ord, PartialEq, PartialOrd, serde::Serialize, serde::Deserialize)]
pub(in crate::crypto) struct Fingerprint(String);

impl Fingerprint {
    pub(in crate::crypto) fn as_str(&self) -> &str {
        &self.0
    }
}

pub(super) fn tagged(tag: u8, parts: &[&[u8]]) -> Vec<u8> {
    let len = parts.iter().map(|part| part.len()).sum();
    let mut out = Vec::with_capacity(len + 6);
    out.push(tag);
    push_length(&mut out, len);
    for part in parts {
        out.extend_from_slice(part);
    }
    out
}

fn magnitude(number: &[u8]) -> Option<&[u8]> {
    if *number.first()? >= 0x80 {
        return None;
    }
    let start = number.iter().position(|byte| *byte != 0)?;
    Some(&number[start..])
}

fn unsigned_integer(number: &[u8]) -> Vec<u8> {
    let pad: &[u8] = if number.first().is_some_and(|byte| *byte >= 0x80) {
        &[0]
    } else {
        &[]
    };
    tagged(INTEGER, &[pad, number])
}

pub(super) fn integer(number: &[u8]) -> Option<Vec<u8>> {
    if number.len() > 8193 {
        return None;
    }
    Some(unsigned_integer(magnitude(number)?))
}

pub(super) fn rsa(modulus: &[u8], exponent: &[u8]) -> Option<Vec<u8>> {
    Some(tagged(SEQUENCE, &[&integer(modulus)?, &integer(exponent)?]))
}

pub(super) fn dsa_params(p: &[u8], q: &[u8], g: &[u8]) -> Option<Vec<u8>> {
    Some(tagged(
        SEQUENCE,
        &[&integer(p)?, &integer(q)?, &integer(g)?],
    ))
}

/// Encode a public key with the algorithm and parameters carried by the format.
pub(super) fn public(oid: &[u8], parameters: &[u8], key: &[u8]) -> Option<Fingerprint> {
    if parameters.len() > 32 * 1024 || key.len() > 32 * 1024 {
        return None;
    }
    let canonical;
    let (parameters, key) = match oid {
        RSA | RSA_PSS => {
            let mut outer = Der(key);
            let mut numbers = outer.sequence()?;
            canonical = rsa(numbers.of(INTEGER)?, numbers.of(INTEGER)?)?;
            if !numbers.0.is_empty() || !outer.0.is_empty() {
                return None;
            }
            let parameters = if oid == RSA {
                if !matches!(parameters, [] | [5, 0]) {
                    return None;
                }
                &[5, 0][..]
            } else {
                if !parameters.is_empty() && !single_parameter(parameters, SEQUENCE) {
                    return None;
                }
                parameters
            };
            (parameters, &canonical[..])
        }
        DSA | DH | DH_PUBLIC_NUMBER | ELGAMAL => {
            if !(oid == DSA && parameters.is_empty()) && !single_parameter(parameters, SEQUENCE) {
                return None;
            }
            let mut numbers = Der(key);
            canonical = integer(numbers.of(INTEGER)?)?;
            if !numbers.0.is_empty() {
                return None;
            }
            (parameters, &canonical[..])
        }
        EC => {
            if !(single_parameter(parameters, OID) || single_parameter(parameters, SEQUENCE))
                || !matches!(key, [2..=4, _, ..])
                || key.len() > 133
            {
                return None;
            }
            (parameters, key)
        }
        _ if parameters.is_empty() && raw_key_size(oid) == Some(key.len()) => (parameters, key),
        _ => return None,
    };
    let algorithm = tagged(SEQUENCE, &[&tagged(OID, &[oid]), parameters]);
    let bits = tagged(BITS, &[&[0], key]);
    let spki = tagged(SEQUENCE, &[&algorithm, &bits]);
    Some(Fingerprint(hexadecimal(&Sha256::digest(spki))))
}

fn single_parameter(der: &[u8], tag: u8) -> bool {
    let mut rest = Der(der);
    rest.of(tag).is_some() && rest.0.is_empty()
}

fn raw_key_size(oid: &[u8]) -> Option<usize> {
    Some(match oid {
        ED25519 | b"\x2b\x65\x6e" => 32,
        b"\x2b\x65\x6f" => 56,
        b"\x2b\x65\x71" => 57,
        [0x60, 0x86, 0x48, 1, 0x65, 3, 4, 4, n @ 1..=3] => [800, 1184, 1568][usize::from(*n - 1)],
        [0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3, n @ 17..=19] => {
            [1312, 1952, 2592][usize::from(*n - 17)]
        }
        [0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3, n @ 20..=31] => {
            [32, 48, 64][usize::from((*n - 20) / 2 % 3)]
        }
        _ => return None,
    })
}

/// The private exponent is used only to recover the public integer g^x mod p.
pub(super) fn public_integer(
    budget: &Budget,
    oid: &[u8],
    parameters: &[u8],
    inner: &[u8],
) -> Option<Vec<u8>> {
    let mut key = Der(inner);
    let exponent = key.of(INTEGER)?;
    if !key.0.is_empty() {
        return None;
    }
    let mut params = Der(parameters).sequence()?;
    let modulus = params.of(INTEGER)?;
    if oid == DSA {
        params.of(INTEGER)?;
    } else if !matches!(oid, DH | DH_PUBLIC_NUMBER) {
        return None;
    }
    let generator = params.of(INTEGER)?;
    if modulus.len() > 1025 || generator.len() > 1025 || exponent.len() > 1025 {
        return None;
    }
    let (modulus, generator, exponent) = (
        magnitude(modulus)?,
        magnitude(generator)?,
        magnitude(exponent)?,
    );
    if modulus.len() > 1024 || generator.len() > modulus.len() || exponent.len() > modulus.len() {
        return None;
    }
    let words = modulus.len().div_ceil(8);
    budget.spend(words * words * exponent.len() * 3)?;
    let [p, g, x] = [modulus, generator, exponent].map(BigUint::from_bytes_be);
    if !p.bit(0) || p.bits() < 2 || g >= p || g.bits() < 2 || x >= p {
        return None;
    }
    let value = g.modpow(&x, &p).to_bytes_be();
    (!matches!(value.as_slice(), [] | [0])).then(|| unsigned_integer(&value))
}
