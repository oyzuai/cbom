//! The certificate fields used to describe Google's Chrome P-256 plan.

use super::{Der, BITS, INTEGER, MAX_DEPTH, OCTETS, OID, SEQUENCE};
use crate::{mark, turned};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

pub(crate) const RULE: &str = "chrome-p256-plan";
pub(crate) const DATE: &str = "2027-03-15";
pub(crate) const READ: &str = "2026-12-27";
pub(crate) const SOURCE: &str =
    "https://blog.google/security/keeping-https-connections-safe-in-chrome/";
pub(crate) const PLAN: &str = "On March 15, 2027, Chrome plans to stop trusting ECDSA P-256 CA keys in chains ending in the Chrome Root Store. Locally trusted private CAs are outside the plan. Google separately advises migrating P-256 server keys. This scan cannot tell whether a chain ends in the Chrome Root Store, which certificate a server sends, or whether a file is used. Google's post was read December 27, 2026.";

pub(crate) const AUTHORITY: &str = "authority";
pub(crate) const ISSUED: &str = "issued-by-authority";
pub(crate) const MAY_BE_ISSUED: &str = "may-be-issued-by-authority";
pub(crate) const SERVER: &str = "server-key";

type DigestBytes = [u8; 32];

#[derive(serde::Serialize, serde::Deserialize)]
pub(in crate::crypto) struct Details {
    issuer: DigestBytes,
    subject: DigestBytes,
    key: DigestBytes,
    extensions: Extensions,
    #[serde(deserialize_with = "crate::wire::label")]
    curve: Option<crate::wire::Static>,
    /// The longest unsigned integer in an ECDSA signature, in bytes.
    ecdsa_width: Option<usize>,
}

impl Details {
    pub(super) fn read(
        fields: Der,
        issuer: &[u8],
        subject: &[u8],
        key: &[u8],
        curve: Option<&'static str>,
        ecdsa_signature: Option<&[u8]>,
    ) -> Option<Self> {
        let extensions = Extensions::read(fields)?;
        let ecdsa_width = match ecdsa_signature {
            Some(signature) => Some(signature_width(signature)?),
            None => None,
        };
        Some(Self {
            issuer: digest(issuer),
            subject: digest(subject),
            key: digest(key),
            extensions,
            curve,
            ecdsa_width,
        })
    }

    pub(in crate::crypto) fn roles(&self, issuers: &Issuers) -> Vec<&'static str> {
        let fields = &self.extensions;
        let mut roles = Vec::new();
        if !fields.for_tls {
            return roles;
        }
        let p256 = self.curve == Some("P-256");
        if p256 && fields.ca {
            roles.push(AUTHORITY);
        }
        if let Some(width) = self.ecdsa_width {
            let issuer = fields.aki.and_then(|aki| issuers.get(&(self.issuer, aki)));
            // The integers of a signature can be shorter than its curve, but never longer. It can
            // only be the certificate's own when its key is on a curve of about that size.
            let own_width = match self.curve {
                Some("P-256" | "secp256k1" | "brainpoolP256r1" | "brainpoolP256t1") => true,
                Some("P-224" | "brainpoolP224r1" | "brainpoolP224t1") => width <= 28,
                Some("P-192" | "brainpoolP192r1" | "brainpoolP192t1") => width <= 24,
                _ => false,
            };
            let self_issued = own_width
                && self.issuer == self.subject
                && !matches!((fields.aki, fields.ski), (Some(aki), Some(ski)) if aki != ski);
            match issuer {
                Some(Some(key)) if key.p256_for_tls && width <= 32 => {
                    if self.issuer != self.subject || key.digest != self.key {
                        roles.push(ISSUED);
                    }
                }
                _ if width <= 32 && !self_issued => roles.push(MAY_BE_ISSUED),
                _ => {}
            }
        }
        if p256 && !fields.ca {
            roles.push(SERVER);
        }
        roles
    }

    pub(in crate::crypto) fn public_key(&self) -> String {
        super::hexadecimal(&self.key)
    }
}

#[derive(PartialEq, Eq)]
pub(in crate::crypto) struct IssuerKey {
    digest: DigestBytes,
    p256_for_tls: bool,
}

type IssuerNameAndKeyId = (DigestBytes, DigestBytes);
pub(in crate::crypto) type Issuers = BTreeMap<IssuerNameAndKeyId, Option<IssuerKey>>;

pub(in crate::crypto) fn issuers<'a>(certs: impl Iterator<Item = &'a Details>) -> Issuers {
    let mut issuers = Issuers::new();
    for cert in certs.filter(|cert| cert.extensions.ca) {
        let Some(ski) = cert.extensions.ski else {
            continue;
        };
        let key = IssuerKey {
            digest: cert.key,
            p256_for_tls: cert.curve == Some("P-256") && cert.extensions.for_tls,
        };
        issuers
            .entry((cert.subject, ski))
            .and_modify(|known| {
                if known.as_ref() != Some(&key) {
                    *known = None;
                }
            })
            .or_insert(Some(key));
    }
    issuers
}

fn digest(bytes: &[u8]) -> DigestBytes {
    Sha256::digest(bytes).into()
}

/// P-256 domain parameters (SEC 2, secp256r1).
pub(super) fn p256_parameters(mut domain: Der) -> Option<()> {
    const PRIME_FIELD: &[u8] = b"\x2a\x86\x48\xce\x3d\x01\x01";
    // With each bit turned, or this program would be taken for one that uses the curve.
    let p = mark(
        const {
            &turned(
                b"\xff\xff\xff\xff\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\
        \x00\x00\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff",
            )
        },
    );
    let a = mark(
        const {
            &turned(
                b"\xff\xff\xff\xff\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\
        \x00\x00\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xfc",
            )
        },
    );
    let b = mark(
        const {
            &turned(
                b"\x5a\xc6\x35\xd8\xaa\x3a\x93\xe7\xb3\xeb\xbd\x55\x76\x98\x86\xbc\
        \x65\x1d\x06\xb0\xcc\x53\xb0\xf6\x3b\xce\x3c\x3e\x27\xd2\x60\x4b",
            )
        },
    );
    let x = mark(
        const {
            &turned(
                b"\x6b\x17\xd1\xf2\xe1\x2c\x42\x47\xf8\xbc\xe6\xe5\x63\xa4\x40\xf2\
        \x77\x03\x7d\x81\x2d\xeb\x33\xa0\xf4\xa1\x39\x45\xd8\x98\xc2\x96",
            )
        },
    );
    let y = mark(
        const {
            &turned(
                b"\x4f\xe3\x42\xe2\xfe\x1a\x7f\x9b\x8e\xe7\xeb\x4a\x7c\x0f\x9e\x16\
        \x2b\xce\x33\x57\x6b\x31\x5e\xce\xcb\xb6\x40\x68\x37\xbf\x51\xf5",
            )
        },
    );
    let order = mark(
        const {
            &turned(
                b"\xff\xff\xff\xff\x00\x00\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff\
        \xbc\xe6\xfa\xad\xa7\x17\x9e\x84\xf3\xb9\xca\xc2\xfc\x63\x25\x51",
            )
        },
    );
    if domain.of(INTEGER)? != [1] {
        return None;
    }
    let mut field = domain.sequence()?;
    if field.of(OID)? != PRIME_FIELD || *unsigned(field.only(INTEGER)?)? != p {
        return None;
    }
    let mut coefficients = domain.sequence()?;
    if *coefficients.of(OCTETS)? != a || *coefficients.of(OCTETS)? != b {
        return None;
    }
    if !coefficients.0.is_empty() {
        coefficients.only(BITS)?;
    }
    let base = domain.of(OCTETS)?;
    let base_matches = match base.split_first()? {
        (&0x03, point) => *point == x,
        (&0x04, point) => point.split_at_checked(x.len()) == Some((&x[..], &y[..])),
        _ => false,
    };
    if !base_matches || *unsigned(domain.of(INTEGER)?)? != order {
        return None;
    }
    if !domain.0.is_empty() && domain.only(INTEGER)? != [1] {
        return None;
    }
    Some(())
}

#[derive(serde::Serialize, serde::Deserialize)]
struct Extensions {
    ca: bool,
    ski: Option<DigestBytes>,
    aki: Option<DigestBytes>,
    for_tls: bool,
}

impl Extensions {
    fn read(mut fields: Der) -> Option<Self> {
        const BASIC_CONSTRAINTS: &[u8] = &[0x55, 0x1d, 19];
        const SUBJECT_KEY_ID: &[u8] = &[0x55, 0x1d, 14];
        const AUTHORITY_KEY_ID: &[u8] = &[0x55, 0x1d, 35];
        const EXTENDED_KEY_USAGE: &[u8] = &[0x55, 0x1d, 37];
        let mut out = Self {
            ca: false,
            ski: None,
            aki: None,
            for_tls: true,
        };
        fields.optional(0x81);
        fields.optional(0x82);
        if fields.0.is_empty() {
            return Some(out);
        }
        let mut extensions = Der(Der(fields.only(0xa3)?).only(SEQUENCE)?);
        if extensions.0.is_empty() {
            return None;
        }
        let mut seen = 0_u8;
        while !extensions.0.is_empty() {
            let mut extension = extensions.sequence()?;
            let id = extension.of(OID).filter(|id| valid_oid(id))?;
            if extension.0.first() == Some(&0x01) {
                boolean(extension.of(0x01)?)?;
            }
            let value = extension.only(OCTETS)?;
            let field = match id {
                BASIC_CONSTRAINTS => 1,
                SUBJECT_KEY_ID => 2,
                AUTHORITY_KEY_ID => 4,
                EXTENDED_KEY_USAGE => 8,
                _ => continue,
            };
            if seen & field != 0 {
                return None;
            }
            seen |= field;
            match id {
                BASIC_CONSTRAINTS => out.ca = ca(value)?,
                SUBJECT_KEY_ID => out.ski = Some(key_id(Der(value).only(OCTETS)?)?),
                AUTHORITY_KEY_ID => out.aki = authority_key_id(value)?,
                EXTENDED_KEY_USAGE => out.for_tls = tls_purpose(value)?,
                _ => unreachable!(),
            }
        }
        Some(out)
    }
}

pub(super) fn valid_oid(bytes: &[u8]) -> bool {
    let mut first = true;
    for &byte in bytes {
        if first && byte == 0x80 {
            return false;
        }
        first = byte < 0x80;
    }
    !bytes.is_empty() && first
}

fn boolean(value: &[u8]) -> Option<bool> {
    match value {
        [0] => Some(false),
        [0xff] => Some(true),
        _ => None,
    }
}

fn ca(value: &[u8]) -> Option<bool> {
    let mut value = Der(Der(value).only(SEQUENCE)?);
    let is_ca = if value.0.first() == Some(&0x01) {
        boolean(value.of(0x01)?)?
    } else {
        false
    };
    if !value.0.is_empty() && (!is_ca || unsigned(value.only(INTEGER)?).is_none()) {
        return None;
    }
    Some(is_ca)
}

fn key_id(bytes: &[u8]) -> Option<DigestBytes> {
    (!bytes.is_empty()).then(|| digest(bytes))
}

fn authority_key_id(value: &[u8]) -> Option<Option<DigestBytes>> {
    let mut value = Der(Der(value).only(SEQUENCE)?);
    let mut key = None;
    if value.0.first() == Some(&0x80) {
        key = Some(key_id(value.of(0x80)?)?);
    }
    if value.0.is_empty() {
        return Some(key);
    }
    // Some AKIs also identify an issuing certificate. Only the key ID is matched.
    let mut names = Der(value.of(0xa1)?);
    if names.0.is_empty() {
        return None;
    }
    while !names.0.is_empty() {
        let name = names.item()?;
        match name.tag {
            0xa4 => nested(Der(Der(name.content).only(SEQUENCE)?), MAX_DEPTH)?,
            0xa0 | 0xa3 | 0xa5 => nested(Der(name.content), MAX_DEPTH)?,
            0x81 | 0x82 | 0x86 | 0x87 | 0x88 => {}
            _ => return None,
        }
    }
    unsigned(value.only(0x82)?)?;
    Some(key)
}

fn nested(mut values: Der, depth: usize) -> Option<()> {
    while !values.0.is_empty() {
        let value = values.item()?;
        if value.tag & 0x20 != 0 {
            nested(Der(value.content), depth.checked_sub(1)?)?;
        }
    }
    Some(())
}

fn tls_purpose(value: &[u8]) -> Option<bool> {
    const SERVER_AUTH: &[u8] = &[0x2b, 6, 1, 5, 5, 7, 3, 1];
    const ANY_PURPOSE: &[u8] = &[0x55, 0x1d, 37, 0];
    let mut purposes = Der(Der(value).only(SEQUENCE)?);
    if purposes.0.is_empty() {
        return None;
    }
    let mut for_tls = false;
    while !purposes.0.is_empty() {
        let purpose = purposes.of(OID).filter(|id| valid_oid(id))?;
        for_tls |= purpose == SERVER_AUTH || purpose == ANY_PURPOSE;
    }
    Some(for_tls)
}

/// A nonnegative DER integer with its sign byte removed when present.
fn unsigned(bytes: &[u8]) -> Option<&[u8]> {
    match bytes {
        [0, first, ..] if *first >= 0x80 => Some(&bytes[1..]),
        [0, _, ..] | [] => None,
        [first, ..] if *first < 0x80 => Some(bytes),
        _ => None,
    }
}

fn signature_width(value: &[u8]) -> Option<usize> {
    let encoded = value.strip_prefix(&[0])?;
    let mut pair = Der(Der(encoded).only(SEQUENCE)?);
    let r = unsigned(pair.of(INTEGER)?)?;
    let s = unsigned(pair.only(INTEGER)?)?;
    (r != [0] && s != [0]).then_some(r.len().max(s.len()))
}
