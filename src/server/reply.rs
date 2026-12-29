use std::fmt;
use std::io::{self, Read};

use crate::crypto::{server_certificate, ServerCertificate};

use super::{hello::Offer, limits::Stop};

const PLAINTEXT: usize = 16_384;
const CHAIN: usize = 192 * 1024;
const DER: usize = 64 * 1024;
const CERTS: usize = 16;

const RETRY: [u8; 32] = [
    0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8, 0x91,
    0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8, 0x33, 0x9c,
];

pub(super) trait Source: Read {
    fn check(&self) -> Result<(), Stop>;
}

impl<T: AsRef<[u8]>> Source for io::Cursor<T> {
    fn check(&self) -> Result<(), Stop> {
        Ok(())
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) enum Failure {
    Transport(Stop),
    Limit(&'static str),
    Bad(&'static str),
    Alert(u8, u8),
    Encrypted,
}

impl From<Stop> for Failure {
    fn from(stop: Stop) -> Self {
        Self::Transport(stop)
    }
}

impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Transport(stop) => stop.fmt(f),
            Self::Limit(reason) | Self::Bad(reason) => f.write_str(reason),
            Self::Alert(2, 112) => f.write_str("server name not accepted"),
            Self::Alert(2, 70) => f.write_str("fatal protocol_version alert"),
            Self::Alert(..) => f.write_str("TLS alert"),
            Self::Encrypted => f.write_str("stopped at an encrypted record"),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Selection {
    pub(super) version: u16,
    pub(super) suite: u16,
    pub(super) group: Option<u16>,
    pub(super) signature: Option<u16>,
}

#[derive(Debug, Default)]
pub(super) struct Reply {
    pub(super) selected: Option<Selection>,
    pub(super) refused: bool,
    pub(super) gap: Option<Failure>,
    pub(super) chain: Vec<ServerCertificate>,
    pub(super) close_alerts: bool,
}

pub(super) fn read(input: impl Source, offer: Offer, certificates: bool, sent_name: bool) -> Reply {
    let mut reader = Records {
        input,
        record: [0; PLAINTEXT],
        at: 0,
        end: 0,
        tls13: offer.tls13(),
    };
    let mut reply = Reply::default();
    match flight(&mut reader, offer, certificates, sent_name, &mut reply) {
        Ok(()) => reply.close_alerts = true,
        Err(failure) => {
            reply.refused = reply.selected.is_none() && matches!(failure, Failure::Alert(2, 70));
            reply.gap = Some(failure);
        }
    }
    reply
}

struct Records<S> {
    input: S,
    record: [u8; PLAINTEXT],
    at: usize,
    end: usize,
    tls13: bool,
}

impl<S: Source> Records<S> {
    fn next_record(&mut self, at_boundary: bool) -> Result<(), Failure> {
        loop {
            self.input.check()?;
            let mut header = [0; 5];
            exact(&mut self.input, &mut header)?;
            let [kind, major, minor, a, b] = header;
            if major != 3 || !(1..=3).contains(&minor) {
                return Err(Failure::Bad("invalid TLS record version"));
            }
            if kind == 23 {
                return Err(Failure::Encrypted);
            }
            let length = usize::from(u16::from_be_bytes([a, b]));
            if length > PLAINTEXT {
                return Err(Failure::Limit("TLS record exceeds 16,384 bytes"));
            }
            if length == 0 {
                return Err(Failure::Bad("empty TLS record"));
            }
            exact(&mut self.input, &mut self.record[..length])?;
            self.input.check()?;
            match (kind, &self.record[..length]) {
                (22, _) => {
                    self.at = 0;
                    self.end = length;
                    return Ok(());
                }
                (20, [1]) if self.tls13 => {}
                (21, [level @ (1 | 2), description]) if at_boundary => {
                    return Err(Failure::Alert(*level, *description));
                }
                _ => return Err(Failure::Bad("unexpected TLS record")),
            }
        }
    }

    fn take(&mut self, mut output: &mut [u8], at_boundary: bool) -> Result<(), Failure> {
        let mut at_boundary = at_boundary;
        while !output.is_empty() {
            self.input.check()?;
            if self.at == self.end {
                self.next_record(at_boundary)?;
            }
            let count = output.len().min(self.end - self.at);
            let (part, rest) = output.split_at_mut(count);
            part.copy_from_slice(&self.record[self.at..self.at + count]);
            output = rest;
            self.at += count;
            at_boundary = false;
        }
        Ok(())
    }

    fn message(&mut self) -> Result<(u8, usize), Failure> {
        let mut header = [0; 4];
        self.take(&mut header, true)?;
        let [kind, a, b, c] = header;
        let length = u24([a, b, c]);
        let limit = if kind == 11 { CHAIN + 3 } else { PLAINTEXT };
        if length > limit {
            return Err(Failure::Limit(if kind == 11 {
                "certificate list exceeds 192 KiB"
            } else {
                "TLS handshake body exceeds 16,384 bytes"
            }));
        }
        Ok((kind, length))
    }

    fn length(&mut self) -> Result<usize, Failure> {
        let mut size = [0; 3];
        self.take(&mut size, false)?;
        Ok(u24(size))
    }

    fn body(&mut self, length: usize) -> Result<Vec<u8>, Failure> {
        let mut bytes = vec![0; length];
        self.take(&mut bytes, false)?;
        self.input.check()?;
        Ok(bytes)
    }
}

fn u24([a, b, c]: [u8; 3]) -> usize {
    (usize::from(a) << 16) | (usize::from(b) << 8) | usize::from(c)
}

fn exact(input: &mut impl Read, bytes: &mut [u8]) -> Result<(), Failure> {
    input
        .read_exact(bytes)
        .map_err(|error| Stop::io(&error).into())
}

fn flight(
    reader: &mut Records<impl Source>,
    offer: Offer,
    certificates: bool,
    sent_name: bool,
    out: &mut Reply,
) -> Result<(), Failure> {
    let (2, len) = reader.message()? else {
        return Err(Failure::Bad("expected ServerHello"));
    };
    let body = reader.body(len)?;
    let parsed = server_hello(&body, offer, sent_name)
        .ok_or(Failure::Bad("invalid ServerHello or HelloRetryRequest"))?;
    reader.input.check()?;
    out.selected = Some(parsed);
    if offer.tls13() || !certificates {
        return Ok(());
    }

    let (11, len) = reader.message()? else {
        return Err(Failure::Bad("expected a cleartext Certificate message"));
    };
    certificate_list(reader, len, &mut out.chain)?;
    if offer.id != 1 {
        return Ok(());
    }

    let (12, len) = reader.message()? else {
        return Err(Failure::Bad("expected ECDHE ServerKeyExchange"));
    };
    let key = reader.body(len)?;
    let (group, signature) = key_exchange(&key, offer, parsed.suite)
        .ok_or(Failure::Bad("invalid ECDHE ServerKeyExchange"))?;
    if !out
        .chain
        .first()
        .is_some_and(|leaf| supports_signature(leaf, signature))
    {
        return Err(Failure::Bad("invalid ECDHE ServerKeyExchange"));
    }
    reader.input.check()?;
    if let Some(selected) = out.selected.as_mut() {
        selected.group = Some(group);
        selected.signature = Some(signature);
    }
    let mut next = reader.message()?;
    if let (13, len) = next {
        let request = reader.body(len)?;
        certificate_request(&request).ok_or(Failure::Bad("invalid CertificateRequest"))?;
        next = reader.message()?;
    }
    if next != (14, 0) {
        return Err(Failure::Bad("expected empty ServerHelloDone"));
    }
    reader.input.check()?;
    Ok(())
}

struct Bytes<'a>(&'a [u8]);

impl<'a> Bytes<'a> {
    fn take(&mut self, size: usize) -> Option<&'a [u8]> {
        let (value, rest) = self.0.split_at_checked(size)?;
        self.0 = rest;
        Some(value)
    }

    fn byte(&mut self) -> Option<u8> {
        let [byte] = *self.take(1)? else { return None };
        Some(byte)
    }

    fn word(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes(self.take(2)?.try_into().ok()?))
    }

    fn short_vector(&mut self) -> Option<&'a [u8]> {
        let size = usize::from(self.byte()?);
        self.take(size)
    }

    fn vector(&mut self) -> Option<&'a [u8]> {
        let size = usize::from(self.word()?);
        self.take(size)
    }

    fn empty(&self) -> bool {
        self.0.is_empty()
    }
}

fn server_hello(body: &[u8], offer: Offer, sent_name: bool) -> Option<Selection> {
    let mut bytes = Bytes(body);
    let legacy = bytes.word()?;
    let retry = bytes.take(32)? == RETRY;
    let session_id = bytes.short_vector()?;
    if session_id.len() > 32 || (offer.tls13() && !session_id.is_empty()) {
        return None;
    }
    let version = if offer.tls13() {
        if legacy != 0x0303 || !retry {
            return None;
        }
        0x0304
    } else {
        if retry || !(0x0301..=0x0303).contains(&legacy) {
            return None;
        }
        legacy
    };
    let suite = bytes.word()?;
    if !offer.allows_suite(version, suite) || bytes.byte()? != 0 {
        return None;
    }
    let mut group = None;
    let mut got_version = false;
    let mut cookie = false;
    let mut seen = [false; 7];
    if !bytes.empty() {
        let mut extensions = Bytes(bytes.vector()?);
        if !bytes.empty() {
            return None;
        }
        while !extensions.empty() {
            let id = extensions.word()?;
            let data = extensions.vector()?;
            let index = match (offer.tls13(), id, data) {
                (true, 43, [3, 4]) => {
                    got_version = true;
                    0
                }
                (true, 44, _) => {
                    let mut vector = Bytes(data);
                    if vector.vector()?.is_empty() || !vector.empty() {
                        return None;
                    }
                    cookie = true;
                    1
                }
                (true, 51, [a, b]) => {
                    let picked = u16::from_be_bytes([*a, *b]);
                    if !offer.groups.contains(&picked) {
                        return None;
                    }
                    group = Some(picked);
                    2
                }
                (false, 0, []) if sent_name => 3,
                (false, 11, [n, formats @ ..])
                    if super::hello::uses_ecdh(suite)
                        && usize::from(*n) == formats.len()
                        && formats.contains(&0) =>
                {
                    4
                }
                (false, 23, []) => 5,
                (false, 0xff01, [0]) => 6,
                _ => return None,
            };
            if std::mem::replace(&mut seen[index], true) {
                return None;
            }
        }
    }
    if offer.tls13() && (!got_version || (group.is_none() && !cookie)) {
        return None;
    }
    Some(Selection {
        version,
        suite,
        group,
        signature: None,
    })
}

fn key_exchange(body: &[u8], offer: Offer, suite: u16) -> Option<(u16, u16)> {
    let mut bytes = Bytes(body);
    if bytes.byte()? != 3 {
        return None;
    }
    let group = bytes.word()?;
    if !offer.groups.contains(&group) {
        return None;
    }
    let point = bytes.short_vector()?;
    let valid = match group {
        29 => point.len() == 32,
        23 => point.len() == 65 && point[0] == 4,
        24 => point.len() == 97 && point[0] == 4,
        _ => false,
    };
    let signature = bytes.word()?;
    if !valid
        || !offer.allows_signature(suite, signature)
        || bytes.vector()?.is_empty()
        || !bytes.empty()
    {
        return None;
    }
    Some((group, signature))
}

fn supports_signature(leaf: &ServerCertificate, signature: u16) -> bool {
    let Some(key) = leaf.key_algorithm else {
        return false;
    };
    match (signature, key.name) {
        (0x0401 | 0x0501 | 0x0804 | 0x0805, "RSA") | (0x0807, "Ed25519") => true,
        (0x0403 | 0x0503, "EC") => matches!(key.parameter, Some("P-256" | "P-384")),
        (0x0809, "RSASSA-PSS") => leaf.rsa_pss_digests[0],
        (0x080a, "RSASSA-PSS") => leaf.rsa_pss_digests[1],
        _ => false,
    }
}

fn certificate_request(body: &[u8]) -> Option<()> {
    let mut bytes = Bytes(body);
    let types = bytes.short_vector()?;
    let signatures = bytes.vector()?;
    let mut names = Bytes(bytes.vector()?);
    if !bytes.empty()
        || types.is_empty()
        || signatures.is_empty()
        || !signatures.len().is_multiple_of(2)
    {
        return None;
    }
    while !names.empty() {
        if names.vector()?.is_empty() {
            return None;
        }
    }
    Some(())
}

fn certificate_list(
    reader: &mut Records<impl Source>,
    length: usize,
    chain: &mut Vec<ServerCertificate>,
) -> Result<(), Failure> {
    let bad = Failure::Bad("invalid certificate list length");
    let mut left = length.checked_sub(3).ok_or(bad)?;
    if reader.length()? != left || left == 0 {
        return Err(bad);
    }
    while left > 0 {
        if chain.len() >= CERTS {
            return Err(Failure::Limit("certificate list exceeds 16 certificates"));
        }
        left = left.checked_sub(3).ok_or(bad)?;
        let size = reader.length()?;
        if size > DER {
            return Err(Failure::Limit("certificate exceeds 64 KiB"));
        }
        if size == 0 || size > left {
            return Err(bad);
        }
        let der = reader.body(size)?;
        let certificate =
            server_certificate(&der).ok_or(Failure::Bad("malformed DER certificate"))?;
        reader.input.check()?;
        chain.push(certificate);
        left -= size;
    }
    Ok(())
}

#[cfg(test)]
#[path = "reply_tests.rs"]
mod tests;
