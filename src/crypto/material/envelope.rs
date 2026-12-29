//! Public envelope parameters only. RFC 9580 §§4, 5, 9, RFC 4880 §§4–5,
//! GnuPG KBX blob layout and age-encryption.org/v1. No IDs or bodies in reports.
use super::{
    base64, base64_len, bit_length, curve, key, named, oid, place, size, Algorithm, Cryptography,
    File, Position,
};
use flate2::read::{DeflateDecoder, ZlibDecoder};
use std::{borrow::Cow, io::Read};

type Status<T = ()> = Result<T, &'static str>;
const BAD: &str = "has malformed or unsupported OpenPGP metadata";
const LIMIT: &str = "has too many, too large or deeply nested OpenPGP packets";
const AGE: &str = "has an incomplete or unsupported age recipient header";
const MAX: usize = 8 << 20;

pub(in crate::crypto) fn read(into: &mut Cryptography, file: &File) -> Option<Status> {
    let data = file.bytes;
    if data.starts_with(b"age-encryption.org/") {
        return Some(age(into, file, data));
    }
    let armor = data.starts_with(b"-----BEGIN PGP ");
    let kbx = file.name() == "pubring.kbx";
    let binary = file.name() != "cose.sig"
        && data.first().is_some_and(|b| b & 128 != 0)
        && matches!(
            file.name().rsplit('.').next(),
            Some("gpg" | "asc" | "sig" | "pgp")
        );
    if !armor && !binary && !kbx {
        return None;
    }
    if data.len() > MAX {
        return Some(Err(LIMIT));
    }
    let mut reader = Reader {
        into,
        file,
        packets: 0,
        expanded: 0,
    };
    Some(if kbx {
        reader.keybox(data)
    } else if armor {
        reader.armored(data)
    } else {
        reader.packets(data, 0)
    })
}

fn take<'a>(data: &mut &'a [u8], n: usize) -> Status<&'a [u8]> {
    let (value, rest) = data.split_at_checked(n).ok_or(BAD)?;
    *data = rest;
    Ok(value)
}
fn number(data: &mut &[u8], n: usize) -> Status<usize> {
    Ok(take(data, n)?
        .iter()
        .fold(0, |v, &b| v << 8 | usize::from(b)))
}
fn length(data: &mut &[u8]) -> Status<(usize, bool)> {
    Ok(match number(data, 1)? {
        n @ 0..=191 => (n, false),
        n @ 192..=223 => (((n - 192) << 8) + number(data, 1)? + 192, false),
        255 => (number(data, 4)?, false),
        n => (1 << (n & 31), true),
    })
}
fn packet<'a>(data: &mut &'a [u8]) -> Status<(usize, Cow<'a, [u8]>)> {
    let tag = number(data, 1)?;
    if tag < 128 {
        return Err(BAD);
    }
    if tag < 192 {
        let size = match tag & 3 {
            3 => data.len(),
            n => number(data, 1 << n)?,
        };
        return Ok(((tag >> 2) & 15, Cow::Borrowed(take(data, size)?)));
    }
    let kind = tag & 63;
    let (size, partial) = length(data)?;
    if !partial {
        return Ok((kind, Cow::Borrowed(take(data, size)?)));
    }
    if size < 512 || !matches!(kind, 8 | 9 | 11 | 18) {
        return Err(BAD);
    }
    let mut joined = take(data, size)?.to_vec();
    for _ in 0..4096 {
        let (n, more) = length(data)?;
        joined.extend_from_slice(take(data, n)?);
        if !more {
            return Ok((kind, Cow::Owned(joined)));
        }
    }
    Err(LIMIT)
}

struct Reader<'a, 'b> {
    into: &'a mut Cryptography,
    file: &'a File<'b>,
    packets: usize,
    expanded: usize,
}

impl Reader<'_, '_> {
    fn keybox(&mut self, mut data: &[u8]) -> Status {
        self.file.budget.spend(data.len()).ok_or(crate::SPENT)?;
        if data.get(8..12) != Some(b"KBXf") {
            return Err(BAD);
        }
        for i in 0..4096 {
            if data.is_empty() {
                return Ok(());
            }
            let mut prefix = data;
            let len = number(&mut prefix, 4)?;
            let blob = take(&mut data, len)?;
            match blob.get(4..6).ok_or(BAD)? {
                [1, 1] if i == 0 && len == 32 => {}
                [0, _] if i != 0 => {}
                [2, 1 | 2] if i != 0 => {
                    let mut header = blob.get(8..).ok_or(BAD)?;
                    let start = number(&mut header, 4)?;
                    let count = number(&mut header, 4)?;
                    if start < 16 {
                        return Err(BAD);
                    }
                    self.packets(
                        blob.get(start..).and_then(|b| b.get(..count)).ok_or(BAD)?,
                        0,
                    )?;
                }
                _ => return Err(BAD),
            }
        }
        Err(LIMIT)
    }

    fn armored(&mut self, data: &[u8]) -> Status {
        self.file.budget.spend(data.len()).ok_or(crate::SPENT)?;
        let mut lines = std::str::from_utf8(data).map_err(|_| BAD)?.lines();
        let mut count = 0;
        while let Some(line) = lines.next() {
            if line.is_empty() {
                continue;
            }
            let end = match line {
                "-----BEGIN PGP PUBLIC KEY BLOCK-----" => "-----END PGP PUBLIC KEY BLOCK-----",
                "-----BEGIN PGP SIGNATURE-----" => "-----END PGP SIGNATURE-----",
                "-----BEGIN PGP MESSAGE-----" => "-----END PGP MESSAGE-----",
                _ => return Err(BAD),
            };
            count += 1;
            if count > 256 {
                return Err(LIMIT);
            }
            for header in lines.by_ref() {
                if header.is_empty() {
                    break;
                }
                if !header.contains(':') {
                    return Err(BAD);
                }
            }
            let mut body = Vec::new();
            let mut closed = false;
            for part in lines.by_ref() {
                if part == end {
                    closed = true;
                    break;
                }
                if part.starts_with('=') && part.len() == 5 {
                    continue;
                }
                body.extend_from_slice(part.as_bytes());
            }
            if !closed || base64_len(body.iter().copied(), true).is_none() {
                return Err(BAD);
            }
            self.packets(&base64(&body).ok_or(BAD)?, 0)?;
        }
        Ok(())
    }

    fn packets(&mut self, mut data: &[u8], depth: usize) -> Status {
        if depth > 4 {
            return Err(LIMIT);
        }
        if data.is_empty() {
            return Err(BAD);
        }
        self.file.budget.spend(data.len()).ok_or(crate::SPENT)?;
        while !data.is_empty() {
            self.packets += 1;
            if self.packets > 4096 {
                return Err(LIMIT);
            }
            self.file
                .budget
                .spend(256 + self.file.path.len())
                .ok_or(crate::SPENT)?;
            let (tag, raw) = packet(&mut data)?;
            let body = raw.as_ref();
            match tag {
                6 | 14 => {
                    let alg = public_key(body)?;
                    self.into
                        .found(alg, None, place(self.file, "OpenPGP public key"));
                    key(
                        self.into,
                        self.file,
                        &alg.full_name(),
                        "public-key",
                        false,
                        None,
                        Position {
                            offset: 0,
                            entry: self.packets,
                        },
                    );
                }
                2 => {
                    let (algorithm, digest) = signature(body)?;
                    for alg in [algorithm, digest] {
                        self.into.found(
                            alg.for_signature(),
                            None,
                            place(self.file, "OpenPGP signature"),
                        );
                    }
                }
                8 => {
                    let (&how, rest) = body.split_first().ok_or(BAD)?;
                    match how {
                        0 => self.packets(rest, depth + 1)?,
                        1 => self.inflate(DeflateDecoder::new(rest), depth)?,
                        2 => self.inflate(ZlibDecoder::new(rest), depth)?,
                        _ => self
                            .into
                            .missed(self.file.path, "has unsupported OpenPGP compression"),
                    }
                }
                18 if body.first() == Some(&2) && body.len() >= 52 => {
                    let bits = match body[1] {
                        7 => "128",
                        8 => "192",
                        9 => "256",
                        _ => return Err(BAD),
                    };
                    let name = match body[2] {
                        1 => "AES-EAX",
                        2 => "AES-OCB",
                        3 => "AES-GCM",
                        _ => return Err(BAD),
                    };
                    self.into.found(
                        named(name).ok_or(BAD)?.with(Some(bits)),
                        None,
                        place(self.file, "OpenPGP encrypted data"),
                    );
                    self.into
                        .missed(self.file.path, "has an encrypted OpenPGP payload");
                }
                13 | 17 => {} // User ID and user attributes.
                5 | 7 => self
                    .into
                    .missed(self.file.path, "has an OpenPGP secret key that is not read"),
                _ => self.into.missed(
                    self.file.path,
                    "has an OpenPGP packet whose contents are not read",
                ),
            }
        }
        Ok(())
    }

    fn inflate(&mut self, mut decoder: impl Read, depth: usize) -> Status {
        let mut out = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            let n = decoder.read(&mut buf).map_err(|_| BAD)?;
            if n == 0 {
                break;
            }
            self.expanded += n;
            if self.expanded > MAX {
                return Err(LIMIT);
            }
            self.file.budget.spend(n).ok_or(crate::SPENT)?;
            out.extend_from_slice(&buf[..n]);
        }
        self.packets(&out, depth + 1)
    }
}

fn mpi(data: &mut &[u8]) -> Status<usize> {
    let bits = number(data, 2)?;
    let value = take(data, bits.div_ceil(8))?;
    if bit_length(value) != Some(bits as i32) {
        return Err(BAD);
    }
    Ok(bits)
}
fn public_key(mut data: &[u8]) -> Status<Algorithm> {
    let version = number(&mut data, 1)?;
    take(&mut data, 4)?;
    if version == 3 {
        take(&mut data, 2)?;
    }
    let id = number(&mut data, 1)?;
    match version {
        6 if number(&mut data, 4)? == data.len() => {}
        4 => {}
        3 if id <= 3 => {}
        _ => return Err(BAD),
    }
    let algorithm = match id {
        1..=3 | 16 | 17 => {
            let bits = mpi(&mut data)?;
            for _ in 1..match id {
                16 => 3,
                17 => 4,
                _ => 2,
            } {
                mpi(&mut data)?;
            }
            let name = match id {
                16 => "ElGamal",
                17 => "DSA",
                _ => "RSA",
            };
            named(name)
                .ok_or(BAD)?
                .with(Some(size(bits as i32).ok_or(BAD)?))
        }
        18 | 19 | 22 => {
            let n = number(&mut data, 1)?;
            let id_text = oid(take(&mut data, n)?).ok_or(BAD)?;
            let point = mpi(&mut data)?;
            let alg = match (id, id_text.as_str()) {
                (22, "1.3.6.1.4.1.11591.15.1") if point == 263 => named("Ed25519"),
                (18, "1.3.6.1.4.1.3029.1.5.1") if point == 263 => named("X25519"),
                (18 | 19, _) => Some(
                    named(if id == 18 { "ECDH" } else { "ECDSA" })
                        .ok_or(BAD)?
                        .with(Some(curve(&id_text).ok_or(BAD)?)),
                ),
                _ => None,
            }
            .ok_or(BAD)?;
            if id == 18 {
                let n = number(&mut data, 1)?;
                take(&mut data, n)?;
            }
            alg
        }
        25..=28 => {
            let (name, bytes) = match id {
                25 => ("X25519", 32),
                26 => ("X448", 56),
                27 => ("Ed25519", 32),
                _ => ("Ed448", 57),
            };
            take(&mut data, bytes)?;
            named(name).ok_or(BAD)?
        }
        _ => return Err(BAD),
    };
    if !data.is_empty() {
        return Err(BAD);
    }
    Ok(algorithm)
}

fn signature(mut data: &[u8]) -> Status<(Algorithm, Algorithm)> {
    let version = number(&mut data, 1)?;
    match version {
        3 if number(&mut data, 1)? == 5 => {
            take(&mut data, 13)?;
        }
        4 | 6 => {
            take(&mut data, 1)?;
        }
        _ => return Err(BAD),
    }
    let id = number(&mut data, 1)?;
    let alg = match id {
        1 | 3 => "RSA",
        17 => "DSA",
        19 => "ECDSA",
        22 if version == 4 => "EdDSA",
        27 => "Ed25519",
        28 => "Ed448",
        _ => return Err(BAD),
    };
    let hash = match number(&mut data, 1)? {
        1 => "MD5",
        2 => "SHA-1",
        8 => "SHA-256",
        9 => "SHA-384",
        10 => "SHA-512",
        11 => "SHA-224",
        12 => "SHA3-256",
        14 => "SHA3-512",
        _ => return Err(BAD),
    };
    if version != 3 {
        for _ in 0..2 {
            let n = number(&mut data, if version == 6 { 4 } else { 2 })?;
            take(&mut data, n)?;
        }
    }
    take(&mut data, 2)?;
    if version == 6 {
        let n = number(&mut data, 1)?;
        take(&mut data, n)?;
    }
    match id {
        27 => {
            take(&mut data, 64)?;
        }
        28 => {
            take(&mut data, 114)?;
        }
        _ => {
            mpi(&mut data)?;
            if id > 3 {
                mpi(&mut data)?;
            }
        }
    }
    if !data.is_empty() {
        return Err(BAD);
    }
    Ok((named(alg).ok_or(BAD)?, named(hash).ok_or(BAD)?))
}

fn age(into: &mut Cryptography, file: &File, data: &[u8]) -> Status {
    let header = &data[..data.len().min(1 << 20)];
    file.budget.spend(header.len()).ok_or(crate::SPENT)?;
    let mut lines = header.split(|b| *b == b'\n');
    if lines.next() != Some(b"age-encryption.org/v1") {
        return Err(AGE);
    }
    let b64 = |s: &[u8]| {
        s.iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/'))
    };
    for index in 0..1024 {
        file.budget
            .spend(file.path.len() + 128)
            .ok_or(crate::SPENT)?;
        let line = lines.next().ok_or(AGE)?;
        if let Some(mac) = line.strip_prefix(b"--- ") {
            if index == 0 || mac.len() != 43 || !b64(mac) || lines.next().is_none() {
                return Err(AGE);
            }
            into.missed(file.path, "has an encrypted age payload");
            return Ok(());
        }
        if line.len() > 4096 {
            return Err(AGE);
        }
        let mut args = line.strip_prefix(b"-> ").ok_or(AGE)?.split(|b| *b == b' ');
        let name = match (args.next(), args.next(), args.next()) {
            (Some(b"X25519"), Some(key), None) if key.len() == 43 && b64(key) => Some("X25519"),
            (Some(b"scrypt"), Some(salt), Some(cost))
                if salt.len() == 22
                    && b64(salt)
                    && !cost.is_empty()
                    && cost.iter().all(u8::is_ascii_digit)
                    && args.next().is_none() =>
            {
                Some("scrypt")
            }
            _ => None,
        };
        let mut bytes = 0;
        loop {
            let part = lines.next().ok_or(AGE)?;
            if part.len() > 64 || !b64(part) {
                return Err(AGE);
            }
            bytes += part.len();
            if part.len() < 64 {
                break;
            }
        }
        if let Some(name) = name {
            if bytes != 43 {
                return Err(AGE);
            }
            into.found(named(name).ok_or(AGE)?, None, place(file, "age recipient"));
        } else {
            into.missed(file.path, "has an unknown age recipient type");
        }
    }
    Err(AGE)
}
