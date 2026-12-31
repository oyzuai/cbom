//! Public declarations from RFC 4880 and RFC 9580. User IDs, attributes,
//! literal payloads and signature subpacket contents are never exported.
use super::{
    base64, bit_length, bits, identity, known_key, named, place, Algorithm, Cryptography, File,
    Fingerprint, KeyInfo, Position, DSA, EC, ED25519, MAX_BLOCK, OID, RSA,
};
use std::{borrow::Cow, io::Read};

const UNKNOWN: &str =
    "has OpenPGP metadata that is incomplete, unsupported or over the reader limit";
const LOCKED: &str = "has encrypted OpenPGP content";
const MAX_PACKETS: usize = 8192;
const MAX_EXPANDED: usize = 4 << 20;

fn take<'a>(bytes: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (taken, rest) = bytes.split_at_checked(n)?;
    *bytes = rest;
    Some(taken)
}
fn byte(bytes: &mut &[u8]) -> Option<u8> {
    Some(take(bytes, 1)?[0])
}
fn number(bytes: &mut &[u8], n: usize) -> Option<usize> {
    Some(
        take(bytes, n)?
            .iter()
            .fold(0usize, |v, c| v << 8 | usize::from(*c)),
    )
}
fn mpi<'a>(bytes: &mut &'a [u8]) -> Option<&'a [u8]> {
    let size = number(bytes, 2)?;
    let value = take(bytes, size.div_ceil(8))?;
    (bit_length(value)? as usize == size).then_some(value)
}

// OpenPGP MPIs are unsigned. The shared DER/SSH identity helpers expect
// positive signed integers and remove excess leading zeroes themselves.
fn positive(n: &[u8]) -> Vec<u8> {
    [&[0u8][..], n].concat()
}

fn modern(id: u8, b: &[u8]) -> Option<(Algorithm, Fingerprint)> {
    let (name, oid): (&str, &[u8]) = match id {
        25 => ("X25519", b"\x2b\x65\x6e"),
        26 => ("X448", b"\x2b\x65\x6f"),
        27 => ("Ed25519", ED25519),
        28 => ("Ed448", b"\x2b\x65\x71"),
        _ => return None,
    };
    Some((named(name)?, identity::public(oid, &[], b)?))
}

// Map only the public fields onto the same SubjectPublicKeyInfo identity used
// for DER and SSH. An OpenPGP packet fingerprint is a different identifier.
fn public(mut b: &[u8]) -> Option<(Algorithm, Fingerprint)> {
    let version = byte(&mut b)?;
    take(&mut b, 4)?;
    if matches!(version, 2 | 3) {
        take(&mut b, 2)?;
    }
    let id = byte(&mut b)?;
    match version {
        2 | 3 if id <= 3 => {}
        4 => {}
        6 if number(&mut b, 4)? == b.len() => {}
        _ => return None,
    }
    let result = match id {
        1..=3 => {
            let n = mpi(&mut b)?;
            let rsa = identity::rsa(&positive(n), &positive(mpi(&mut b)?))?;
            (
                named("RSA")?.with(bits(n)),
                identity::public(RSA, &[], &rsa)?,
            )
        }
        16 => {
            let p = mpi(&mut b)?;
            let first = identity::integer(&positive(p))?;
            let second = identity::integer(&positive(mpi(&mut b)?))?;
            let params = identity::tagged(super::SEQUENCE, &[&first, &second]);
            let y = identity::integer(&positive(mpi(&mut b)?))?;
            (
                named("ElGamal")?.with(bits(p)),
                identity::public(identity::ELGAMAL, &params, &y)?,
            )
        }
        17 => {
            let p = mpi(&mut b)?;
            let params = identity::dsa_params(
                &positive(p),
                &positive(mpi(&mut b)?),
                &positive(mpi(&mut b)?),
            )?;
            let y = identity::integer(&positive(mpi(&mut b)?))?;
            (
                named("DSA")?.with(bits(p)),
                identity::public(DSA, &params, &y)?,
            )
        }
        18 | 19 | 22 => {
            let length = usize::from(byte(&mut b)?);
            let oid = take(&mut b, length)?;
            let point = mpi(&mut b)?;
            if id == 18 {
                let length = usize::from(byte(&mut b)?);
                let _ = take(&mut b, length)?;
            }
            match (id, oid) {
                (22, b"\x2b\x06\x01\x04\x01\xda\x47\x0f\x01") => {
                    modern(27, point.strip_prefix(&[64])?)?
                }
                (18, b"\x2b\x06\x01\x04\x01\x97\x55\x01\x05\x01") => {
                    modern(25, point.strip_prefix(&[64])?)?
                }
                (18 | 19, _) => {
                    let (curve, length) = match oid {
                        b"\x2a\x86\x48\xce\x3d\x03\x01\x07" => ("P-256", 65),
                        b"\x2b\x81\x04\x00\x22" => ("P-384", 97),
                        b"\x2b\x81\x04\x00\x23" => ("P-521", 133),
                        _ => return None,
                    };
                    if point.len() != length || point[0] != 4 {
                        return None;
                    }
                    let params = identity::tagged(OID, &[oid]);
                    (
                        named(if id == 19 { "ECDSA" } else { "ECDH" })?.with(Some(curve)),
                        identity::public(EC, &params, point)?,
                    )
                }
                _ => return None,
            }
        }
        25..=28 => return modern(id, b),
        _ => return None,
    };
    b.is_empty().then_some(result)
}

// Check only the declared shape and lengths, never verify a signature.
fn signature_body(id: u8, mut tail: &[u8]) -> Option<()> {
    match id {
        27 => {
            take(&mut tail, 64)?;
        }
        28 => {
            take(&mut tail, 114)?;
        }
        1 | 3 => {
            mpi(&mut tail)?;
        }
        17 | 19 | 22 => {
            mpi(&mut tail)?;
            mpi(&mut tail)?;
        }
        _ => return None,
    }
    tail.is_empty().then_some(())
}

fn length(b: &mut &[u8]) -> Option<(usize, bool)> {
    let n = usize::from(byte(b)?);
    Some(match n {
        0..=191 => (n, false),
        192..=223 => (((n - 192) << 8) + usize::from(byte(b)?) + 192, false),
        255 => (number(b, 4)?, false),
        _ => (1usize << (n & 31), true),
    })
}

struct Reader<'a, 'f> {
    into: &'a mut Cryptography,
    file: &'a File<'f>,
    count: usize,
    expanded: usize,
    offset: usize,
}
impl Reader<'_, '_> {
    fn step(&mut self) -> Option<()> {
        self.count += 1;
        if self.count > MAX_PACKETS {
            return None;
        }
        self.file.budget.spend(96)
    }
    fn choice(&mut self, name: &str, bits: Option<&'static str>, field: &str) -> Option<()> {
        self.into
            .found(named(name)?.with(bits), None, place(self.file, field));
        self.into.read += 1;
        Some(())
    }
    fn packets(&mut self, mut b: &[u8], depth: usize) -> Option<()> {
        if b.is_empty() || depth > 4 {
            return None;
        }
        while !b.is_empty() {
            self.step()?;
            let first = byte(&mut b)?;
            if first & 128 == 0 {
                return None;
            }
            let (kind, data) = if first & 64 == 0 {
                let n = match first & 3 {
                    3 => b.len(),
                    low => number(&mut b, 1 << low)?,
                };
                ((first >> 2) & 15, Cow::Borrowed(take(&mut b, n)?))
            } else {
                let kind = first & 63;
                let (n, partial) = length(&mut b)?;
                let first = take(&mut b, n)?;
                let data = if partial {
                    if !matches!(kind, 8 | 9 | 11 | 18 | 20) || !(512..=MAX_BLOCK).contains(&n) {
                        return None;
                    }
                    self.file.budget.spend(n)?;
                    let mut parts = first.to_vec();
                    loop {
                        self.step()?;
                        let (n, more) = length(&mut b)?;
                        if n > MAX_BLOCK - parts.len() {
                            return None;
                        }
                        self.file.budget.spend(n)?;
                        parts.extend(take(&mut b, n)?);
                        if !more {
                            break;
                        }
                    }
                    Cow::Owned(parts)
                } else {
                    Cow::Borrowed(first)
                };
                (kind, data)
            };
            if self.packet(kind, &data, depth).is_none() {
                self.into.missed(self.file.path, UNKNOWN);
            }
        }
        Some(())
    }
    fn packet(&mut self, kind: u8, b: &[u8], depth: usize) -> Option<()> {
        match kind {
            6 | 14 => {
                let (algorithm, fingerprint) = public(b)?;
                let info = KeyInfo {
                    algorithm: Ok(algorithm),
                    fingerprint: Some(fingerprint),
                    unread: false,
                };
                known_key(
                    self.into,
                    self.file,
                    info,
                    "public-key",
                    Position {
                        offset: self.offset,
                        entry: self.count,
                    },
                );
                self.into.read += 1;
            }
            2 | 4 => {
                let (algorithm, digest) = match (kind, b.first()?) {
                    (2, 3) if b.get(1) == Some(&5) && b.len() >= 19 => {
                        signature_body(b[15], &b[19..])?;
                        (b[15], b[16])
                    }
                    (2, 4 | 6) => {
                        let width = if b[0] == 4 { 2 } else { 4 };
                        let mut fields = b.get(4..)?;
                        for _ in 0..2 {
                            let n = number(&mut fields, width)?;
                            take(&mut fields, n)?;
                        }
                        take(&mut fields, 2)?;
                        if b[0] == 6 {
                            let size = usize::from(byte(&mut fields)?);
                            take(&mut fields, size)?;
                        }
                        signature_body(b[2], fields)?;
                        (b[2], b[3])
                    }
                    (4, 3 | 6) if b.len() >= 13 => (b[3], b[2]),
                    _ => return None,
                };
                let scheme = match algorithm {
                    1 | 3 => "RSASSA-PKCS1",
                    17 => "DSA",
                    19 => "ECDSA",
                    22 | 27 => "Ed25519",
                    28 => "Ed448",
                    _ => return None,
                };
                self.choice(scheme, None, "OpenPGP signature")?;
                let hash = match digest {
                    1 => "MD5",
                    2 => "SHA-1",
                    3 => "RIPEMD-160",
                    8 => "SHA-256",
                    9 => "SHA-384",
                    10 => "SHA-512",
                    11 => "SHA-224",
                    12 => "SHA3-256",
                    14 => "SHA3-512",
                    _ => return None,
                };
                self.choice(hash, None, "OpenPGP signature hash")?;
            }
            3 | 18 | 20 => {
                self.into.missed(self.file.path, LOCKED);
                let (id, mode) = match (kind, b) {
                    (3, [4, id, _, ..]) => (*id, 0),
                    (3, [6, _, id, mode, ..])
                    | (18, [2, id, mode, ..])
                    | (20, [1, id, mode, ..]) => (*id, *mode),
                    (18, [1, ..]) => return Some(()),
                    _ => return None,
                };
                let (cipher, bits) = match id {
                    7..=9 => {
                        let mode = match mode {
                            0 => "AES-CFB",
                            1 => "AES-EAX",
                            2 => "AES-OCB",
                            3 => "AES-GCM",
                            _ => return None,
                        };
                        (mode, Some(["128", "192", "256"][usize::from(id - 7)]))
                    }
                    1 => ("IDEA", None),
                    2 => ("3DES", None),
                    3 => ("CAST5", None),
                    4 => ("Blowfish", None),
                    10 => ("Twofish", Some("256")),
                    11..=13 => (
                        "Camellia",
                        Some(["128", "192", "256"][usize::from(id - 11)]),
                    ),
                    _ => return None,
                };
                self.choice(cipher, bits, "OpenPGP encryption")?;
            }
            8 => self.compressed(b, depth)?,
            9 | 1 => self.into.missed(self.file.path, LOCKED),
            11 => self
                .into
                .missed(self.file.path, "has an unread OpenPGP literal payload"),
            5 | 7 => self.into.missed(
                self.file.path,
                "has an OpenPGP private packet which is not read",
            ),
            10 | 12 | 13 | 17 | 21 => {}
            _ => return None,
        }
        Some(())
    }
    fn compressed(&mut self, b: &[u8], depth: usize) -> Option<()> {
        if depth >= 4 {
            return None;
        }
        let (kind, data) = b.split_first()?;
        let mut rest = data;
        let mut input: Box<dyn Read + '_> = match kind {
            0 => return self.packets(data, depth + 1),
            1 => Box::new(flate2::bufread::DeflateDecoder::new(&mut rest)),
            2 => Box::new(flate2::bufread::ZlibDecoder::new(&mut rest)),
            3 => Box::new(bzip2::bufread::BzDecoder::new(&mut rest)),
            _ => return None,
        };
        let mut out = Vec::new();
        let mut buffer = [0; 8192];
        loop {
            self.file.budget.spend(128)?;
            let n = input.read(&mut buffer).ok()?;
            if n == 0 {
                break;
            }
            self.file.budget.spend(n)?;
            self.expanded += n;
            if self.expanded > MAX_EXPANDED {
                return None;
            }
            out.extend(&buffer[..n]);
        }
        drop(input);
        if !rest.is_empty() {
            self.into.missed(
                self.file.path,
                "has bytes behind a compressed OpenPGP stream",
            );
        } else if *kind != 3 {
            // flate2 readers may signal EOF on truncated inputs.
            self.into.missed(
                self.file.path,
                "has compressed OpenPGP data whose final deflate boundary is not confirmed",
            );
        }
        self.packets(&out, depth + 1)
    }
}

impl Reader<'_, '_> {
    // GnuPG doc/DETAILS and kbx/keybox-blob.c. Do not visit the UID table.
    fn keybox(&mut self, mut b: &[u8]) -> Option<()> {
        while !b.is_empty() {
            self.step()?;
            let n = number(&mut b, 4)?.checked_sub(4)?;
            let mut record = take(&mut b, n)?;
            match byte(&mut record)? {
                0 | 1 => continue,
                2 => {
                    take(&mut record, 3)?;
                    let at = number(&mut record, 4)?.checked_sub(16)?;
                    let size = number(&mut record, 4)?;
                    take(&mut record, at)?;
                    self.packets(take(&mut record, size)?, 0)?;
                }
                _ => self
                    .into
                    .missed(self.file.path, "has a keybox record other than OpenPGP"),
            }
        }
        Some(())
    }

    // A v1 stanza ends with a body line shorter than 64 characters.
    // Match declared shapes only. Keep neither arguments nor body contents.
    fn age(&mut self, b: &[u8]) -> Option<()> {
        self.into
            .missed(self.file.path, "has an encrypted age payload");
        let header = b.get(..b.len().min(1 << 20))?;
        let mut lines = header.split_inclusive(|&c| c == b'\n');
        if lines.next()? != b"age-encryption.org/v1\n" {
            return None;
        }
        let raw = |field: &[u8]| {
            field
                .iter()
                .all(|c| c.is_ascii_alphanumeric() || b"+/".contains(c))
        };
        let valid = |field: &[u8], length: usize| field.len() == length && raw(field);
        let mut count = 0;
        loop {
            self.step()?;
            let row = lines.next()?.strip_suffix(b"\n")?;
            if let Some(end) = row.strip_prefix(b"--- ") {
                return (count != 0 && valid(end, 43)).then_some(());
            }
            count += 1;
            if count > 1024 || row.len() > 4096 {
                return None;
            }
            let mut words = row.strip_prefix(b"-> ")?.split(|&c| c == b' ');
            let id = words.next()?;
            let mut size = 0;
            loop {
                self.step()?;
                let text = lines.next()?.strip_suffix(b"\n")?;
                if text.len() > 64 || text.len() % 4 == 1 || !raw(text) {
                    return None;
                }
                size += text.len();
                if text.len() != 64 {
                    break;
                }
            }
            let algorithm = match id {
                b"X25519" if size == 43 && valid(words.next()?, 43) => "X25519",
                b"scrypt" if size == 43 && valid(words.next()?, 22) => {
                    let cost = words.next()?;
                    if cost.is_empty() || !cost.iter().all(u8::is_ascii_digit) {
                        return None;
                    }
                    "scrypt"
                }
                b"ssh-ed25519"
                    if size == 43 && valid(words.next()?, 6) && valid(words.next()?, 43) =>
                {
                    "Ed25519"
                }
                b"ssh-rsa" if size > 0 && valid(words.next()?, 6) => "RSA",
                _ => {
                    self.into.missed(
                        self.file.path,
                        "has an unknown or malformed age recipient type",
                    );
                    continue;
                }
            };
            if words.next().is_some() {
                return None;
            }
            self.choice(algorithm, None, "age recipient")?;
        }
    }
}

fn reader<'a, 'f>(into: &'a mut Cryptography, file: &'a File<'f>, offset: usize) -> Reader<'a, 'f> {
    Reader {
        into,
        file,
        count: 0,
        expanded: 0,
        offset,
    }
}

pub(super) fn armor(into: &mut Cryptography, file: &File, label: &str, body: &[u8], offset: usize) {
    let mut r = reader(into, file, offset);
    let parsed = (|| {
        let end = offset + label.len() + 5 + body.len();
        let footer = format!("-----END {label}-----");
        if !file.bytes.get(end..)?.starts_with(footer.as_bytes()) {
            return None;
        }
        let mut b = body.trim_ascii();
        if label == "AGE ENCRYPTED FILE" {
            return r.age(&base64(b)?);
        }
        if !matches!(
            label,
            "PGP PUBLIC KEY BLOCK" | "PGP SIGNATURE" | "PGP MESSAGE"
        ) {
            return None;
        }
        while b.split(|&c| c == b'\n').next()?.contains(&b':') {
            r.step()?;
            let n = b.iter().position(|&c| c == b'\n')?;
            b = b[n + 1..].trim_ascii_start();
        }
        if let Some(index) = b.windows(2).position(|v| v == b"\n=") {
            let check = b.get(index + 2..)?;
            if check.len() != 4 || super::strict_base64_len(check.iter().copied()) != Some(3) {
                return None;
            }
            b = &b[..index]
        }
        super::strict_base64_len(b.iter().copied().filter(|c| !c.is_ascii_whitespace()))?;
        r.packets(&base64(b)?, 0)
    })();
    if parsed.is_none() {
        r.into.missed(
            file.path,
            if label == "AGE ENCRYPTED FILE" {
                "has an unread age header"
            } else {
                UNKNOWN
            },
        )
    }
}

pub(in crate::crypto) fn read(into: &mut Cryptography, file: &File) -> bool {
    let b = file.bytes;
    let name = file.name();
    let is_age = b.starts_with(b"age-encryption.org/");
    let is_box = name.ends_with(".kbx") && b.get(8..12) == Some(b"KBXf");
    let rpm = file.path.contains("!/(signature)/")
        && matches!(
            name,
            "keys" | "dsa" | "rsa" | "openpgp" | "pgp" | "gpg" | "pgp5"
        );
    let detached = name.ends_with(".sig")
        && name != "cose.sig"
        && matches!(b.first(), Some(0x88..=0x8b | 0xc2));
    let binary = detached
        || b.first().is_some_and(|first| first & 128 != 0)
            && [".gpg", ".pgp", ".asc"]
                .iter()
                .any(|suffix| name.ends_with(suffix));
    if !(is_age || is_box || binary || rpm) {
        return false;
    }
    let billable = if is_age {
        b.len().min(1 << 20)
    } else {
        b.len()
    };
    if billable > MAX_BLOCK || file.budget.spend(billable).is_none() {
        into.missed(
            file.path,
            "has an age or OpenPGP file over the reader limit",
        );
        return true;
    }
    let mut r = reader(into, file, 0);
    let result = if is_age {
        r.age(b)
    } else if is_box {
        r.keybox(b)
    } else if rpm && b.first().is_some_and(|c| c & 128 == 0) {
        let mut list = b.split(|&c| c == 0).filter(|line| !line.is_empty());
        list.try_for_each(|line| {
            r.step().ok_or(())?;
            let data = base64(line).ok_or(())?;
            r.packets(&data, 0).ok_or(())
        })
        .ok()
    } else {
        r.packets(b, 0)
    };
    if result.is_none() {
        r.into.missed(
            file.path,
            if is_age {
                "has an unread age header"
            } else {
                UNKNOWN
            },
        );
    }
    true
}
