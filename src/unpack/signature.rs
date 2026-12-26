//! The signature of a program for Windows (Authenticode): PKCS #7, whose certificates
//! others read. Installers for Macs have one too. Here it is made sure that nothing else is in it: every value is where the
//! format has one and looks like what belongs there, or it is handed on as something else.

use super::{
    disk::{Disk, Pieces},
    is_empty,
    program::is_packed,
    Out,
};
use std::io::{self, Read};

/// What PKCS #7 calls signed data (1.2.840.113549.1.7.2), as the first thing in it.
const SIGNED: &[u8] = b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02";
/// What can be said of a signature that is a signature again: 1.2.840.113549.1.9.6 is by
/// whoever says when it was made. The others are signed data: 1.3.6.1.4.1.311.3.3.1 and
/// 1.2.840.113549.1.9.16.2.14 with the time, and 1.3.6.1.4.1.311.2.4.1 with one more.
const COUNTER: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x09\x06";
const NESTED: [&[u8]; 3] = [
    b"\x2b\x06\x01\x04\x01\x82\x37\x03\x03\x01",
    b"\x2a\x86\x48\x86\xf7\x0d\x01\x09\x10\x02\x0e",
    b"\x2b\x06\x01\x04\x01\x82\x37\x02\x04\x01",
];
/// Those of real programs have some ten thousand bytes.
pub const MAX: usize = 4 << 20;
/// Those of installers for Macs have ten thousand, with the room behind them.
const MAX_APPLE: usize = 256 << 10;
const MAX_DEPTH: usize = 64;
/// Real ones have none or a few.
const MAX_VALUES: usize = 1 << 12;
/// No key or signature that is in use is longer: this is RSA with 8,192 bits.
const MAX_NUMBER: usize = 1100;
const MAX_TEXT: usize = 1 << 10;
/// The numbers of certificates, of which 20 bytes are allowed and one is for the sign.
const MAX_SERIAL: usize = 21;
const MAX_NAME: usize = 32;

/// What it is called when it is no signature.
pub const WRONG: &str = "is not where or what one should be";

/// A signature, and what in it can be anything.
pub type Signature<'a> = (&'a [u8], Vec<&'a [u8]>);

pub fn show(name: &str, (whole, values): Signature<'_>, out: &mut dyn Out) {
    out.file(name, &mut &*whole);
    for value in values {
        out.disk(&format!("{name}/value"), &value);
    }
}

/// One that is a file by itself, by Apple or by others.
pub fn file(name: &str, disk: &dyn Disk, is_apple: bool, out: &mut dyn Out) -> io::Result<()> {
    let (form, most, each) = match is_apple {
        // Where each part ends is only known once all in it is read, for each it is in.
        true => (Form::Loose, MAX_APPLE, MAX_DEPTH * MAX_DEPTH / 4),
        false => (Form::Strict, MAX, MAX_DEPTH),
    };
    let size = disk.size().min(most as u64 + 1) as usize;
    out.pay(size.saturating_mul(each))?;
    out.hold(size as u64)?;
    let mut bytes = Vec::new();
    let mut content = Pieces::whole(disk).take(size as u64);
    content.read_to_end(&mut bytes)?;
    let read = match size > most {
        true => Err(WRONG),
        false => signature(&bytes, form),
    };
    match read {
        Ok(signature) => show(name, signature, out),
        Err(reason) => {
            out.file(name, &mut Pieces::whole(disk));
            out.missed(name, reason);
        }
    }
    Ok(())
}

/// The signature without what fills it up. Fails with the reason if it isn't one, or has
/// something else behind its end.
pub fn read(bytes: &[u8]) -> Result<Signature<'_>, &'static str> {
    signature(bytes, Form::Strict)
}

/// Apple leaves room for a longer one behind it.
fn signature(bytes: &[u8], form: Form) -> Result<Signature<'_>, &'static str> {
    let (whole, rest) = split(bytes, form, 0).ok_or(WRONG)?;
    let is_filled = is_empty(rest) && (rest.len() < 8 || form == Form::Loose);
    let is_one = whole.kind == SEQUENCE && whole.content.starts_with(SIGNED);
    if !is_one || !is_filled {
        return Err(WRONG);
    }
    let mut reader = Reader {
        form,
        values: Vec::new(),
        wrong: None,
    };
    reader.signed(whole.content, 0);
    match reader.wrong {
        Some(reason) => Err(reason),
        None => Ok((&bytes[..bytes.len() - rest.len()], reader.values)),
    }
}

/// What it costs to read one: what isn't what it seems is looked at once for each part
/// that it is in.
pub fn work(size: usize) -> usize {
    size.min(MAX).saturating_mul(MAX_DEPTH)
}

/// How parts are written.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Form {
    /// DER has one way to write each size, and only lists have parts.
    Strict,
    /// In BER something can go on until two zeros, and a value can come in pieces.
    Loose,
}

/// Each part has a kind and a size, and has parts of its own or a value.
#[derive(Clone, Copy)]
struct Part<'a> {
    kind: u8,
    content: &'a [u8],
}

const NUMBER: u8 = 2;
const BITS: u8 = 3;
const BYTES: u8 = 4;
const NAME: u8 = 6;
/// Bytes in pieces.
const PIECES: u8 = 0x24;
const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;
/// What it is depends on where it stands.
const FIRST: u8 = 0xa0;
const SECOND: u8 = 0xa1;
const THIRD: u8 = 0xa2;

impl Part<'_> {
    fn has_parts(self) -> bool {
        self.kind & 0x20 != 0
    }
}

fn split(bytes: &[u8], form: Form, depth: usize) -> Option<(Part<'_>, &[u8])> {
    let is_loose = form == Form::Loose;
    let (kind, size) = (*bytes.first()?, *bytes.get(1)?);
    let is_known = match kind {
        SEQUENCE | SET => true,
        PIECES => is_loose,
        0..=0x1e => !matches!(kind, 0 | 0x10 | 0x11),
        0x80..=0x9e | 0xa0..=0xbe => true,
        _ => false,
    };
    if !is_known {
        return None;
    }
    if size == 0x80 && is_loose && kind & 0x20 != 0 && depth < MAX_DEPTH {
        let content = &bytes[2..];
        let mut rest = content;
        while !rest.starts_with(&[0, 0]) {
            rest = split(rest, form, depth + 1)?.1;
        }
        let content = &content[..content.len() - rest.len()];
        return Some((Part { kind, content }, &rest[2..]));
    }
    let more = match size {
        0..=0x7f => 0,
        0x81..=0x84 => usize::from(size & 0xf),
        _ => return None,
    };
    let (long, rest) = bytes.get(2..)?.split_at_checked(more)?;
    let size = match more {
        0 => size.into(),
        _ => long
            .iter()
            .fold(0, |size, byte| size << 8 | usize::from(*byte)),
    };
    let is_short = match more {
        0 => true,
        _ if is_loose => true,
        1 => size > 0x7f,
        _ => long[0] != 0,
    };
    let (content, rest) = rest.split_at_checked(size)?;
    is_short.then_some((Part { kind, content }, rest))
}

/// Whether this is parts down to the last one, without looking into the values.
fn is_parts(mut bytes: &[u8], form: Form, depth: usize) -> bool {
    while !bytes.is_empty() {
        let Some((part, rest)) = split(bytes, form, depth) else {
            return false;
        };
        if part.has_parts() && (depth == MAX_DEPTH || !is_parts(part.content, form, depth + 1)) {
            return false;
        }
        bytes = rest;
    }
    true
}

struct Reader<'a> {
    form: Form,
    values: Vec<&'a [u8]>,
    wrong: Option<&'static str>,
}

/// Each of these reads the parts of one thing. A part that isn't expected there is read
/// like one that nothing is known about.
impl<'a> Reader<'a> {
    fn next(&mut self, bytes: &mut &'a [u8]) -> Option<Part<'a>> {
        if bytes.is_empty() || self.wrong.is_some() {
            return None;
        }
        let Some((part, rest)) = split(bytes, self.form, 0) else {
            self.wrong = Some(WRONG);
            return None;
        };
        *bytes = rest;
        Some(part)
    }

    /// The next part, if it is of this kind.
    fn take(&mut self, bytes: &mut &'a [u8], kind: u8) -> Option<&'a [u8]> {
        let mut rest = *bytes;
        let part = self.next(&mut rest).filter(|part| part.kind == kind)?;
        *bytes = rest;
        Some(part.content)
    }

    /// The next part if it is of this kind, which nothing more has to be known about.
    fn pass(&mut self, bytes: &mut &'a [u8], kind: u8, depth: usize) {
        if let Some(content) = self.take(bytes, kind) {
            self.part(Part { kind, content }, depth);
        }
    }

    fn is_deep(&mut self, depth: usize) -> bool {
        let is_deep = depth > MAX_DEPTH;
        if is_deep {
            self.wrong = Some("has parts that are too deep in each other");
        }
        is_deep
    }

    /// What it is, and then the data: version, sums, content, certificates, lists of those
    /// that were called back, and who signed.
    fn signed(&mut self, mut bytes: &'a [u8], depth: usize) {
        if self.is_deep(depth) {
            return;
        }
        let depth = depth + 1;
        if let Some(rest) = bytes.strip_prefix(SIGNED) {
            bytes = rest;
            let mut inner = self.take(&mut bytes, FIRST).unwrap_or_default();
            let mut data = self.take(&mut inner, SEQUENCE).unwrap_or_default();
            for kind in [NUMBER, SET, SEQUENCE] {
                self.pass(&mut data, kind, depth);
            }
            for kind in [FIRST, SECOND] {
                let mut all = self.take(&mut data, kind).unwrap_or_default();
                while let Some(part) = self.next(&mut all) {
                    match part.kind {
                        SEQUENCE => self.sealed(part.content, kind == FIRST, depth),
                        // Certificates of what someone may do, which have no key.
                        SECOND | THIRD if kind == FIRST => self.sealed(part.content, false, depth),
                        _ => self.part(part, depth),
                    }
                }
            }
            let mut signers = self.take(&mut data, SET).unwrap_or_default();
            while let Some(part) = self.next(&mut signers) {
                match part.kind {
                    SEQUENCE => self.signer(part.content, depth),
                    _ => self.part(part, depth),
                }
            }
            self.parts(data, depth);
            self.parts(inner, depth);
        }
        self.parts(bytes, depth);
    }

    /// A certificate, or something else that is signed like one: what it says, how it was
    /// signed, and the signature.
    fn sealed(&mut self, mut bytes: &'a [u8], is_certificate: bool, depth: usize) {
        if let Some(body) = self.take(&mut bytes, SEQUENCE) {
            match is_certificate {
                true => self.certificate(body, depth),
                false => self.parts(body, depth),
            }
        }
        self.number(&mut bytes, BITS, depth);
        self.parts(bytes, depth);
    }

    /// Version, number, how it is signed, by whom, from when to when, for whom, the key,
    /// and more.
    fn certificate(&mut self, mut bytes: &'a [u8], depth: usize) {
        self.pass(&mut bytes, FIRST, depth);
        self.pass(&mut bytes, NUMBER, depth);
        for _ in 0..4 {
            self.pass(&mut bytes, SEQUENCE, depth);
        }
        if let Some(mut key) = self.take(&mut bytes, SEQUENCE) {
            self.number(&mut key, BITS, depth);
            self.parts(key, depth);
        }
        self.parts(bytes, depth);
    }

    /// Version, which certificate, the sum, what is signed besides, how it is signed, the
    /// signature, and what isn't signed.
    fn signer(&mut self, mut bytes: &'a [u8], depth: usize) {
        if self.is_deep(depth) {
            return;
        }
        let depth = depth + 1;
        self.pass(&mut bytes, NUMBER, depth);
        // By its name and number, or by the number of its key.
        self.pass(&mut bytes, SEQUENCE, depth);
        self.pass(&mut bytes, 0x80, depth);
        self.pass(&mut bytes, SEQUENCE, depth);
        self.about(&mut bytes, FIRST, depth);
        self.number(&mut bytes, BYTES, depth);
        self.about(&mut bytes, SECOND, depth);
        self.parts(bytes, depth);
    }

    /// Each has a name and its values.
    fn about(&mut self, bytes: &mut &'a [u8], kind: u8, depth: usize) {
        let mut all = self.take(bytes, kind).unwrap_or_default();
        while let Some(part) = self.next(&mut all) {
            if part.kind != SEQUENCE {
                self.part(part, depth);
                continue;
            }
            let mut inside = part.content;
            let name = self.take(&mut inside, NAME).unwrap_or_default();
            self.value(NAME, name);
            let mut values = self.take(&mut inside, SET).unwrap_or_default();
            while let Some(value) = self.next(&mut values) {
                match value.kind {
                    SEQUENCE if name == COUNTER => self.signer(value.content, depth),
                    SEQUENCE if NESTED.contains(&name) => self.signed(value.content, depth),
                    _ => self.part(value, depth),
                }
            }
            self.parts(inside, depth);
        }
    }

    /// How something is signed, and then the signature or the key for it, which looks
    /// like anything.
    fn number(&mut self, bytes: &mut &'a [u8], kind: u8, depth: usize) {
        self.pass(bytes, SEQUENCE, depth);
        let Some(content) = self.take(bytes, kind) else {
            return;
        };
        // Bits start with how many of the last ones don't count.
        let number = content.get(usize::from(kind == BITS)..);
        let number = number.unwrap_or_default();
        // RSA has as many bytes as its key, and points on a curve have one in front.
        let size = number.len();
        let is_usual =
            matches!(size % 32, 0 | 1) || size == 133 || is_parts(number, self.form, depth);
        self.judge(number, is_usual && size <= MAX_NUMBER);
    }

    /// Parts that nothing is known about.
    fn parts(&mut self, mut bytes: &'a [u8], depth: usize) {
        if self.is_deep(depth) {
            return;
        }
        while let Some(part) = self.next(&mut bytes) {
            self.part(part, depth);
        }
    }

    fn part(&mut self, part: Part<'a>, depth: usize) {
        let content = match (part.kind, part.content) {
            (BITS, [_, content @ ..]) => content,
            (_, content) => content,
        };
        // Extensions of certificates have parts in what is a value from the outside.
        let has_more = matches!(part.kind, BITS | BYTES) && content.len() > 1;
        match part.has_parts() || has_more && is_parts(content, self.form, depth) {
            true => self.parts(content, depth + 1),
            false => self.value(part.kind, content),
        }
    }

    fn value(&mut self, kind: u8, value: &'a [u8]) {
        // As long as the sum of something, with any algorithm that is in use.
        let is_sum = || matches!(value.len(), 16 | 20 | 28 | 32 | 48 | 64);
        let is_short = value.len() <= 1;
        let is_right = match kind {
            NUMBER => value.len() <= MAX_SERIAL || is_sum(),
            // So many bits are for what a key may be used for.
            BITS => value.len() <= 2 || is_sum(),
            BYTES => is_short || is_sum(),
            NAME => value.len() <= MAX_NAME && value.last().is_none_or(|last| last & 0x80 == 0),
            // Texts and times, in letters of one byte or, here, of two.
            0x0c | 0x12..=0x1a => is_text(value),
            0x1e => is_wide_text(value),
            0x80.. => {
                value.len() <= MAX_SERIAL || is_sum() || is_text(value) || is_wide_text(value)
            }
            _ => is_short,
        };
        self.judge(value, is_right);
    }

    /// Hand it on if it isn't right, or if something else begins in it.
    fn judge(&mut self, value: &'a [u8], is_right: bool) {
        let at = hidden(value);
        if is_right && at.is_none() || is_empty(value) {
            return;
        }
        let (before, from) = value.split_at(at.unwrap_or_default());
        for value in [before, from] {
            if !is_empty(value) {
                self.values.push(value);
            }
        }
        if self.values.len() > MAX_VALUES {
            self.wrong = Some("has more in it than is looked at");
        }
    }
}

fn is_text(value: &[u8]) -> bool {
    let text = std::str::from_utf8(value);
    value.len() <= MAX_TEXT && text.is_ok_and(|text| !text.contains(char::is_control))
}

fn is_wide_text(value: &[u8]) -> bool {
    let (letters, rest) = value.as_chunks::<2>();
    let letters = letters.iter().map(|letter| u16::from_be_bytes(*letter));
    let mut letters = char::decode_utf16(letters);
    let is_right = letters.all(|letter| letter.is_ok_and(|letter| !letter.is_control()));
    value.len() <= MAX_TEXT && rest.is_empty() && is_right
}

/// Where something packed starts.
fn hidden(value: &[u8]) -> Option<usize> {
    const MARKS: [&[u8]; 8] = [
        b"\x1f\x8b\x08",
        b"\xfd7zXZ\0",
        b"\x28\xb5\x2f\xfd",
        b"\x04\x22\x4d\x18",
        b"BZh",
        b"PK\x03\x04",
        b"7z\xbc\xaf\x27\x1c",
        b"MSCF\0\0\0\0",
    ];
    if is_packed(value) {
        return Some(0);
    }
    let marked = |at: &usize| MARKS.iter().any(|mark| value[*at..].starts_with(mark));
    (0..value.len()).find(marked)
}
