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
/// Which of them have the sum of something: 1.2.840.113549.1.9.4 of what is signed, and
/// 1.2.840.113549.1.9.16.2.12 and .47 of the certificates that it was signed with.
const SUM: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x09\x04";
const CERTIFICATES: [&[u8]; 2] = [
    b"\x2a\x86\x48\x86\xf7\x0d\x01\x09\x10\x02\x0c",
    b"\x2a\x86\x48\x86\xf7\x0d\x01\x09\x10\x02\x2f",
];
const MAX_CERTIFICATES: usize = 4;
/// Where a certificate has the number of its key, and of the key that signed it: 2.5.29.14
/// and 2.5.29.35. It can be a sum.
const KEYS: [&[u8]; 2] = [b"\x55\x1d\x0e", b"\x55\x1d\x23"];
/// How the names of algorithms begin: 1.2.840.113549.1.1 is RSA, as is 1.3.14.3.2.29.
const RSA: [&[u8]; 2] = [b"\x2a\x86\x48\x86\xf7\x0d\x01\x01", b"\x2b\x0e\x03\x02\x1d"];
/// 1.2.840.10045 is on curves and 1.2.840.10040.4 is DSA. Both sign with two numbers.
const CURVES: &[u8] = b"\x2a\x86\x48\xce\x3d";
const DSA: &[u8] = b"\x2a\x86\x48\xce\x38\x04";
/// Those of real programs have some ten thousand bytes.
pub const MAX: usize = 4 << 20;
/// Those of installers for Macs have ten thousand, with the room behind them.
const MAX_APPLE: usize = 256 << 10;
const MAX_DEPTH: usize = 64;
/// How many signatures there can be, one beside or in the other. Real programs have one or
/// two, and each of those one more with the time.
pub const MAX_SIGNATURES: usize = 16;
/// How many certificates all of them have.
const MAX_SEALED: usize = 64;
/// Real ones have none or a few.
const MAX_VALUES: usize = 1 << 12;
/// Each of the two numbers, with 521 bits on the largest curve.
const MAX_POINT: usize = 66;
const MAX_TEXT: usize = 1 << 10;
/// The numbers of certificates, of which 20 bytes are allowed and one is for the sign.
const MAX_SERIAL: usize = 21;
const MAX_NAME: usize = 32;

/// What it is called when it is no signature.
pub const WRONG: &str = "is not where or what one should be";
pub const TOO_MUCH: &str = "has more in it than is looked at";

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
        sums: 0,
        signers: 0,
        sealed: 0,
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
const FOURTH: u8 = 0xa3;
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
    /// How many sums there can still be in what is read now.
    sums: usize,
    signers: usize,
    sealed: usize,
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

    /// The same where there can be a sum.
    fn pass_sum(&mut self, bytes: &mut &'a [u8], kind: u8, depth: usize) {
        self.sums = 1;
        self.pass(bytes, kind, depth);
        self.sums = 0;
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
            self.pass(&mut data, NUMBER, depth);
            self.pass(&mut data, SET, depth);
            // The sum of the program, or of the signature that this says the time of.
            self.pass_sum(&mut data, SEQUENCE, depth);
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
            // Programs have one for each signature.
            let mut signers = self.take(&mut data, SET).unwrap_or_default();
            if let Some(signer) = self.take(&mut signers, SEQUENCE) {
                self.signer(signer, depth);
            }
            self.parts(signers, depth);
            self.parts(data, depth);
            self.parts(inner, depth);
        }
        self.parts(bytes, depth);
    }

    /// A certificate, or something else that is signed like one: what it says, how it was
    /// signed, and the signature.
    fn sealed(&mut self, mut bytes: &'a [u8], is_certificate: bool, depth: usize) {
        self.sealed += 1;
        if self.sealed > MAX_SEALED {
            self.wrong = Some(TOO_MUCH);
            return;
        }
        if let Some(body) = self.take(&mut bytes, SEQUENCE) {
            match is_certificate {
                true => self.certificate(body, depth),
                false => self.parts(body, depth),
            }
        }
        self.number(&mut bytes, BITS, is_signature, depth);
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
            self.number(&mut key, BITS, is_key, depth);
            self.parts(key, depth);
        }
        let mut more = self.take(&mut bytes, FOURTH).unwrap_or_default();
        let mut all = self.take(&mut more, SEQUENCE).unwrap_or_default();
        // Each is there once.
        let mut left = KEYS.to_vec();
        while let Some(part) = self.next(&mut all) {
            self.sums = take_name(&mut left, name(part.content)).into();
            self.part(part, depth);
            self.sums = 0;
        }
        self.parts(more, depth);
        self.parts(bytes, depth);
    }

    /// Version, which certificate, the sum, what is signed besides, how it is signed, the
    /// signature, and what isn't signed.
    fn signer(&mut self, mut bytes: &'a [u8], depth: usize) {
        if self.is_deep(depth) {
            return;
        }
        self.signers += 1;
        if self.signers > MAX_SIGNATURES {
            self.wrong = Some(TOO_MUCH);
            return;
        }
        let depth = depth + 1;
        self.pass(&mut bytes, NUMBER, depth);
        // By its name and number, or by the number of its key.
        self.pass(&mut bytes, SEQUENCE, depth);
        self.pass_sum(&mut bytes, 0x80, depth);
        self.pass(&mut bytes, SEQUENCE, depth);
        self.about(&mut bytes, FIRST, depth);
        self.number(&mut bytes, BYTES, is_signature, depth);
        self.about(&mut bytes, SECOND, depth);
        self.parts(bytes, depth);
    }

    /// Each has a name and its values. What is known of some is only so for the first with
    /// that name, and for the side of the signature that it belongs to.
    fn about(&mut self, bytes: &mut &'a [u8], kind: u8, depth: usize) {
        let mut all = self.take(bytes, kind).unwrap_or_default();
        let mut left = match kind {
            FIRST => [&[SUM][..], &CERTIFICATES].concat(),
            _ => [&[COUNTER][..], &NESTED].concat(),
        };
        while let Some(part) = self.next(&mut all) {
            if part.kind != SEQUENCE {
                self.part(part, depth);
                continue;
            }
            let mut inside = part.content;
            let name = self.take(&mut inside, NAME).unwrap_or_default();
            self.value(NAME, name);
            let is_known = take_name(&mut left, name);
            self.sums = match name {
                _ if !is_known || kind != FIRST => 0,
                SUM => 1,
                _ => MAX_CERTIFICATES,
            };
            let mut values = self.take(&mut inside, SET).unwrap_or_default();
            while let Some(value) = self.next(&mut values) {
                match value.kind {
                    SEQUENCE if !is_known || kind == FIRST => self.part(value, depth),
                    SEQUENCE if name == COUNTER => self.signer(value.content, depth),
                    SEQUENCE => self.signed(value.content, depth),
                    _ => self.part(value, depth),
                }
            }
            self.sums = 0;
            self.parts(inside, depth);
        }
    }

    /// How something is signed, and then the signature or the key for it, whose numbers
    /// look like anything.
    fn number(&mut self, bytes: &mut &'a [u8], kind: u8, is_right: IsRight, depth: usize) {
        let how = self.take(bytes, SEQUENCE).unwrap_or_default();
        self.parts(how, depth);
        let Some(content) = self.take(bytes, kind) else {
            return;
        };
        // Bits start with how many of the last ones don't count.
        let number = content.get(usize::from(kind == BITS)..);
        let number = number.unwrap_or_default();
        match is_right(name(how), number) {
            true => self.judge(number, true),
            false => self.part(Part { kind, content }, depth),
        }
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
        let is_short = value.len() <= MAX_SERIAL;
        // Shorter ones don't count.
        let is_sum = self.sums > 0
            && matches!(kind, BYTES | 0x80..)
            && matches!(value.len(), 28 | 32 | 48 | 64);
        self.sums -= usize::from(is_sum);
        let is_right = match kind {
            BYTES => is_short || is_sum || is_tag(value),
            NAME => value.len() <= MAX_NAME && value.last().is_none_or(|last| last & 0x80 == 0),
            // Texts and times, in letters of one byte or, here, of two.
            0x0c | 0x12..=0x1a => is_text(value),
            0x1e => is_wide_text(value),
            0x80.. => is_short || is_sum || is_text(value) || is_wide_text(value),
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
            self.wrong = Some(TOO_MUCH);
        }
    }
}

/// Whether it is one of these, which it then no longer is.
fn take_name(left: &mut Vec<&[u8]>, name: &[u8]) -> bool {
    let at = left.iter().position(|one| *one == name);
    at.map(|at| left.swap_remove(at)).is_some()
}

/// What something is called, which it begins with.
fn name(bytes: &[u8]) -> &[u8] {
    let name = split(bytes, Form::Strict, 0).filter(|(name, _)| name.kind == NAME);
    name.map_or(&[], |(name, _)| name.content)
}

/// Whether this can be the key or the signature for the algorithm of this name.
type IsRight = fn(&[u8], &[u8]) -> bool;

fn is_key(how: &[u8], key: &[u8]) -> bool {
    if RSA.iter().any(|name| how.starts_with(name)) {
        // With the number that it is raised to.
        return numbers(key).is_some_and(|[key, power]| is_rsa(key) && power.len() <= 8);
    }
    how.starts_with(CURVES) && key.first() == Some(&4) && matches!(key.len(), 65 | 97 | 133)
}

fn is_signature(how: &[u8], signature: &[u8]) -> bool {
    if RSA.iter().any(|name| how.starts_with(name)) {
        return is_rsa(signature);
    }
    let both = numbers(signature).filter(|_| how.starts_with(CURVES) || how.starts_with(DSA));
    both.is_some_and(|both| both.iter().all(|number| number.len() <= MAX_POINT))
}

/// From 1,024 bits to 8,192.
fn is_rsa(number: &[u8]) -> bool {
    matches!(number.len(), 128 | 192 | 256 | 384 | 512 | 768 | 1024)
}

/// Two numbers in DER and nothing else, without the zero that is in front of large ones.
fn numbers(bytes: &[u8]) -> Option<[&[u8]; 2]> {
    let (both, behind) = split(bytes, Form::Strict, 0)?;
    let (first, rest) = split(both.content, Form::Strict, 0)?;
    let (second, rest) = split(rest, Form::Strict, 0)?;
    let is_right = both.kind == SEQUENCE && first.kind == NUMBER && second.kind == NUMBER;
    (is_right && rest.is_empty() && behind.is_empty()).then(|| {
        [first, second].map(|part| match part.content {
            [0, number @ ..] => number,
            number => number,
        })
    })
}

/// What Google writes into the certificates of an installer for the program that updates
/// others: a text, its size in front, and zeros behind it.
fn is_tag(value: &[u8]) -> bool {
    let tag = value.strip_prefix(b"Gact2.0Omaha");
    let tag = tag.and_then(|tag| tag.split_first_chunk());
    tag.is_some_and(|(size, tag)| {
        let tag = tag.split_at_checked(u16::from_be_bytes(*size).into());
        tag.is_some_and(|(tag, rest)| is_text(tag) && is_empty(rest))
    })
}

fn is_text(value: &[u8]) -> bool {
    let text = std::str::from_utf8(value);
    value.len() <= MAX_TEXT && text.is_ok_and(|text| !text.contains(char::is_control))
}

/// In the letters of languages: of any two bytes, a third are none of these.
fn is_wide_text(value: &[u8]) -> bool {
    let (letters, rest) = value.as_chunks::<2>();
    let letters = letters.iter().map(|letter| u16::from_be_bytes(*letter));
    let is_letter = |letter: &char| {
        let known = matches!(letter, '\0'..='\u{21ff}' | '\u{3000}'..='\u{30ff}' | '\u{4e00}'..='\u{9fff}'
            | '\u{ac00}'..='\u{d7a3}' | '\u{ff00}'..='\u{ffef}');
        known && !letter.is_control()
    };
    let text: Option<String> = char::decode_utf16(letters)
        .map(|letter| letter.ok().filter(is_letter))
        .collect();
    // Nobody looks for a key in letters like these.
    let is_right = text.is_some_and(|text| !text.contains("-----BEGIN "));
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
