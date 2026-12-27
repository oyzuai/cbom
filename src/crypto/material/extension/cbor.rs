//! The definite-length CBOR used by Firefox's detached COSE_Sign files.

use super::super::certificate;
use super::{hash, named, one, signed, Budget, Cryptography, File, MAX_BLOCK, SEQUENCE};

struct Cbor<'a, 'b> {
    bytes: &'a [u8],
    budget: &'b Budget,
}

impl<'a, 'b> Cbor<'a, 'b> {
    fn new(bytes: &'a [u8], budget: &'b Budget) -> Self {
        Self { bytes, budget }
    }

    fn take(&mut self, length: usize) -> Option<&'a [u8]> {
        let (value, rest) = self.bytes.split_at_checked(length)?;
        self.bytes = rest;
        Some(value)
    }

    fn head(&mut self) -> Option<(u8, u64)> {
        self.budget.spend(4)?;
        let byte = self.take(1)?[0];
        let value = match byte & 31 {
            value @ 0..=23 => u64::from(value),
            width @ 24..=27 => self
                .take(1 << (width - 24))?
                .iter()
                .fold(0, |value, byte| value << 8 | u64::from(*byte)),
            _ => return None,
        };
        Some((byte >> 5, value))
    }

    fn of(&mut self, kind: u8) -> Option<u64> {
        let (found, value) = self.head()?;
        (found == kind).then_some(value)
    }

    fn string(&mut self) -> Option<&'a [u8]> {
        let length = usize::try_from(self.of(2)?).ok()?;
        self.take(length)
    }

    fn integer(&mut self) -> Option<i64> {
        let (kind, value) = self.head()?;
        let value = i64::try_from(value).ok()?;
        match kind {
            0 => Some(value),
            1 => Some(!value),
            _ => None,
        }
    }

    fn skip(&mut self, depth: usize) -> Option<()> {
        if depth == 0 {
            return None;
        }
        let (kind, value) = self.head()?;
        match kind {
            2 | 3 => {
                self.take(usize::try_from(value).ok()?)?;
            }
            4 | 5 => {
                for _ in 0..value {
                    self.skip(depth - 1)?;
                    if kind == 5 {
                        self.skip(depth - 1)?;
                    }
                }
            }
            6 => self.skip(depth - 1)?,
            _ => {}
        }
        Some(())
    }
}

pub(super) fn is_cose(file: &File) -> bool {
    Cbor::new(file.bytes, file.budget).of(6) == Some(98)
}

pub(super) fn cose(into: &mut Cryptography, file: &File) -> Option<()> {
    let mut cose = Cbor::new(file.bytes, file.budget);
    if cose.of(6)? != 98 || cose.of(4)? != 4 {
        return None;
    }
    headers(into, file, &mut cose, true)?;
    if cose.take(1)? != b"\xf6" {
        return None;
    }
    let count = cose.of(4)?;
    if count == 0 {
        return None;
    }
    for _ in 0..count {
        if cose.of(4)? != 3 {
            return None;
        }
        let algorithm = headers(into, file, &mut cose, false)?;
        let signature = cose.string()?;
        if signature.is_empty() {
            return None;
        }
        let (scheme, curve, digest, size) = match algorithm {
            Some(-7) => ("ECDSA", Some("P-256"), "SHA256", Some(64)),
            Some(-35) => ("ECDSA", Some("P-384"), "SHA384", Some(96)),
            Some(-36) => ("ECDSA", Some("P-521"), "SHA512", Some(132)),
            Some(-37) => ("RSASSA-PSS", None, "SHA256", None),
            _ => {
                into.missed(
                    file.path,
                    "has a COSE signature algorithm that is not known",
                );
                continue;
            }
        };
        signed(into, file, named(scheme)?.with(curve), "COSE signature");
        signed(into, file, hash(digest)?, "COSE signature");
        if size != Some(signature.len()) {
            into.missed(
                file.path,
                "has a COSE signature whose size could not be checked",
            );
        }
    }
    cose.bytes.is_empty().then_some(())
}

fn headers(
    into: &mut Cryptography,
    file: &File,
    cose: &mut Cbor<'_, '_>,
    body: bool,
) -> Option<Option<i64>> {
    let mut protected = Cbor::new(cose.string()?, file.budget);
    let (mut algorithm, mut kid, mut unknown) = (None, false, false);
    if !protected.bytes.is_empty() {
        for _ in 0..protected.of(5)? {
            match protected.integer()? {
                1 if !body && algorithm.is_none() => algorithm = Some(protected.integer()?),
                4 if !kid => {
                    kid = true;
                    // Mozilla stores the intermediate certificates in the body and
                    // the signer's certificate in the signer headers, both as kid.
                    let count = if body { protected.of(4)? } else { 1 };
                    for _ in 0..count {
                        let der = protected.string()?;
                        file.budget.spend(der.len())?;
                        if der.len() > MAX_BLOCK
                            || one(der, SEQUENCE).is_none()
                            || !certificate(into, file, der)
                        {
                            into.missed(file.path, "has a COSE certificate that could not be read");
                        }
                    }
                }
                _ => {
                    protected.skip(16)?;
                    unknown = true;
                }
            }
        }
        if !protected.bytes.is_empty() {
            return None;
        }
    }
    for _ in 0..cose.of(5)? {
        cose.skip(16)?;
        cose.skip(16)?;
        unknown = true;
    }
    if unknown {
        into.missed(file.path, "has COSE header fields that could not be read");
    }
    Some(algorithm)
}
