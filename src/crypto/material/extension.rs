//! Signing metadata in browser and editor extensions and Windows installers.

use super::{
    hash, known_key, message, named, oid, place, plain, public_key, signature, Algorithm,
    Certificate, Cryptography, Der, File, Position, INTEGER, MAX_BLOCK, OCTETS, OID, SEQUENCE,
};
use crate::{archive, archive::Crx, Budget, SPENT};

pub(in crate::crypto) enum Format {
    Crx,
    Pkcs7,
    Cose,
}

pub(in crate::crypto) fn format(file: &File) -> Option<Format> {
    if archive::crx(file.bytes).is_some() {
        return Some(Format::Crx);
    }
    let name = file.name().to_ascii_lowercase();
    if name.ends_with(".signature.p7s")
        || file.path.ends_with("!/(signature)")
        || file.path.ends_with("!/(signature)/DigitalSignature")
    {
        return is_pkcs7(file.bytes).then_some(Format::Pkcs7);
    }
    if !in_xpi_metadata(file.path) {
        return None;
    }
    match name.as_str() {
        "cose.sig" if cbor::is_cose(file) => Some(Format::Cose),
        _ if [".rsa", ".dsa", ".ec", ".p7s"]
            .iter()
            .any(|ext| name.ends_with(ext))
            && is_pkcs7(file.bytes) =>
        {
            Some(Format::Pkcs7)
        }
        _ => None,
    }
}

fn in_xpi_metadata(path: &str) -> bool {
    let Some((package, entry)) = path.rsplit_once("!/") else {
        return false;
    };
    let Some((folder, name)) = entry.split_once('/') else {
        return false;
    };
    package
        .as_bytes()
        .last_chunk::<4>()
        .is_some_and(|end| end.eq_ignore_ascii_case(b".xpi"))
        && folder.eq_ignore_ascii_case("META-INF")
        && !name.contains('/')
}

/// The manifest made for the COSE signature in a Mozilla extension.
pub(in crate::crypto) fn is_cose_manifest(file: &File) -> bool {
    if !file.name().eq_ignore_ascii_case("cose.manifest")
        || file.budget.xpi_manifest.borrow().as_deref() != Some(file.path)
    {
        return false;
    }
    let Ok(text) = std::str::from_utf8(file.bytes) else {
        return false;
    };
    let mut lines = text.lines().peekable();
    if lines.next() != Some("Manifest-Version: 1.0") || lines.next() != Some("") {
        return false;
    }
    let digest = |line: Option<&str>, header: &str, len| {
        line.and_then(|line| line.strip_prefix(header))
            .and_then(|digest| digest.strip_suffix('='))
            .is_some_and(|digest| {
                digest.len() == len
                    && digest
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"+/".contains(&byte))
            })
    };
    let mut entries = 0;
    while let Some(name) = lines.next() {
        let Some(name) = name.strip_prefix("Name: ") else {
            return false;
        };
        let mut has_name = !name.trim().is_empty();
        if name.chars().any(char::is_control) {
            return false;
        }
        while let Some(part) = lines.peek().and_then(|line| line.strip_prefix(' ')) {
            if part.chars().any(char::is_control) {
                return false;
            }
            has_name |= !part.trim().is_empty();
            lines.next();
        }
        if !has_name
            || lines.next() != Some("Digest-Algorithms: SHA1 SHA256")
            || !digest(lines.next(), "SHA1-Digest: ", 27)
            || !digest(lines.next(), "SHA256-Digest: ", 43)
            || lines.next() != Some("")
        {
            return false;
        }
        entries += 1;
    }
    entries > 0
}

pub(in crate::crypto) fn read(
    into: &mut Cryptography,
    file: &File,
    format: Format,
) -> Result<(), &'static str> {
    if file.bytes.len() > MAX_BLOCK {
        return Err("has extension signing metadata that is too large to be read");
    }
    let read = match format {
        Format::Crx => crx(into, file),
        Format::Pkcs7 => pkcs7(into, file).ok_or("has a PKCS #7 signature that could not be read"),
        Format::Cose => cose(into, file).ok_or("has a COSE signature that could not be read"),
    };
    read.map_err(|reason| match file.budget.is_spent() {
        true => SPENT,
        false => reason,
    })
}

fn signed(into: &mut Cryptography, file: &File, algorithm: Algorithm, symbol: &str) {
    into.found(algorithm.for_signature(), None, place(file, symbol));
}

fn crx(into: &mut Cryptography, file: &File) -> Result<(), &'static str> {
    let (header, rest) =
        archive::crx(file.bytes).ok_or("has a CRX header that could not be read")?;
    match header {
        Crx::V2 { key, signature } => {
            crx_proof(into, file, key, signature, true, "SHA1", "CRX2 signature")
                .ok_or("has a CRX2 signature or key that could not be read")?;
        }
        Crx::V3(bytes) => crx3(into, file, bytes)?,
    }
    rest.is_empty()
        .then_some(())
        .ok_or("has data behind the CRX header that could not be read")
}

fn crx_proof(
    into: &mut Cryptography,
    file: &File,
    key: &[u8],
    signature: &[u8],
    rsa: bool,
    digest: &str,
    symbol: &str,
) -> Option<()> {
    file.budget.spend(key.len())?;
    let info = public_key(one(key, SEQUENCE)?)?;
    let key = info.algorithm.as_ref().ok().copied()?;
    let (family, scheme) = if rsa {
        ("RSA", "RSASSA-PKCS1")
    } else {
        ("EC", "ECDSA")
    };
    if signature.is_empty() || key.name != family {
        return None;
    }
    known_key(into, file, info, "public-key", Position::default());
    let scheme = named(scheme)?.with(if rsa { None } else { key.parameter });
    signed(into, file, scheme, symbol);
    signed(into, file, hash(digest)?, symbol);
    if !crx_signature_size(key, signature, rsa) {
        into.missed(file.path, "has a CRX signature of an unexpected size");
    }
    Some(())
}

fn crx_signature_size(key: Algorithm, signature: &[u8], rsa: bool) -> bool {
    let size = key.parameter.and_then(|name| {
        let bits = if rsa { name } else { name.strip_prefix("P-")? };
        bits.parse::<usize>().ok().map(|bits| bits.div_ceil(8))
    });
    let Some(size) = size else {
        return false;
    };
    if rsa {
        return signature.len() == size;
    }
    one(signature, SEQUENCE).is_some_and(|mut pair| {
        let fits = |number: &[u8]| !number.is_empty() && number.len() <= size + 1;
        pair.of(INTEGER).is_some_and(fits)
            && pair.of(INTEGER).is_some_and(fits)
            && pair.0.is_empty()
    })
}

/// The protobuf fields of CrxFileHeader, AsymmetricKeyProof and SignedData.
struct Proto<'a>(&'a [u8]);

impl<'a> Proto<'a> {
    fn field(&mut self, budget: &Budget) -> Option<(u64, Option<&'a [u8]>)> {
        budget.spend(8)?;
        let tag = self.varint()?;
        let number = tag >> 3;
        if !(1..1 << 29).contains(&number) {
            return None;
        }
        let value = match tag & 7 {
            2 => {
                let length = usize::try_from(self.varint()?).ok()?;
                Some(self.take(length)?)
            }
            0 => {
                self.varint()?;
                None
            }
            1 => {
                self.take(8)?;
                None
            }
            5 => {
                self.take(4)?;
                None
            }
            _ => return None,
        };
        Some((number, value))
    }

    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let (value, rest) = self.0.split_at_checked(count)?;
        self.0 = rest;
        Some(value)
    }

    fn varint(&mut self) -> Option<u64> {
        let mut result = 0;
        for shift in (0..64).step_by(7) {
            let byte = self.take(1)?[0];
            if shift == 63 && byte > 1 {
                return None;
            }
            result |= u64::from(byte & 0x7f) << shift;
            if byte < 0x80 {
                return Some(result);
            }
        }
        None
    }
}

fn proof<'a>(file: &File, bytes: &'a [u8]) -> Option<(&'a [u8], &'a [u8])> {
    let mut fields = Proto(bytes);
    let (mut key, mut signature) = (None, None);
    while !fields.0.is_empty() {
        let (number, value) = fields.field(file.budget)?;
        match (number, value) {
            (1, Some(bytes)) if key.is_none() => key = Some(bytes),
            (2, Some(bytes)) if signature.is_none() => signature = Some(bytes),
            _ => return None,
        }
    }
    Some((key?, signature?))
}

fn crx3(into: &mut Cryptography, file: &File, bytes: &[u8]) -> Result<(), &'static str> {
    let mut fields = Proto(bytes);
    let (mut proofs, mut signed_data, mut unknown) = (false, false, false);
    while !fields.0.is_empty() {
        let field = fields
            .field(file.budget)
            .ok_or("has a CRX3 header that could not be read")?;
        match field {
            (number @ (2 | 3), Some(bytes)) => {
                proofs = true;
                let read = proof(file, bytes).and_then(|(key, signature)| {
                    crx_proof(
                        into,
                        file,
                        key,
                        signature,
                        number == 2,
                        "SHA256",
                        "CRX3 proof",
                    )
                });
                if read.is_none() {
                    into.missed(
                        file.path,
                        "has a CRX3 proof with a signature or key that could not be read",
                    );
                }
            }
            (10000, Some(bytes)) if !signed_data => {
                let mut data = Proto(bytes);
                signed_data = matches!(data.field(file.budget), Some((1, Some(id))) if id.len() == 16)
                    && data.0.is_empty();
                unknown |= !signed_data;
            }
            _ => unknown = true,
        }
    }
    if unknown || !signed_data {
        into.missed(file.path, "has CRX3 header fields that could not be read");
    }
    proofs
        .then_some(())
        .ok_or("has a CRX3 header without signature proofs")
}

const SET: u8 = 0x31;
const SIGNED_DATA: &[u8] = b"\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02";

fn is_pkcs7(bytes: &[u8]) -> bool {
    // Read the content type even if the outer length extends past the file.
    bytes.first() == Some(&SEQUENCE)
        && Der::start(bytes)
            .is_some_and(|(start, _)| Der(&bytes[start..]).of(OID) == Some(SIGNED_DATA))
}

fn one(bytes: &[u8], tag: u8) -> Option<Der<'_>> {
    let mut der = Der(bytes);
    let content = der.of(tag)?;
    der.0.is_empty().then_some(Der(content))
}

fn pkcs7(into: &mut Cryptography, file: &File) -> Option<()> {
    message(into, file, file.bytes);
    let der = plain(file.budget, file.bytes)?;
    let mut remaining = 32;
    signed_data(into, file, &der, Role::Main, 0, &mut remaining)
}

#[derive(Clone, Copy)]
enum Role {
    Main,
    Nested,
    Counter,
    Timestamp,
}

fn signed_data(
    into: &mut Cryptography,
    file: &File,
    der: &[u8],
    role: Role,
    depth: u8,
    remaining: &mut u8,
) -> Option<()> {
    let mut outer = one(der, SEQUENCE)?;
    if outer.of(OID)? != SIGNED_DATA {
        return None;
    }
    let mut message = one(outer.of(0xa0)?, SEQUENCE)?;
    if !outer.0.is_empty() {
        return None;
    }
    message.of(INTEGER)?;
    let mut digests = Der(message.of(SET)?);
    let mut content = message.sequence()?;
    // SpcIndirectDataContent (1.3.6.1.4.1.311.2.1.4) has the digest
    // of the signed file, independently of how the signer signs that digest.
    let content_type = content.of(OID)?;
    if matches!(role, Role::Timestamp) {
        if content_type != b"\x2a\x86\x48\x86\xf7\x0d\x01\x09\x10\x01\x04" {
            return None;
        }
        signed(into, file, timestamp(content)?, "RFC 3161 message imprint");
    } else if content_type == b"\x2b\x06\x01\x04\x01\x82\x37\x02\x01\x04" {
        match authenticode(content) {
            Some(hash) => signed(
                into,
                file,
                hash,
                if matches!(role, Role::Nested) {
                    "Nested Authenticode file digest"
                } else {
                    "Authenticode file digest"
                },
            ),
            None => into.missed(
                file.path,
                "has an Authenticode digest that could not be read",
            ),
        }
    } else if !content.0.is_empty() {
        into.missed(
            file.path,
            "has a PKCS #7 signature with embedded content that was not read",
        );
    }
    if message.0.starts_with(&[0xa0]) {
        let mut certificates = Der(message.of(0xa0)?);
        while !certificates.0.is_empty() {
            let item = certificates.item()?;
            let is_read = item.tag == SEQUENCE
                && matches!(Certificate::read(item.whole, file.budget), Some(Ok(_)));
            // Reading a certificate is paid for there.
            file.budget.spend(8)?;
            if !is_read {
                into.missed(
                    file.path,
                    "has a PKCS #7 certificate that could not be read",
                );
            }
        }
    }
    if message.0.starts_with(&[0xa1]) {
        message.of(0xa1)?;
        into.missed(
            file.path,
            "has PKCS #7 revocation information that was not read",
        );
    }
    let mut signers = Der(message.of(SET)?);
    if !message.0.is_empty() || signers.0.is_empty() {
        return None;
    }
    while !digests.0.is_empty() {
        file.budget.spend(8)?;
        if digest(&identifier(&mut digests)?).is_none() {
            into.missed(
                file.path,
                "has a PKCS #7 digest algorithm that is not known",
            );
        }
    }
    while !signers.0.is_empty() {
        file.budget.spend(8)?;
        let signer = signers.sequence()?;
        if pkcs7_signer(into, file, signer, role, depth, remaining).is_none() {
            into.missed(file.path, "has a PKCS #7 signer that could not be read");
        }
    }
    Some(())
}

/// Windows uses a sequence directly. CMS can wrap it in an octet string.
fn authenticode(content: Der<'_>) -> Option<Algorithm> {
    let value = content.only(0xa0)?;
    let value = Der(value).only(OCTETS).unwrap_or(value);
    let mut indirect = one(value, SEQUENCE)?;
    let mut data = indirect.sequence()?;
    data.of(OID)?;
    if !data.0.is_empty() {
        data.item()?;
    }
    let info = indirect.sequence()?;
    if !data.0.is_empty() || !indirect.0.is_empty() {
        return None;
    }
    digest_info(info)
}

fn digest_info(mut info: Der<'_>) -> Option<Algorithm> {
    let algorithm = digest(&identifier(&mut info)?)?;
    let length = match algorithm.name {
        "MD5" => 16,
        "SHA-1" => 20,
        "SHA-224" => 28,
        "SHA-256" => 32,
        "SHA-384" => 48,
        "SHA-512" => 64,
        _ => return None,
    };
    (info.only(OCTETS)?.len() == length).then_some(algorithm)
}

fn identifier(der: &mut Der<'_>) -> Option<String> {
    oid(der.sequence()?.of(OID)?)
}

fn digest(id: &str) -> Option<Algorithm> {
    hash(match id {
        "1.3.14.3.2.26" => "SHA1",
        "2.16.840.1.101.3.4.2.4" => "SHA224",
        "2.16.840.1.101.3.4.2.1" => "SHA256",
        "2.16.840.1.101.3.4.2.2" => "SHA384",
        "2.16.840.1.101.3.4.2.3" => "SHA512",
        "1.2.840.113549.2.5" => "MD5",
        _ => return None,
    })
}

/// RFC 5652 §11.4, RFC 3161 Appendix A and the Microsoft
/// SPC_NESTED_SIGNATURE and szOID_RFC3161_counterSign attributes.
fn unsigned_attributes(
    into: &mut Cryptography,
    file: &File,
    mut attributes: Der<'_>,
    depth: u8,
    remaining: &mut u8,
) -> Option<()> {
    if attributes.0.is_empty() {
        return None;
    }
    let mut complete = true;
    while !attributes.0.is_empty() {
        file.budget.spend(32)?;
        let mut attribute = attributes.sequence()?;
        let id = attribute.of(OID)?;
        let mut values = Der(attribute.only(SET)?);
        if values.0.is_empty() {
            return None;
        }
        let role = match id {
            b"\x2a\x86\x48\x86\xf7\x0d\x01\x09\x06" => Role::Counter,
            b"\x2b\x06\x01\x04\x01\x82\x37\x02\x04\x01" => Role::Nested,
            b"\x2b\x06\x01\x04\x01\x82\x37\x03\x03\x01"
            | b"\x2a\x86\x48\x86\xf7\x0d\x01\x09\x10\x02\x0e" => Role::Timestamp,
            _ => {
                complete = false;
                continue;
            }
        };
        while !values.0.is_empty() {
            if depth >= 4 || *remaining == 0 {
                into.missed(file.path, "exceeds the PKCS #7 signature metadata limit");
                return Some(());
            }
            *remaining -= 1;
            let value = values.item()?;
            file.budget.spend(value.whole.len())?;
            let read = match role {
                Role::Counter => one(value.whole, SEQUENCE).and_then(|signer| {
                    pkcs7_signer(into, file, signer, role, depth + 1, remaining)
                }),
                _ => signed_data(into, file, value.whole, role, depth + 1, remaining),
            };
            if read.is_none() {
                into.missed(
                    file.path,
                    "has a PKCS #7 nested signature that could not be read",
                );
            }
        }
    }
    complete.then_some(())
}

fn timestamp(content: Der<'_>) -> Option<Algorithm> {
    // RFC 3161 §2.4.2 TSTInfo. The imprint is independent of the token signer.
    let bytes = Der(content.only(0xa0)?).only(OCTETS)?;
    let mut info = one(bytes, SEQUENCE)?;
    if info.of(INTEGER)? != [1] {
        return None;
    }
    info.of(OID)?;
    let imprint = info.sequence()?;
    info.of(INTEGER)?;
    info.of(0x18)?;
    digest_info(imprint)
}

fn pkcs7_signer(
    into: &mut Cryptography,
    file: &File,
    mut signer: Der<'_>,
    role: Role,
    depth: u8,
    remaining: &mut u8,
) -> Option<()> {
    signer.of(INTEGER)?;
    if !matches!(signer.item()?.tag, SEQUENCE | 0x80) {
        return None;
    }
    let hash = digest(&identifier(&mut signer)?);
    if signer.0.starts_with(&[0xa0]) {
        signer.of(0xa0)?;
    }
    let id = identifier(&mut signer)?;
    if signer.of(OCTETS)?.is_empty() {
        return None;
    }
    if signer.0.starts_with(&[0xa1]) {
        let attributes = Der(signer.of(0xa1)?);
        if unsigned_attributes(into, file, attributes, depth, remaining).is_none() {
            into.missed(
                file.path,
                "has PKCS #7 unsigned attributes that were not read",
            );
        }
    }
    if !signer.0.is_empty() {
        return None;
    }
    let algorithms = match id.as_str() {
        "1.2.840.113549.1.1.1" => named("RSASSA-PKCS1").into_iter().collect(),
        "1.2.840.10040.4.1" => named("DSA").into_iter().collect(),
        _ => signature(&id).ok()?,
    };
    for algorithm in algorithms.into_iter().chain(hash) {
        signed(
            into,
            file,
            algorithm,
            match role {
                Role::Main => "PKCS #7 signer",
                Role::Nested => "PKCS #7 nested signer",
                Role::Counter => "PKCS #7 countersigner",
                Role::Timestamp => "RFC 3161 timestamp signer",
            },
        );
    }
    hash.map(|_| ())
}

mod cbor;
use cbor::cose;

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, Read};

    #[test]
    fn a_signature_that_costs_too_much_is_not_called_unreadable() {
        let package = include_bytes!("../../../tests/corpus/built/extension.vsix");
        let mut package = zip::ZipArchive::new(Cursor::new(package)).unwrap();
        let mut bytes = Vec::new();
        let mut signature = package.by_name(".signature.p7s").unwrap();
        signature.read_to_end(&mut bytes).unwrap();

        let read = |work| {
            let budget = Budget::of(work);
            let file = File {
                path: "extension.vsix!/.signature.p7s",
                bytes: &bytes,
                budget: &budget,
            };
            let mut into = Cryptography::new([]);
            let result = super::read(&mut into, &file, Format::Pkcs7);
            let said: Vec<_> = into
                .unread
                .entries
                .into_keys()
                .map(|(text, _)| text)
                .collect();
            (result, said)
        };
        let enough = (0..100 * bytes.len()).find(|work| read(*work).0.is_ok());
        let enough = enough.expect("it can be read");
        assert!(read(enough).1.is_empty());
        for work in 0..enough {
            let (result, said) = read(work);
            assert_eq!(result, Err(SPENT), "{work}");
            let certificate = "has a PKCS #7 certificate that could not be read";
            assert!(
                !said.iter().any(|reason| reason.contains(certificate)),
                "{work}"
            );
        }
    }
}
