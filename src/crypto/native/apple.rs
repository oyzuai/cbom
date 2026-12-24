//! What only programs for Apple's systems have: constants that name an algorithm
//! of the Security framework, code that an app store encrypted, and the signature
//! of whoever made the program.

use super::names::{By, Known, Meaning};
use crate::crypto::{
    algorithms::{hash, named},
    material, Cryptography, File,
};
use object::{
    macho::{LoadCommandType, LC_CODE_SIGNATURE},
    read::macho::{LoadCommandVariant, MachHeader, MachOFile},
};

pub(super) const ENCRYPTED: &str =
    "is encrypted by an app store, so only what it asks the system for is told";
pub(super) const CONNECTS: &str =
    "opens connections through the system, which chooses how they are secured";
/// Calls whose algorithm is one of Apple's constants.
const BY_CONSTANT: &[&str] = &[
    "SecKeyCopyKeyExchangeResult",
    "SecKeyCreateDecryptedData",
    "SecKeyCreateEncryptedData",
    "SecKeyCreateSignature",
    "SecKeyVerifySignature",
];

/// Whether a constant beside a call says what the call can't.
pub(super) fn is_told<'a>(call: &str, mut names: impl Iterator<Item = &'a String>) -> bool {
    BY_CONSTANT.contains(&call) && names.any(|name| name.starts_with("kSecKeyAlgorithm"))
}

/// `kSecKeyAlgorithmECDSASignatureMessageX962SHA256`
pub(super) fn constant(name: &str) -> Option<Meaning> {
    let of = |name: &str, what: Option<&'static str>| Some((named(name)?, what));
    let known: Vec<Option<Known>> = match name {
        "kSecAttrKeyTypeRSA" => vec![of("RSA", None)],
        "kSecAttrKeyTypeEC" | "kSecAttrKeyTypeECSECPrimeRandom" | "kSecAttrKeyTypeECDSA" => {
            vec![of("EC", None)]
        }
        // It has no other keys.
        "kSecAttrTokenIDSecureEnclave" => {
            vec![named("EC").map(|key| (key.with(Some("P-256")), Some("keygen")))]
        }
        _ => {
            let rest = name.strip_prefix("kSecKeyAlgorithm")?;
            const KINDS: &[(&str, &[&str])] = &[
                ("RSASignatureMessagePKCS1v15", &["RSASSA-PKCS1"]),
                ("RSASignatureDigestPKCS1v15", &["RSASSA-PKCS1"]),
                ("RSASignatureMessagePSS", &["RSASSA-PSS"]),
                ("RSASignatureDigestPSS", &["RSASSA-PSS"]),
                ("RSAEncryptionOAEP", &["RSAES-OAEP"]),
                ("RSAEncryptionPKCS1", &["RSAES-PKCS1"]),
                ("RSA", &["RSA"]),
                ("ECDSASignature", &["ECDSA"]),
                ("ECIESEncryption", &["ECDH"]),
                ("ECDHKeyExchange", &["ECDH"]),
            ];
            let (_, names) = KINDS.iter().find(|(start, _)| rest.starts_with(start))?;
            const HASHES: &[&str] = &["SHA1", "SHA224", "SHA256", "SHA384", "SHA512"];
            let digest = HASHES.iter().find(|name| rest.contains(**name));
            let mut all: Vec<_> = names.iter().map(|name| of(name, None)).collect();
            all.extend(digest.map(|name| Some((hash(name)?, None))));
            if rest.contains("AESGCM") {
                all.push(of("AES-GCM", None));
            }
            all
        }
    };
    Some(Meaning::Uses(known.into_iter().flatten().collect()))
}

/// The mode that a number stands for in a call of CommonCrypto.
pub(super) fn mode(by: By, number: i64) -> Option<&'static str> {
    Some(match (by, number) {
        // An option turns this on, and it is the other one without.
        (By::WithOptions(_), options) if options & 2 != 0 => "ecb",
        (By::WithOptions(_), _) => "cbc",
        (_, 1) => "ecb",
        (_, 2) => "cbc",
        (_, 3 | 10) => "cfb",
        (_, 4) => "ctr",
        (_, 7) => "ofb",
        (_, 8) => "xts",
        (_, 11) => "gcm",
        (_, 12) => "ccm",
        _ => return None,
    })
}

/// The version of TLS in one of the two ways that Apple counts them.
pub(super) fn version(number: i64) -> Option<&'static str> {
    super::names::version(match number {
        2 => 0x0300,
        4 => 0x0301,
        7 => 0x0302,
        8 => 0x0303,
        10 => 0x0304,
        other => other,
    })
}

/// The same for a program that another reader reads.
pub(in crate::crypto) fn encrypted(into: &mut Cryptography, file: &File) {
    if super::is_fat(file.bytes) {
        // What is wrong with it, its reader says.
        let _ = super::each_processor(file, |part| {
            encrypted(into, part);
            Ok(())
        });
    } else if object::File::parse(file.bytes).is_ok_and(|object| is_encrypted(&object)) {
        into.missed(file.path, ENCRYPTED);
    }
}

pub(super) fn is_encrypted(object: &object::File) -> bool {
    fn of<Mach: MachHeader>(file: &MachOFile<Mach>) -> bool {
        let endian = file.endian();
        let commands = file.macho_load_commands().into_iter().flatten().flatten();
        commands
            .filter_map(|command| command.variant().ok())
            .any(|command| match command {
                LoadCommandVariant::EncryptionInfo32(it) => it.cryptid.get(endian) != 0,
                LoadCommandVariant::EncryptionInfo64(it) => it.cryptid.get(endian) != 0,
                _ => false,
            })
    }
    match object {
        object::File::MachO32(file) => of(file),
        object::File::MachO64(file) => of(file),
        _ => false,
    }
}

/// What a command says is at the end of the file, behind all the rest.
fn kept_apart<'a>(object: &object::File<'a>, wanted: LoadCommandType) -> Option<&'a [u8]> {
    fn of<'a, Mach: MachHeader>(
        file: &MachOFile<'a, Mach>,
        wanted: LoadCommandType,
    ) -> Option<&'a [u8]> {
        let endian = file.endian();
        let mut commands = file.macho_load_commands().ok()?.flatten();
        let (start, size) = commands.find_map(|command| match command.variant().ok()? {
            LoadCommandVariant::LinkeditData(it) if it.cmd.get(endian) == wanted => {
                Some((it.dataoff.get(endian), it.datasize.get(endian)))
            }
            _ => None,
        })?;
        let part = || {
            let start = usize::try_from(start).ok()?;
            let end = start.checked_add(usize::try_from(size).ok()?)?;
            file.data().get(start..end)
        };
        // One that isn't there can't be understood either.
        Some(part().unwrap_or_default())
    }
    match object {
        object::File::MachO32(file) => of(file, wanted),
        object::File::MachO64(file) => of(file, wanted),
        _ => None,
    }
}

/// Who signed a program, and with what. One that is only sealed, as every program
/// for newer processors has to be, has nobody's name.
pub(in crate::crypto) fn signed(into: &mut Cryptography, file: &File) {
    if super::is_fat(file.bytes) {
        // What is wrong with it, its reader says.
        let _ = super::each_processor(file, |part| {
            signed(into, part);
            Ok(())
        });
        return;
    }
    let Ok(object) = object::File::parse(file.bytes) else {
        return;
    };
    let block = kept_apart(&object, LC_CODE_SIGNATURE);
    if block.is_some_and(|block| signature(into, file, block).is_none()) {
        into.missed(file.path, "has a signature that could not be read");
    }
}

/// The parts of a signature (Apple's `cs_blobs.h`), with the first byte of each
/// number first.
fn signature(into: &mut Cryptography, file: &File, block: &[u8]) -> Option<()> {
    let number = |bytes: &[u8], at: usize| {
        let four = bytes.get(at..at.checked_add(4)?)?;
        usize::try_from(u32::from_be_bytes(four.try_into().ok()?)).ok()
    };
    if number(block, 0)? != 0xfade_0cc0 {
        return None;
    }
    let mut digests = Vec::new();
    let mut message = None;
    // No program has more than a few.
    let count = number(block, 8)?;
    if !(1..=64).contains(&count) {
        return None;
    }
    for index in 0..count {
        let at = number(block, 16 + 8 * index)?;
        let size = number(block, at.checked_add(4)?)?;
        let part = block.get(at..at.checked_add(size)?)?;
        match number(part, 0)? {
            // What is signed: a digest of each page of the program.
            0xfade_0c02 => digests.push(match part.get(37)? {
                1 => "SHA-1",
                2 | 3 => "SHA-256",
                4 => "SHA-384",
                5 => "SHA-512",
                _ => return None,
            }),
            0xfade_0b01 => message = part.get(8..).filter(|message| !message.is_empty()),
            _ => {}
        }
    }
    let Some(message) = message else {
        return Some(());
    };
    file.budget.spend(message.len())?;
    if !material::message(into, file, message) {
        return None;
    }
    for digest in digests {
        material::used(into, file, digest, "code signature");
    }
    Some(())
}

/// The classes and functions that open a web address.
pub(super) fn connects(name: &str) -> bool {
    matches!(
        name,
        "OBJC_CLASS_$_NSURLSession"
            | "OBJC_CLASS_$_NSURLConnection"
            | "CFReadStreamCreateForHTTPRequest"
    )
}

/// Libraries that are a part of the system, and not of any program. Those that
/// offer cryptography are known by the names of their functions.
pub(super) fn is_of_system(path: &str) -> bool {
    ["/System/", "/usr/lib/"].iter().any(|start| path.starts_with(start))
        // A copy of Swift's own ones, for older systems.
        || path.starts_with("@rpath/libswift")
}

/// What stands for TLS without saying which version.
pub(super) fn is_tls(name: &str) -> bool {
    matches!(
        name,
        "nw_tls_create_options" | "nw_tls_copy_sec_protocol_options"
    )
}

#[cfg(test)]
mod tests {
    use super::{constant, version, Meaning};

    #[test]
    fn a_constant_says_what_it_stands_for() {
        for (name, expected) in [
            (
                "kSecKeyAlgorithmECDSASignatureMessageX962SHA256",
                &["ECDSA", "SHA-256"][..],
            ),
            (
                "kSecKeyAlgorithmRSASignatureDigestPSSSHA512",
                &["RSASSA-PSS", "SHA-512"],
            ),
            (
                "kSecKeyAlgorithmECIESEncryptionCofactorVariableIVX963SHA384AESGCM",
                &["ECDH", "SHA-384", "AES-GCM"],
            ),
            ("kSecKeyAlgorithmRSAEncryptionRaw", &["RSA"]),
            ("kSecAttrTokenIDSecureEnclave", &["EC-P-256"]),
        ] {
            let Some(Meaning::Uses(all)) = constant(name) else {
                panic!("{name}");
            };
            let all: Vec<_> = all.iter().map(|(one, _)| one.full_name()).collect();
            assert_eq!(all, expected, "{name}");
        }
        assert_eq!(constant("kSecAttrAccount"), None);
        assert_eq!(version(8), version(0x0303));
    }
}
