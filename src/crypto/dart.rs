//! Programs that Dart compiled, as in every Flutter app. All of Dart goes into
//! one library, whose names are gone but for a list of the source files that
//! something in it comes from. Dart leaves out what is never used, and its
//! packages have a file for each algorithm. So a file in that list is an
//! algorithm that is there, though not who uses it.

use super::{
    algorithms::{curve, named, tls, Algorithm},
    Cryptography, Evidence, File, Occurrence,
};
use crate::{contains, shortened, SPENT};
use std::collections::{BTreeMap, BTreeSet};

const OBFUSCATED: &str =
    "is a Dart program whose names were taken out, so which packages with cryptography are in it is not told";
const WHOLE: &str =
    "is a Dart program for testing, which has all of each library and not only what it uses";
const PACKAGE: &str = "package:";
/// No path of a source file is as long.
const MAX_PATH: usize = 256;
const MAX_NAMED: usize = 8;

/// Packages whose files are called by what is in them.
const BY_FILE: &[&str] = &[
    "crypto",
    "cryptography",
    "cryptography_plus",
    "encrypt",
    "hashlib",
    "pinenacl",
    "pointycastle",
    "webcrypto",
];

/// Packages for one thing.
const WHOLE_PACKAGES: &[(&str, &str)] = &[
    ("argon2", "Argon2"),
    ("bcrypt", "bcrypt"),
    ("dargon2", "Argon2"),
    ("dargon2_flutter", "Argon2"),
    ("dbcrypt", "bcrypt"),
    ("ed25519_edwards", "Ed25519"),
    ("fast_rsa", "RSA"),
    ("scrypt", "scrypt"),
    ("x25519", "X25519"),
];

/// What a file is for, by its name in any of [`BY_FILE`].
const FILES: &[(&str, &str)] = &[
    ("aes", "AES"),
    ("aes_cbc", "AES-CBC"),
    ("aes_ctr", "AES-CTR"),
    ("aes_fast", "AES"),
    ("aes_gcm", "AES-GCM"),
    ("aes_impl", "AES"),
    ("aescbc", "AES-CBC"),
    ("aesctr", "AES-CTR"),
    ("aesgcm", "AES-GCM"),
    ("argon2", "Argon2"),
    ("bcrypt", "bcrypt"),
    ("blake2b", "BLAKE2b"),
    ("blake2s", "BLAKE2s"),
    ("blake3", "BLAKE3"),
    ("chacha20", "ChaCha20"),
    ("chacha20poly1305", "ChaCha20-Poly1305"),
    ("chacha20_poly1305_aead_mac_algorithm", "ChaCha20-Poly1305"),
    ("chacha7539", "ChaCha20"),
    ("cmac", "CMAC"),
    ("desede_engine", "3DES"),
    ("ec_elgamal", "ElGamal"),
    ("ecdh", "ECDH"),
    ("ecdh_kdf", "ECDH"),
    ("ecdsa", "ECDSA"),
    ("ecdsa_signer", "ECDSA"),
    ("ed25519", "Ed25519"),
    ("hkdf", "HKDF"),
    ("hmac", "HMAC"),
    ("keccak256", "Keccak-256"),
    ("md2", "MD2"),
    ("md4", "MD4"),
    ("md5", "MD5"),
    ("oaep", "RSAES-OAEP"),
    ("pbkdf2", "PBKDF2"),
    ("pkcs1", "RSAES-PKCS1"),
    ("poly1305", "Poly1305"),
    ("pss_signer", "RSASSA-PSS"),
    ("rc2_engine", "RC2"),
    ("rc4_engine", "RC4"),
    ("ripemd160", "RIPEMD-160"),
    ("rsa", "RSA"),
    ("rsa_pss", "RSASSA-PSS"),
    ("rsa_signer", "RSASSA-PKCS1"),
    ("rsa_ssa_pkcs1v15", "RSASSA-PKCS1"),
    ("rsaoaep", "RSAES-OAEP"),
    ("rsapss", "RSASSA-PSS"),
    ("rsassapkcs1v15", "RSASSA-PKCS1"),
    ("salsa20", "Salsa20"),
    ("scrypt", "scrypt"),
    ("sha1", "SHA-1"),
    ("sha224", "SHA-224"),
    ("sha256", "SHA-256"),
    ("sha3", "SHA-3"),
    ("sha384", "SHA-384"),
    ("sha512", "SHA-512"),
    ("sm3", "SM3"),
    ("whirlpool", "Whirlpool"),
    ("x25519", "X25519"),
    ("xchacha20", "XChaCha20-Poly1305"),
];

/// How `pointycastle` uses a cipher, which it has apart from the ciphers.
const MODES: &[(&str, &str)] = &[
    ("cbc", "AES-CBC"),
    ("ccm", "AES-CCM"),
    ("cfb", "AES-CFB"),
    ("ctr", "AES-CTR"),
    ("ecb", "AES-ECB"),
    ("gcm", "AES-GCM"),
    ("gctr", "AES-CTR"),
    ("ofb", "AES-OFB"),
    ("sic", "AES-CTR"),
];

/// Part of the names of packages that have to do with cryptography.
const HINTS: &[&str] = &[
    "25519", "aes", "blake", "cipher", "crypt", "elliptic", "jose", "nacl", "pgp", "rsa", "secp",
    "sha256", "sha3", "sodium", "ssh",
];

/// Whether this offers what the one that runs Dart programs looks for.
pub(super) fn is_program<'a>(mut offers: impl Iterator<Item = &'a String>) -> bool {
    offers.any(|name| {
        let name = name.trim_start_matches('_');
        name.starts_with("kDart") && name.contains("Snapshot")
    })
}

/// The form of a program that isn't compiled to the end yet.
pub(super) fn is_unfinished(bytes: &[u8]) -> bool {
    bytes.starts_with(&[0x90, 0xab, 0xcd, 0xef])
}

pub(super) fn unfinished(into: &mut Cryptography, file: &File) -> Result<(), &'static str> {
    into.missed(file.path, WHOLE);
    packages(into, file, Evidence::LibraryName).ok_or(SPENT)
}

pub(super) fn read(into: &mut Cryptography, file: &File) -> Result<(), &'static str> {
    packages(into, file, Evidence::Linked).ok_or(SPENT)
}

fn packages(into: &mut Cryptography, file: &File, evidence: Evidence) -> Option<()> {
    let place = |symbol: &str| Occurrence {
        evidence,
        location: file.path.to_owned(),
        line: None,
        symbol: symbol.to_owned(),
        caller: None,
        source: None,
    };
    let files = files(file)?;
    // Notes for the compiler keep the name of their own file.
    if files.iter().all(|path| path.starts_with("package:meta/")) {
        into.missed(file.path, OBFUSCATED);
    }
    let mut found: BTreeMap<String, (Algorithm, &str)> = BTreeMap::new();
    let mut add = |algorithm: Algorithm, path| {
        found
            .entry(algorithm.full_name())
            .or_insert((algorithm, path));
    };
    let mut unknown = BTreeSet::new();
    let (mut modes, mut ciphers) = (Vec::new(), BTreeSet::new());
    for path in files {
        let of_package = path.strip_prefix(PACKAGE);
        let Some((package, inside)) = of_package.and_then(|path| path.split_once('/')) else {
            continue;
        };
        let (folder, name) = inside.rsplit_once('/').unwrap_or(("", inside));
        let name = name.strip_suffix(".dart").unwrap_or(name);
        if let Some((_, whole)) = WHOLE_PACKAGES.iter().find(|row| row.0 == package) {
            named(whole).into_iter().for_each(|it| add(it, path));
        } else if !BY_FILE.contains(&package) {
            if HINTS.iter().any(|hint| package.contains(hint)) {
                unknown.insert(package);
            }
        } else if folder == "ecc/curves" {
            let curves = named("EC").map(|it| it.with(curve(name)));
            curves.into_iter().for_each(|it| add(it, path));
        } else if folder == "block/modes" {
            modes.extend(
                MODES
                    .iter()
                    .find(|row| row.0 == name)
                    .map(|row| (row.1, path)),
            );
        } else {
            if folder == "block" {
                ciphers.insert(name.split('_').next().unwrap_or(name));
            }
            let name = ["impl_ffi.", "impl_interface."]
                .iter()
                .find_map(|start| name.strip_prefix(start))
                .unwrap_or(name);
            let known = FILES.iter().find(|row| row.0 == name);
            let known = known.and_then(|row| named(row.1));
            known.into_iter().for_each(|it| add(it, path));
        }
    }
    // A mode is for any cipher, so what it is used with is only clear if there
    // is one.
    if ciphers.iter().eq(["aes"].iter()) {
        for (mode, path) in modes {
            named(mode).into_iter().for_each(|it| add(it, path));
        }
    }
    for (algorithm, path) in found.into_values() {
        into.found(algorithm, None, place(path));
    }
    if evidence == Evidence::Linked && contains(file.bytes, b"SecureSocket_Handshake") {
        into.found(tls(), None, place("dart:io SecureSocket"));
    }
    if !unknown.is_empty() {
        let mut names: Vec<_> = unknown.iter().map(|name| shortened(name, 64)).collect();
        let more = names.len() > MAX_NAMED;
        names.truncate(MAX_NAMED);
        let (names, more) = (names.join(", "), if more { " and others" } else { "" });
        into.missed(
            file.path,
            format!("has Dart packages whose cryptography is not known: {names}{more}"),
        );
    }
    Some(())
}

/// The source files that are named, each once. The program's own can be of no
/// package.
fn files<'a>(file: &File<'a>) -> Option<BTreeSet<&'a str>> {
    let search = aho_corasick::AhoCorasick::new([PACKAGE, "file:///"]).ok()?;
    let mut all = BTreeSet::new();
    for start in search.find_iter(file.bytes).map(|found| found.start()) {
        let rest = &file.bytes[start..];
        let rest = &rest[..rest.len().min(MAX_PATH)];
        let is_path = |byte: &u8| byte.is_ascii_alphanumeric() || b":/._-+".contains(byte);
        let length = rest.iter().take_while(|byte| is_path(byte)).count();
        file.budget.spend(64 + length)?;
        let path = std::str::from_utf8(&rest[..length]).ok()?;
        // Another text can follow at once.
        if let Some(end) = path.find(".dart") {
            all.insert(&path[..end + ".dart".len()]);
        }
    }
    Some(all)
}
