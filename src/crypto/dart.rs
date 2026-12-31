//! Programs that Dart compiled, as in every Flutter app. All of Dart goes into
//! one library, whose names are gone but for a list of the source files that
//! something in it comes from. Dart leaves out what is never used, and its
//! packages have a file for each algorithm. So a file in that list is an
//! algorithm that is there, though not who uses it.

use super::{
    algorithms::{curve, named, tls, Algorithm},
    checks::MAYBE,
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
/// Every program has a file of this library, unless the names were taken out.
const CORE: [&[u8]; 2] = [b"dart:core/", b"dart:core-patch/"];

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

pub(super) fn is_crypto_package(package: &str) -> bool {
    BY_FILE.contains(&package) || WHOLE_PACKAGES.iter().any(|(name, _)| *name == package)
}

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
    ("chacha20_poly1305_aead_mac_algorithm", "ChaCha20-Poly1305"),
    ("chacha20poly1305", "ChaCha20-Poly1305"),
    ("chacha7539", "ChaCha20"),
    ("cmac", "CMAC"),
    ("desede_engine", "3DES"),
    ("ec_elgamal", "ElGamal"),
    ("ec_key_generator", "EC"),
    ("ecdh", "ECDH"),
    ("ecdh_kdf", "ECDH"),
    ("ecdsa", "ECDSA"),
    ("ecdsa_signer", "ECDSA"),
    ("ed25519", "Ed25519"),
    ("fernet", "AES-CBC"),
    ("hkdf", "HKDF"),
    ("hmac", "HMAC"),
    ("hotp", "HMAC"),
    ("keccak256", "Keccak-256"),
    ("md2", "MD2"),
    ("md4", "MD4"),
    ("md5", "MD5"),
    ("oaep", "RSAES-OAEP"),
    ("pbkdf2", "PBKDF2"),
    ("pkcs1", "RSAES-PKCS1"),
    ("pkcs5s1_parameter_generator", "PBKDF1"),
    ("poly1305", "Poly1305"),
    ("pss_signer", "RSASSA-PSS"),
    ("public", "X25519"),
    ("rc2_engine", "RC2"),
    ("rc4_engine", "RC4"),
    ("ripemd160", "RIPEMD-160"),
    ("rsa", "RSA"),
    ("rsa_key_generator", "RSA"),
    ("rsa_pss", "RSASSA-PSS"),
    ("rsa_signer", "RSASSA-PKCS1"),
    ("rsa_ssa_pkcs1v15", "RSASSA-PKCS1"),
    ("rsaoaep", "RSAES-OAEP"),
    ("rsapss", "RSASSA-PSS"),
    ("rsassapkcs1v15", "RSASSA-PKCS1"),
    ("salsa20", "Salsa20"),
    ("scrypt", "scrypt"),
    ("secret", "XSalsa20-Poly1305"),
    ("sha1", "SHA-1"),
    ("sha224", "SHA-224"),
    ("sha256", "SHA-256"),
    ("sha3", "SHA-3"),
    ("sha384", "SHA-384"),
    ("sha3_224", "SHA3-224"),
    ("sha3_256", "SHA3-256"),
    ("sha3_384", "SHA3-384"),
    ("sha3_512", "SHA3-512"),
    ("sha512", "SHA-512"),
    ("shake128", "SHAKE128"),
    ("shake256", "SHAKE256"),
    ("sm3", "SM3"),
    ("totp", "HMAC"),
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
    ("eax", "AES-EAX"),
    ("ecb", "AES-ECB"),
    ("gcm", "AES-GCM"),
    ("gctr", "AES-CTR"),
    ("ofb", "AES-OFB"),
    ("sic", "AES-CTR"),
];

/// What a file is called behind the name of its algorithm, for one of several
/// ways to do the same.
const WAYS: &[&str] = &[
    "_32bit",
    "_64bit",
    "_impl",
    "_impl_browser",
    "_impl_default",
    "_impl_js",
    "_native_int_impl",
    "_register64_impl",
];

/// Folders and files of these packages without an algorithm of their own. Those
/// of the files that offer one are there besides them.
const HELPING_PLACES: &[&str] = &[
    "adapters",
    "api",
    "asn1",
    "padded_block_cipher",
    "paddings",
    "src/_internal",
    "src/algorithms/keccak",
    "src/algorithms/random",
    "src/algorithms/sha2",
    "src/algorithms/shake",
    "src/algorithms/xxh3",
    "src/algorithms/xxh32",
    "src/algorithms/xxh64",
    "src/api",
    "src/boringssl",
    "src/core",
    "src/cryptography",
    "src/encoding",
    "src/helpers",
    "src/impl",
    "src/platform_check",
    "src/registry",
    "src/testing",
    "src/third_party",
];

/// Files of the same kind that are told by their name in any folder.
const HELPING: &[&str] = &[
    "_helpers",
    "_javascript_bindings",
    "aes_common",
    "aes_impl_constants",
    "alder32",
    "algorithm",
    "api",
    "asn1",
    "auto_seed_block_ctr_random",
    "block_ctr_random",
    "browser",
    "browser_cryptography",
    "browser_cryptography_when_not_browser",
    "browser_ec_key_pair",
    "browser_secret_key",
    "codecs",
    "common",
    "crc16",
    "crc32",
    "crc64",
    "crypto",
    "crypto_subtle",
    "cryptography",
    "ct",
    "dart",
    "dart_cipher",
    "dart_hash_algorithm",
    "dart_key_exchange_algorithm",
    "dart_mac_algorithm",
    "dart_signature_algorithm",
    "des_base",
    "digest",
    "digest_sink",
    "digests",
    "ec_common",
    "ec_standard_curve_constructor",
    "ecc_base",
    "ecc_fp",
    "encoding",
    "encrypt",
    "encrypt_io",
    "encrypted",
    "encrypter",
    "export",
    "hash",
    "hash_sink",
    "hashlib",
    "hashlib_base",
    "helpers",
    "impl",
    "impl_ffi",
    "impl_interface",
    "impl_js",
    "impl_stub",
    "jsonwebkey",
    "key_derivation",
    "message_authentication",
    "pointycastle",
    "poly1305_sink",
    "random",
    "registration",
    "rsa_common",
    "secure_random",
    "security",
    "sha512_fastsinks",
    "sha512_slowsinks",
    "signer",
    "srp6_standard_groups",
    "srp6_util",
    "ufixnum",
    "utils",
    "uuid",
    "webcrypto",
    "webcrypto_plugin",
    "xof_utils",
    "xxh128",
    "xxh3",
    "xxh32",
    "xxh64",
];

/// Part of the names of packages that have to do with cryptography.
const HINTS: &[&str] = &[
    "25519",
    "aes",
    "bip3",
    "blake",
    "blockchain",
    "cipher",
    "crypt",
    "ecdsa",
    "elliptic",
    "hashlib",
    "hmac",
    "jose",
    "jsonwebtoken",
    "jwt",
    "md5",
    "nacl",
    "pbkdf",
    "pgp",
    "pkcs",
    "rsa",
    "secp",
    "sha256",
    "sha3",
    "sodium",
    "ssh",
    "x509",
];

/// The same where it is a whole word: `otp_auth`, but not `footprint`.
const WORDS: &[&str] = &[
    "ecc", "hash", "hashes", "hashing", "hotp", "kdf", "otp", "totp",
];

fn sounds_like_cryptography(package: &str) -> bool {
    HINTS.iter().any(|hint| package.contains(hint))
        || package.split('_').any(|word| WORDS.contains(&word))
}

/// What a file of the packages in [`BY_FILE`] is for.
enum Holds {
    Algorithm(Algorithm),
    /// How a cipher is used.
    Mode(&'static str),
    Nothing,
    Unknown,
}

fn holds(folder: &str, name: &str) -> Holds {
    if folder == "ecc/curves" {
        let algorithm = named("EC").map(|it| it.with(curve(name)));
        return algorithm.map_or(Holds::Unknown, Holds::Algorithm);
    }
    if matches!(folder, "block/modes" | "stream") {
        if let Some((_, mode)) = MODES.iter().find(|row| row.0 == name) {
            return Holds::Mode(mode);
        }
    }
    let path = format!("{folder}/{name}");
    let is_helping = HELPING_PLACES.iter().any(|known| {
        let rest = path.strip_prefix(known);
        rest.is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
    });
    if is_helping {
        return Holds::Nothing;
    }
    // `impl_ffi.aesgcm`
    let name = match name.split_once('.') {
        // Any of the hashes, by what it is asked for.
        Some((_, "digest")) => return Holds::Unknown,
        Some(("impl_ffi" | "impl_interface" | "impl_js" | "impl_stub" | "webcrypto", name)) => name,
        _ => name,
    };
    let known = |name: &str| FILES.iter().find(|row| row.0 == name);
    let way = || WAYS.iter().find_map(|way| known(name.strip_suffix(way)?));
    match known(name).or_else(way).and_then(|row| named(row.1)) {
        Some(algorithm) => Holds::Algorithm(algorithm),
        None if HELPING.contains(&name) => Holds::Nothing,
        None => Holds::Unknown,
    }
}

/// Some of these names, for a reason.
fn some(names: &BTreeSet<&str>) -> String {
    let named: Vec<_> = names
        .iter()
        .take(MAX_NAMED)
        .map(|name| shortened(name, 64))
        .collect();
    let more = if names.len() > MAX_NAMED {
        " and others"
    } else {
        ""
    };
    format!("{}{more}", named.join(", "))
}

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
    packages(into, file, &[file.bytes], Evidence::LibraryName).ok_or(SPENT)
}

/// `loaded` are the parts of the file that are there when the program runs.
pub(super) fn read(
    into: &mut Cryptography,
    file: &File,
    loaded: &[&[u8]],
    incomplete: bool,
) -> Result<(), &'static str> {
    // Many parts can be the same bytes.
    let length = loaded.iter().map(|part| part.len()).sum();
    file.budget.spend(length).ok_or(SPENT)?;
    if !incomplete
        && !loaded
            .iter()
            .any(|part| CORE.iter().any(|core| contains(part, core)))
    {
        into.missed(file.path, OBFUSCATED);
    }
    packages(into, file, loaded, Evidence::Linked).ok_or(SPENT)
}

fn packages(
    into: &mut Cryptography,
    file: &File,
    parts: &[&[u8]],
    evidence: Evidence,
) -> Option<()> {
    let place = |symbol: &str| Occurrence {
        evidence,
        location: file.path.to_owned(),
        line: None,
        symbol: symbol.to_owned(),
        caller: None,
        source: None,
    };
    let files = files(file, parts)?;
    let mut found: BTreeMap<String, (Algorithm, &str)> = BTreeMap::new();
    let mut add = |algorithm: Algorithm, path| {
        found
            .entry(algorithm.full_name())
            .or_insert((algorithm, path));
    };
    let (mut unknown, mut unknown_files) = (BTreeSet::new(), BTreeSet::new());
    let (mut modes, mut ciphers) = (Vec::new(), BTreeSet::new());
    for path in files {
        let of_package = path.strip_prefix(PACKAGE);
        let Some((package, inside)) = of_package.and_then(|path| path.split_once('/')) else {
            continue;
        };
        if let Some((_, whole)) = WHOLE_PACKAGES.iter().find(|row| row.0 == package) {
            named(whole).into_iter().for_each(|it| add(it, path));
            continue;
        }
        if !BY_FILE.contains(&package) {
            if sounds_like_cryptography(package) {
                unknown.insert(package);
            }
            continue;
        }
        let (folder, name) = inside.rsplit_once('/').unwrap_or(("", inside));
        let name = name.strip_suffix(".dart").unwrap_or(name);
        if package == "pointycastle"
            && folder == "random"
            && matches!(name, "block_ctr_random" | "auto_seed_block_ctr_random")
        {
            named("DRBG").into_iter().for_each(|it| add(it, path));
            modes.push(("AES-CTR", path));
            continue;
        }
        let item = holds(folder, name);
        // PointyCastle's desede_engine imports this helper. Unknown block
        // files still preclude a unique match, even with a familiar prefix.
        if folder == "block" && !(package == "pointycastle" && name == "des_base") {
            ciphers.insert(match &item {
                Holds::Algorithm(algorithm) => algorithm.family,
                _ => None,
            });
        }
        match item {
            Holds::Algorithm(algorithm) => add(algorithm, path),
            Holds::Mode(mode) => modes.push((mode, path)),
            Holds::Nothing => {}
            Holds::Unknown => {
                unknown_files.insert(&path[PACKAGE.len()..]);
            }
        }
    }
    // A mode is for any cipher, so what it is used with is only clear if there
    // is one.
    let triple_des = match modes.first() {
        Some((mode, path))
            if ciphers.iter().copied().eq([Some("3DES")])
                && modes.iter().all(|(other, _)| mode == other) =>
        {
            let mode = named(mode).and_then(|it| it.mode);
            mode.filter(|mode| matches!(*mode, "cbc" | "cfb" | "ctr" | "ecb" | "ofb"))
                .and_then(|mode| named("3DES").map(|it| (it.in_mode(mode), *path)))
        }
        _ => None,
    };
    if ciphers.iter().copied().eq([Some("AES")]) {
        for (mode, path) in modes {
            named(mode).into_iter().for_each(|it| add(it, path));
        }
    } else if let Some((cipher, path)) = triple_des {
        add(cipher, path);
    } else if !modes.is_empty() {
        let modes = modes
            .iter()
            .filter_map(|(mode, _)| mode.strip_prefix("AES-"));
        let modes = some(&modes.collect());
        into.missed(
            file.path,
            format!("uses {modes} with a cipher that is not told"),
        );
    }
    for (algorithm, path) in found.into_values() {
        into.found(algorithm, None, place(path));
    }
    let connects = |part: &&[u8]| contains(part, b"SecureSocket_Handshake");
    if evidence == Evidence::Linked && parts.iter().any(connects) {
        into.found(tls(), None, place("dart:io SecureSocket"));
        // `badCertificateCallback` has no name left.
        into.missed(file.path, MAYBE);
    }
    for (what, names) in [("packages", unknown), ("files", unknown_files)] {
        if !names.is_empty() {
            let names = some(&names);
            into.missed(
                file.path,
                format!("has Dart {what} whose cryptography is not known: {names}"),
            );
        }
    }
    Some(())
}

/// The source files that are named, each once. The program's own can be of no
/// package.
fn files<'a>(file: &File, parts: &[&'a [u8]]) -> Option<BTreeSet<&'a str>> {
    let search = aho_corasick::AhoCorasick::new([PACKAGE]).ok()?;
    let mut all = BTreeSet::new();
    for part in parts {
        file.budget.spend(part.len())?;
        for start in search.find_iter(part).map(|found| found.start()) {
            let rest = &part[start..];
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
    }
    Some(all)
}
