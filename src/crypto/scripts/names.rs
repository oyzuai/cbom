//! What the names mean that scripts ask for algorithms by.

use super::code::HOLE;
use crate::crypto::algorithms::{curve, hash, hmac, named, size, Algorithm};

/// The algorithms a name stands for. None at all for one that is known and is no
/// cryptography, and `None` for one that isn't known.
pub(super) type Meaning = Option<Vec<Algorithm>>;

/// Checksums and the like, that the same functions offer.
const PLAIN: &[&str] = &[
    "adler32", "crc32", "crc32b", "crc32c", "fnv132", "fnv1a32", "fnv164", "fnv1a64", "joaat",
    "murmur3a", "murmur3c", "murmur3f", "xxh32", "xxh64", "xxh3", "xxh128",
];

/// Constants have more in front than the name: `OPENSSL_ALGO_SHA256`.
fn last(name: &str) -> &str {
    const BEFORE: &[&str] = &[
        "OPENSSL_ALGO_",
        "OPENSSL_CIPHER_",
        "OPENSSL_KEYTYPE_",
        "MHASH_",
        "MCRYPT_",
        "PASSWORD_",
        "SODIUM_CRYPTO_PWHASH_ALG_",
        "EVP_",
        "ALGORITHM_",
        "ALGO_",
    ];
    let name = name.rsplit([':', '\\']).next().unwrap_or(name);
    // `openssl.digest.sha256` and `resty.hmac.ALGOS.SHA256`
    let name = match name.rsplit_once('.') {
        Some((_, last)) if !last.starts_with(|c: char| c.is_ascii_digit()) => last,
        _ => name,
    };
    let start = BEFORE.iter().find_map(|start| name.strip_prefix(start));
    start.unwrap_or(name)
}

pub(super) fn digest(name: &str) -> Meaning {
    if name.contains(HOLE) {
        return None;
    }
    let small = last(name).to_ascii_lowercase();
    // What says that there is none.
    if PLAIN.contains(&&*small) || matches!(&*small, "none" | "null") {
        return Some(Vec::new());
    }
    let name = small.strip_prefix("rsa-").unwrap_or(&small);
    let name = name.strip_prefix("id-").unwrap_or(name);
    let name = name.strip_suffix("withrsaencryption").unwrap_or(name);
    let known = match name {
        "whirlpool" => named("Whirlpool"),
        "rmd160" | "ripemd" => named("RIPEMD-160"),
        "keccak256" => named("Keccak-256"),
        "dss1" => named("SHA-1"),
        // `Digest::SHA->new(256)`
        "1" | "224" | "256" | "384" | "512" | "512224" | "512256" => hash(&format!("sha{name}")),
        "blake2b_512" | "blake2b512" => named("BLAKE2b"),
        name => hash(name),
    };
    known.map(|hash| vec![hash])
}

pub(super) fn mac(name: &str) -> Meaning {
    let known = digest(name)?;
    let Some(hash) = known.first() else {
        return Some(known);
    };
    Some(vec![hmac(hash.name).or_else(|| named("HMAC"))?])
}

/// A cipher by the names OpenSSL has for it, with what isn't known left out:
/// `aes-?-gcm`.
pub(super) fn cipher(name: &str) -> Meaning {
    let small = last(name).to_ascii_lowercase().replace('_', "-");
    if small == "none" {
        return Some(Vec::new());
    }
    let name = small.strip_prefix("id-").unwrap_or(&small);
    let name = name.strip_prefix("id-").unwrap_or(name);
    // In the order that the longer of two comes first. Without a mode OpenSSL
    // takes CBC, except where it says something else.
    const FAMILIES: &[(&str, &str, &str)] = &[
        ("chacha20-poly1305", "ChaCha20-Poly1305", ""),
        ("chacha20", "ChaCha20", ""),
        ("des-ede3", "3DES", "ecb"),
        ("des-ede", "3DES", "ecb"),
        ("desx", "DES", "cbc"),
        ("des3", "3DES", "cbc"),
        ("3des", "3DES", "cbc"),
        ("tripledes", "3DES", "cbc"),
        ("des", "DES", "cbc"),
        ("aes", "AES", "cbc"),
        ("rijndael-128", "AES", "cbc"),
        ("aria", "ARIA", "cbc"),
        ("camellia", "Camellia", "cbc"),
        ("blowfish", "Blowfish", "cbc"),
        ("bf", "Blowfish", "cbc"),
        ("cast5", "CAST5", "cbc"),
        ("cast-128", "CAST5", "cbc"),
        ("cast", "CAST5", "cbc"),
        ("idea", "IDEA", "cbc"),
        ("rc2", "RC2", "cbc"),
        ("rc4", "RC4", ""),
        ("arcfour", "RC4", ""),
        ("seed", "SEED", "cbc"),
        ("serpent", "Serpent", "cbc"),
        ("sm4", "SM4", "cbc"),
        ("twofish", "Twofish", "cbc"),
    ];
    let (rest, family, usual) = FAMILIES
        .iter()
        .find_map(|(start, family, mode)| Some((name.strip_prefix(start)?, *family, *mode)))?;
    let algorithm = named(family)?;
    let is_number = |part: &&str| part.bytes().all(|b| b.is_ascii_digit()) || part.contains(HOLE);
    let mut parts = rest.split('-').filter(|part| !part.is_empty()).peekable();
    // `des-ede3-cbc` says its size by its name.
    let given = parts.next_if(is_number);
    let bits = given.and_then(|bits| bits.parse().ok());
    let bits = bits.filter(|bits| *bits <= 256).and_then(size);
    // RC4 has some that nothing else has.
    let is_odd = bits.is_none() && family != "RC4";
    if is_odd && given.is_some_and(|bits| !bits.contains(HOLE)) {
        return None;
    }
    if usual.is_empty() {
        let algorithm = algorithm.with(bits.filter(|_| family == "RC4"));
        return match parts.next() {
            None => Some(vec![algorithm]),
            Some("hmac") => Some(vec![algorithm, hmac(parts.next()?)?]),
            _ => None,
        };
    }
    let mode = parts.next().unwrap_or(usual);
    let algorithm = match mode {
        "cbc" | "ecb" | "ctr" | "gcm" | "ccm" | "ofb" | "cfb" => algorithm.in_mode(mode),
        "cfb1" | "cfb8" | "cfb64" | "cfb128" => algorithm.in_mode("cfb"),
        "ofb8" | "ofb128" | "nofb" => algorithm.in_mode("ofb"),
        "ncfb" => algorithm.in_mode("cfb"),
        "ocb" | "xts" | "siv" if family == "AES" => {
            named(&format!("AES-{}", mode.to_ascii_uppercase()))?
        }
        "wrap" | "wrap-pad" if family == "AES" => named("AES-KW")?,
        // `aes-128-?`
        mode if mode.contains(HOLE) => algorithm,
        _ => return None,
    };
    let mut all = vec![algorithm.with(bits)];
    match parts.next() {
        None => {}
        // `aes-256-cbc-hmac-sha1`
        Some("hmac") => all.push(hmac(parts.next()?)?),
        // `aes-256-gcm-siv`, `aes-128-wrap-pad`
        Some("siv") if mode == "gcm" => all = vec![named("AES-GCM-SIV")?.with(bits)],
        Some("pad") => {}
        _ => return None,
    }
    Some(all)
}

/// The names of JSON Web Tokens for what signs or encrypts them.
pub(super) fn token(name: &str) -> Meaning {
    let name = last(name);
    let upper = name.to_ascii_uppercase();
    let one = |name: &str| named(name).map(|algorithm| vec![algorithm]);
    let bits = |start: &str| -> Option<&str> {
        let bits = upper.strip_prefix(start)?;
        matches!(bits, "256" | "384" | "512").then_some(bits)
    };
    if let Some(bits) = bits("HS") {
        return hmac(&format!("SHA{bits}")).map(|mac| vec![mac]);
    }
    for (start, signature) in [("RS", "RSASSA-PKCS1"), ("PS", "RSASSA-PSS")] {
        if let Some(bits) = bits(start) {
            return Some(vec![
                named(signature)?.for_signature(),
                hash(&format!("SHA{bits}"))?.for_signature(),
            ]);
        }
    }
    if let Some(bits) = bits("ES") {
        let on = if bits == "512" {
            "P-521"
        } else {
            &format!("P-{bits}")
        };
        return Some(vec![
            named("ECDSA")?.with(curve(on)).for_signature(),
            hash(&format!("SHA{bits}"))?.for_signature(),
        ]);
    }
    let sized = |name: &str, bits: i32| Some(vec![named(name)?.with(size(bits))]);
    match &*upper {
        "ES256K" => Some(vec![
            named("ECDSA-secp256k1")?.for_signature(),
            named("SHA-256")?.for_signature(),
        ]),
        "EDDSA" => one("EdDSA"),
        "ED25519" => one("Ed25519"),
        "NONE" => Some(Vec::new()),
        "DIR" => Some(Vec::new()),
        "RSA1_5" | "RSA15" => one("RSAES-PKCS1"),
        "RSA-OAEP" | "RSA-OAEP-256" | "RSAOAEP" | "RSAOAEP256" => one("RSAES-OAEP"),
        "A128GCM" | "A128GCMKW" => sized("AES-GCM", 128),
        "A192GCM" | "A192GCMKW" => sized("AES-GCM", 192),
        "A256GCM" | "A256GCMKW" => sized("AES-GCM", 256),
        "A128KW" => sized("AES-KW", 128),
        "A192KW" => sized("AES-KW", 192),
        "A256KW" => sized("AES-KW", 256),
        "A128CBC-HS256" | "A128CBCHS256" => with_mac(128, "SHA256"),
        "A192CBC-HS384" | "A192CBCHS384" => with_mac(192, "SHA384"),
        "A256CBC-HS512" | "A256CBCHS512" => with_mac(256, "SHA512"),
        name if name.starts_with("ECDH-ES") || name.starts_with("ECDHES") => one("ECDH"),
        name if name.starts_with("PBES2-HS") || name.starts_with("PBES2HS") => one("PBES2"),
        _ => None,
    }
}

fn with_mac(bits: i32, digest: &str) -> Meaning {
    Some(vec![named("AES-CBC")?.with(size(bits)), hmac(digest)?])
}

/// The passwords of PHP.
pub(super) fn password(name: &str) -> Meaning {
    let small = last(name).to_ascii_lowercase();
    let known = match &*small {
        "bcrypt" | "2y" | "1" => "bcrypt",
        name if name.starts_with("argon2") => "Argon2",
        _ => return None,
    };
    Some(vec![named(known)?])
}

/// The kind of a key: `RSA`, `ED25519`.
pub(super) fn key(name: &str) -> Meaning {
    let upper = last(name).to_ascii_uppercase();
    if upper.starts_with("SLH-DSA-") {
        return Some(vec![crate::crypto::algorithms::newer_name(&upper)?]);
    }
    let known = match &*upper {
        "RSA" => "RSA",
        "RSA-PSS" | "RSASSA-PSS" => "RSASSA-PSS",
        "DSA" => "DSA",
        "DH" | "DHX" => "DH",
        "EC" => "EC",
        "ED25519" => "Ed25519",
        "ED448" => "Ed448",
        "X25519" => "X25519",
        "X448" => "X448",
        "ML-KEM-512" => "ML-KEM-512",
        "ML-KEM-768" => "ML-KEM-768",
        "ML-KEM-1024" => "ML-KEM-1024",
        "ML-DSA-44" => "ML-DSA-44",
        "ML-DSA-65" => "ML-DSA-65",
        "ML-DSA-87" => "ML-DSA-87",
        _ => return None,
    };
    Some(vec![named(known)?])
}

/// A key on this curve, or one of the kinds that are named like curves.
pub(super) fn on_curve(name: &str) -> Meaning {
    let name = name.rsplit([':', '.', '\\']).next().unwrap_or(name);
    if let Some(known) = key(name).filter(|known| known[0].name != "EC") {
        return Some(known);
    }
    match &*name.to_ascii_lowercase() {
        "curve25519" => return named("X25519").map(|one| vec![one]),
        "curve448" => return named("X448").map(|one| vec![one]),
        _ => {}
    }
    let on = curve(name)?;
    Some(vec![named("EC")?.with(Some(on))])
}

/// What pads the text for a key of RSA, as a constant or a text.
pub(super) fn padding(name: &str) -> Meaning {
    let small = name.to_ascii_lowercase();
    let known = if small.contains("oaep") || small == "4" {
        "RSAES-OAEP"
    } else if small.contains("pss") {
        "RSASSA-PSS"
    } else if small.contains("signature_pkcs1") {
        "RSASSA-PKCS1"
    } else if small.contains("pkcs1") || small == "1" || small == "v1.5" {
        "RSAES-PKCS1"
    } else if small.contains("no_padding") || small.contains("none") || small == "3" {
        "RSA"
    } else {
        return None;
    };
    Some(vec![named(known)?])
}

/// The bare name of a cipher, to which a mode belongs that is told elsewhere.
pub(super) fn bare_cipher(name: &str) -> Meaning {
    let name = last(name).replace("Cipher::", "");
    let small = name.to_ascii_lowercase();
    let small = small.replace(['-', '_'], "");
    let known = match &*small {
        "aes" | "rijndael" | "rijndael128" => "AES",
        "aes128" => return Some(vec![named("AES")?.with(size(128))]),
        "aes192" => return Some(vec![named("AES")?.with(size(192))]),
        "aes256" => return Some(vec![named("AES")?.with(size(256))]),
        "des" => "DES",
        "tripledes" | "desede3" | "desede" | "des3" | "3des" | "desede3ks" => "3DES",
        "blowfish" | "bf" => "Blowfish",
        "twofish" => "Twofish",
        "serpent" => "Serpent",
        "camellia" => "Camellia",
        "cast5" | "cast128" => "CAST5",
        "idea" => "IDEA",
        "rc2" => "RC2",
        "rc4" | "arcfour" => "RC4",
        "seed" => "SEED",
        "sm4" => "SM4",
        "chacha20" => "ChaCha20",
        "salsa20" => "Salsa20",
        _ => return None,
    };
    Some(vec![named(known)?])
}

/// A mode by its short name, as [`Algorithm::in_mode`] takes it.
pub(super) fn mode(name: &str) -> Option<&'static str> {
    let small = last(name).to_ascii_lowercase();
    let small = small.strip_prefix("mode_").unwrap_or(&small);
    Some(match small {
        "cbc" | "cbc3" => "cbc",
        "ecb" => "ecb",
        "ctr" => "ctr",
        "gcm" => "gcm",
        "ccm" => "ccm",
        "cfb" | "cfb8" | "ncfb" => "cfb",
        "ofb" | "ofb8" | "nofb" => "ofb",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(meaning: Meaning) -> Option<Vec<String>> {
        Some(meaning?.into_iter().map(Algorithm::full_name).collect())
    }

    #[test]
    fn ciphers_are_told_from_their_names() {
        for (name, expected) in [
            ("AES-256-GCM", &["AES-GCM-256"][..]),
            ("aes-128", &["AES-CBC-128"]),
            ("aes-\0-gcm", &["AES-GCM"]),
            ("aes-256-\0", &["AES-256"]),
            ("id-aes256-GCM", &["AES-GCM-256"]),
            ("aes256", &["AES-CBC-256"]),
            ("OPENSSL_CIPHER_AES_128_CBC", &["AES-CBC-128"]),
            ("des-ede3-cbc", &["3DES-CBC"]),
            ("des-ede3", &["3DES-ECB"]),
            ("bf-cbc", &["Blowfish-CBC"]),
            ("rc4-40", &["RC4"]),
            ("aes-256-cbc-hmac-sha256", &["AES-CBC-256", "HMAC-SHA-256"]),
            ("chacha20-poly1305", &["ChaCha20-Poly1305"]),
        ] {
            let found = names(cipher(name)).unwrap_or_default();
            assert_eq!(found, expected, "{name}");
        }
        for name in ["", "rot13", "aes-512-cbc", "aes-256-xyz", "\0"] {
            assert_eq!(names(cipher(name)), None, "{name}");
        }
    }

    #[test]
    fn a_checksum_is_known_and_is_no_cryptography() {
        assert_eq!(names(digest("crc32b")), Some(vec![]));
        assert_eq!(names(digest("OPENSSL_ALGO_SHA256")).unwrap(), ["SHA-256"]);
        assert_eq!(names(digest("tiger")).unwrap(), ["Tiger"]);
        assert_eq!(names(digest("snefru")), None);
        assert_eq!(names(mac("sha3-512")).unwrap(), ["HMAC-SHA3-512"]);
    }

    #[test]
    fn tokens_name_a_signature_and_its_digest() {
        assert_eq!(names(token("ES256")).unwrap(), ["ECDSA-P-256", "SHA-256"]);
        assert_eq!(names(token("HS512")).unwrap(), ["HMAC-SHA-512"]);
        assert_eq!(names(token("none")), Some(vec![]));
        assert_eq!(names(token("HS1")), None);
    }
}
