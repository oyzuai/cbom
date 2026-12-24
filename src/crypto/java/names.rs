//! What the names of Java's cryptography stand for: `AES/GCM/NoPadding`,
//! `SHA256withECDSA`.

use super::super::algorithms::{hash, hmac, named, size, tls, Algorithm};

/// A name that can only be meant for Java's cryptography.
pub(super) fn choice(name: &str) -> Vec<Algorithm> {
    let upper = name.to_ascii_uppercase();
    let on = if upper == "HMACSHA" {
        // Code puts the size behind it.
        return Vec::new();
    } else if upper.starts_with("HMACSHA") || upper == "HMACMD5" {
        "Mac"
    } else if upper.starts_with("PBKDF2WITH") {
        "SecretKeyFactory"
    } else if name.contains('/') && !cipher(&upper).is_empty() {
        "Cipher"
    } else if upper.contains("WITH") {
        "Signature"
    } else if ["ML-KEM", "ML-DSA", "SLH-DSA"]
        .iter()
        .any(|family| name.starts_with(family))
    {
        "KeyFactory"
    } else {
        // Short names are those of keys, and each is written in one way.
        const NAMES: &[&str] = &[
            "AES",
            "ChaCha20",
            "ChaCha20-Poly1305",
            "DES",
            "DESede",
            "DSA",
            "EC",
            "ECDH",
            "Ed25519",
            "Ed448",
            "EdDSA",
            "MD5",
            "RSA",
            "RSASSA-PSS",
            "SHA-1",
            "SHA-256",
            "SHA-384",
            "SHA-512",
            "SHA1",
            "X25519",
            "X448",
            "XDH",
        ];
        if !NAMES.contains(&name) && hash(name).is_none() {
            return Vec::new();
        }
        if hash(name).is_some() {
            "MessageDigest"
        } else {
            "KeyFactory"
        }
    };
    meaning(on, name)
}

/// What a name means to the class that is asked for it. A signature names two.
pub(super) fn meaning(on: &str, name: &str) -> Vec<Algorithm> {
    let upper = name.to_ascii_uppercase();
    let one = |name: &str| named(name).into_iter().collect::<Vec<_>>();
    match on {
        "MessageDigest" => hash(name).into_iter().collect(),
        "SSLContext" if upper.starts_with("TLS") || upper.starts_with("SSL") => vec![tls()],
        "Signature" => signature(&upper),
        "Cipher" => cipher(&upper),
        "Mac" | "KeyGenerator" if upper.starts_with("HMAC") => {
            hmac(&upper[4..]).into_iter().collect()
        }
        "SecretKeyFactory" if upper.starts_with("PBKDF2") => {
            let prf = upper.strip_prefix("PBKDF2WITHHMAC").and_then(hmac);
            named("PBKDF2").into_iter().chain(prf).collect()
        }
        "KEM" if upper == "DHKEM" => one("HPKE"),
        "KeyAgreement" if matches!(upper.as_str(), "XDH" | "ECDHC") => one("ECDH"),
        _ => match upper.as_str() {
            "AES" => one("AES"),
            "AESCMAC" | "CMAC" => one("CMAC"),
            "ARCFOUR" | "RC4" => one("RC4"),
            "BLOWFISH" => one("Blowfish"),
            "CHACHA20" => one("ChaCha20"),
            "DES" => one("DES"),
            "DESEDE" | "TRIPLEDES" => one("3DES"),
            "DH" | "DIFFIEHELLMAN" => one("DH"),
            "DSA" => one("DSA"),
            "EC" => one("EC"),
            "ECDH" => one("ECDH"),
            "ECDSA" => one("ECDSA"),
            "ED25519" => one("Ed25519"),
            "ED448" => one("Ed448"),
            "EDDSA" => one("EdDSA"),
            "POLY1305" => one("Poly1305"),
            "RC2" => one("RC2"),
            "RSA" => one("RSA"),
            "RSASSA-PSS" => one("RSASSA-PSS"),
            "SCRYPT" => one("scrypt"),
            "X25519" => one("X25519"),
            "X448" => one("X448"),
            "XDH" => one("ECDH"),
            _ if upper.starts_with("PBE") => password(&upper),
            _ if ["ML-KEM", "ML-DSA", "SLH-DSA"]
                .iter()
                .any(|family| upper.starts_with(family)) =>
            {
                one(&upper)
            }
            _ => Vec::new(),
        },
    }
}

fn password(upper: &str) -> Vec<Algorithm> {
    // PBEWithHmacSHA256AndAES_128 is the second scheme of PKCS #5.
    let scheme = if upper.contains("HMAC") {
        "PBES2"
    } else {
        "PBES1"
    };
    named(scheme).into_iter().collect()
}

fn cipher(upper: &str) -> Vec<Algorithm> {
    let mut parts = upper.split('/');
    let (name, mode) = (parts.next().unwrap_or_default(), parts.next());
    let padding = parts.next().unwrap_or_default();
    let (base, bits) = match name.split_once('_') {
        Some((base, bits)) => (base, bits.parse().ok().and_then(size)),
        None => (name, None),
    };
    let known = match (base, mode) {
        // Without a mode every provider takes ECB.
        ("AES", None) => "AES-ECB",
        ("AES", Some("KW" | "KWP")) => "AES-KW",
        ("AES", Some(mode)) => {
            let full = format!("AES-{}", mode.trim_end_matches(char::is_numeric));
            return named(&full)
                .or_else(|| named("AES"))
                .map(|algorithm| algorithm.with(bits))
                .into_iter()
                .collect();
        }
        ("AESWRAP" | "AESWRAPPAD", _) => "AES-KW",
        ("RSA", _) if padding.starts_with("OAEP") => "RSAES-OAEP",
        // Without a padding every provider takes this one.
        ("RSA", None) => "RSAES-PKCS1",
        ("RSA", _) if padding == "PKCS1PADDING" => "RSAES-PKCS1",
        ("RSA", _) => "RSA",
        ("CHACHA20-POLY1305", _) => "ChaCha20-Poly1305",
        (other, _) if other.starts_with("PBE") => return password(other),
        (other, mode) => {
            let mode = mode.map(|mode| mode.trim_end_matches(char::is_numeric).to_lowercase());
            return meaning("", other)
                .into_iter()
                .map(|algorithm| match (&mode, algorithm.primitive) {
                    (Some(mode), Some("block-cipher")) => algorithm.in_mode(mode),
                    // Without a mode every provider takes ECB.
                    (None, Some("block-cipher")) => algorithm.in_mode("ecb"),
                    _ => algorithm,
                })
                .collect();
        }
    };
    named(known)
        .map(|algorithm| algorithm.with(bits))
        .into_iter()
        .collect()
}

/// The padding a cipher is asked for, in the words of CycloneDX.
pub(super) fn padding(name: &str) -> Option<&'static str> {
    let padding = name.split('/').nth(2)?.to_ascii_uppercase();
    Some(match padding.as_str() {
        "NOPADDING" => "raw",
        // What Java calls PKCS5 is PKCS7 for ciphers with larger blocks.
        "PKCS5PADDING" | "PKCS7PADDING" => "pkcs7",
        "PKCS1PADDING" => "pkcs1v15",
        _ if padding.starts_with("OAEP") => "oaep",
        _ => "other",
    })
}

fn signature(upper: &str) -> Vec<Algorithm> {
    let Some((digest, rest)) = upper.split_once("WITH") else {
        return meaning("", upper);
    };
    let scheme = match rest {
        "RSA" => "RSASSA-PKCS1",
        "RSA/PSS" | "RSAANDMGF1" | "RSASSA-PSS" => "RSASSA-PSS",
        "DSA" | "DSAINP1363FORMAT" => "DSA",
        "ECDSA" | "ECDSAINP1363FORMAT" | "PLAIN-ECDSA" => "ECDSA",
        _ => return Vec::new(),
    };
    named(scheme).into_iter().chain(hash(digest)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(on: &str, name: &str) -> Vec<String> {
        meaning(on, name)
            .into_iter()
            .map(Algorithm::full_name)
            .collect()
    }

    #[test]
    fn names_are_known_without_the_class_that_is_asked() {
        for (name, expected) in [
            ("RSA/ECB/OAEPWithSHA-256AndMGF1Padding", &["RSAES-OAEP"][..]),
            ("SHA256withRSA/PSS", &["RSASSA-PSS", "SHA-256"]),
            ("HmacSHA384", &["HMAC-SHA-384"]),
            ("SHA3-256", &["SHA3-256"]),
            ("ML-KEM-768", &["ML-KEM-768"]),
            ("HmacSHA", &[]),
            ("text/html", &[]),
            ("done with it", &[]),
        ] {
            let names = choice(name).into_iter().map(Algorithm::full_name);
            assert_eq!(names.collect::<Vec<_>>(), expected, "{name}");
        }
    }

    #[test]
    fn the_names_java_uses_are_understood() {
        for (on, name, expected) in [
            ("Cipher", "AES/GCM/NoPadding", &["AES-GCM"][..]),
            ("Cipher", "AES_256/GCM/NoPadding", &["AES-GCM-256"]),
            ("Cipher", "AES", &["AES-ECB"]),
            (
                "Cipher",
                "RSA/ECB/OAEPWithSHA-256AndMGF1Padding",
                &["RSAES-OAEP"],
            ),
            ("Cipher", "RSA", &["RSAES-PKCS1"]),
            ("Cipher", "DESede/CBC/PKCS5Padding", &["3DES-CBC"]),
            ("Cipher", "PBEWithHmacSHA256AndAES_128", &["PBES2"]),
            ("Mac", "HmacSHA256", &["HMAC-SHA-256"]),
            ("MessageDigest", "SHA-1", &["SHA-1"]),
            ("Signature", "SHA256withECDSA", &["ECDSA", "SHA-256"]),
            ("Signature", "Ed25519", &["Ed25519"]),
            (
                "SecretKeyFactory",
                "PBKDF2WithHmacSHA512",
                &["PBKDF2", "HMAC-SHA-512"],
            ),
            ("KeyPairGenerator", "ML-KEM-768", &["ML-KEM-768"]),
            ("SSLContext", "TLSv1.3", &["TLS"]),
            ("Cipher", "SunJCE", &[]),
        ] {
            assert_eq!(names(on, name), expected, "{on} {name}");
        }
    }
}
