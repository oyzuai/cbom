//! What the names of Java's cryptography stand for: `AES/GCM/NoPadding`,
//! `SHA256withECDSA`.

use super::{
    super::{
        address::is_tls,
        algorithms::{curve, hash, hmac, named, newer_name, size, tls, Algorithm},
        library_meanings::matches as symbol_matches,
    },
    CONNECTION,
};

/// A name that can only be meant for Java's cryptography.
pub(super) fn choice(name: &str) -> Vec<Algorithm> {
    asked_of(name).map_or_else(Vec::new, |on| meaning(on, name))
}

/// The class that a name is most likely for, by the name alone.
pub(super) fn asked_of(name: &str) -> Option<&'static str> {
    let upper = name.to_ascii_uppercase();
    Some(
        if ["HMACSHA", "HMACMD5", "HMACRIPEMD"]
            .iter()
            .any(|start| upper.starts_with(start))
        {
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
                "AESWrap",
                "ARCFOUR",
                "Blowfish",
                "ChaCha20",
                "ChaCha20-Poly1305",
                "DES",
                "DESede",
                "DSA",
                "DiffieHellman",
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
                return None;
            }
            if hash(name).is_some() {
                "MessageDigest"
            } else if name == "AESWrap" {
                "Cipher"
            } else {
                "KeyFactory"
            }
        },
    )
}

/// Whether a text says how to get to an address, or is that part of one, as in
/// `new URL("https", host, path)`.
pub(super) fn is_address(text: &str) -> bool {
    matches!(text, "https" | "http" | "file") || scheme(text).is_some()
}

/// The part of an address that says how to get there, and all of any other text.
pub(super) fn start(text: &str) -> &str {
    scheme(text).unwrap_or(text)
}

/// `https://`, `jdbc:mysql://` and `jar:`.
pub(super) fn scheme(text: &str) -> Option<&str> {
    let mut parts = text.as_bytes().windows(3).take(32);
    if let Some(at) = parts.position(|part| part == b"://") {
        let is_scheme = text[..at]
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'-' | b'.' | b':'));
        return (at > 0 && is_scheme).then(|| &text[..at + 3]);
    }
    ["file:", "jar:"]
        .into_iter()
        .find(|start| text.starts_with(start))
}

fn is_by_tls(address: &str) -> bool {
    let Some(start) = scheme(address) else {
        return address == "https";
    };
    is_tls(start.strip_prefix("jar:").unwrap_or(start).as_bytes())
}

/// Whether the part of a name says what it is without the rest, as in
/// `"HmacSHA" + size` and `"SHA" + size + "withRSA"`.
pub(super) fn says_enough(part: &str) -> bool {
    part == "HmacSHA"
        || is_address(part)
        || part.len() < 64
            && (part.starts_with("PBKDF2With") || part.starts_with("with"))
            && !choice(part).is_empty()
}

/// What a name means to the class that is asked for it. A signature names two.
pub(in crate::crypto) fn meaning(on: &str, name: &str) -> Vec<Algorithm> {
    let upper = name.to_ascii_uppercase();
    let one = |name: &str| named(name).into_iter().collect::<Vec<_>>();
    if matches!(
        on,
        "KEM" | "KeyAgreement" | "KeyFactory" | "KeyPairGenerator" | "NamedGroup" | "Curve"
    ) {
        if let Some(group) = hybrid_group(&upper) {
            return one(group);
        }
    }
    let newer = || {
        let alias = |symbol: &[u8]| symbol_matches(&[symbol], &upper);
        let canonical = if alias(&crate::turned(b"CMCE")) {
            "Classic-McEliece"
        } else if alias(&crate::turned(b"FRODO")) {
            "FrodoKEM"
        } else if alias(&crate::turned(b"SPHINCSPLUS")) {
            "SPHINCS+"
        } else if alias(&crate::turned(b"XMSS^MT")) {
            "XMSSMT"
        } else if alias(&crate::turned(b"SNTRUPRIME")) {
            "Streamlined NTRU Prime"
        } else if alias(&crate::turned(b"NTRULPRIME")) {
            "NTRU LPRime"
        } else {
            name
        };
        newer_name(canonical)
    };
    if matches!(
        on,
        "KEM"
            | "Signature"
            | "KeyGenerator"
            | "Cipher"
            | "KeyPairGenerator"
            | "KeyFactory"
            | "AlgorithmParameters"
            | "Curve"
            | ""
    ) {
        if let Some(algorithm) = newer() {
            let accepted = match on {
                "KEM" | "KeyGenerator" | "Cipher" => algorithm.primitive == Some("kem"),
                "Signature" => algorithm.primitive == Some("signature"),
                _ => true,
            };
            return accepted.then_some(algorithm).into_iter().collect();
        }
    }
    match on {
        CONNECTION if is_by_tls(name) => vec![tls()],
        CONNECTION => Vec::new(),
        "BlockMode" => one(&format!("AES-{upper}")),
        "TripleBlockMode" => cipher(&format!("DESEDE/{upper}")),
        // Only AES has these.
        "UntoldBlockMode" if matches!(&*upper, "GCM" | "CTR") => one(&format!("AES-{upper}")),
        "UntoldBlockMode" => Vec::new(),
        "EncryptionPadding" if upper.starts_with("OAEP") => one("RSAES-OAEP"),
        "EncryptionPadding" if upper == "PKCS1PADDING" => one("RSAES-PKCS1"),
        "SignaturePadding" if upper == "PSS" => one("RSASSA-PSS"),
        "SignaturePadding" if upper == "PKCS1" => one("RSASSA-PKCS1"),
        "EncryptionPadding" | "SignaturePadding" => Vec::new(),
        "Tink" => tink_template(name).into_iter().collect(),
        "MessageDigest" | "Digest" => hash(name).into_iter().collect(),
        "SSLContext" if upper.starts_with("TLS") || upper.starts_with("SSL") => vec![tls()],
        "Signature" => signature(&upper)
            .into_iter()
            .map(Algorithm::for_signature)
            .collect(),
        "NamedGroup" => match curve(name) {
            Some(parameter) => named("ECDH")
                .map(|algorithm| algorithm.with(Some(parameter)))
                .into_iter()
                .collect(),
            None if matches!(&*upper, "X25519" | "X448") => meaning("", name),
            None => Vec::new(),
        },
        "Cipher" => cipher(&upper),
        // Code puts the size behind it.
        "Mac" | "KeyGenerator" if upper == "HMACSHA" => one("HMAC"),
        "Mac" | "KeyGenerator" if upper.starts_with("HMAC") => {
            hmac(&upper[4..]).into_iter().collect()
        }
        "SecretKeyFactory" if upper.starts_with("PBKDF2") => {
            let prf = upper.strip_prefix("PBKDF2WITH");
            let prf = prf.and_then(|prf| meaning("Mac", prf).into_iter().next());
            named("PBKDF2").into_iter().chain(prf).collect()
        }
        "Curve" => match curve(name) {
            Some(on) => named("EC")
                .map(|ec| ec.with(Some(on)))
                .into_iter()
                .collect(),
            None if matches!(&*upper, "X25519" | "X448" | "ED25519" | "ED448") => meaning("", name),
            None if upper.starts_with("ML-") => meaning("", name),
            None => Vec::new(),
        },
        "KDF" if upper.starts_with("HKDF-") => {
            let prf = meaning("Mac", &format!("HMAC{}", &upper[5..]));
            one("HKDF").into_iter().chain(prf).collect()
        }
        "SecureRandom" => match &*upper {
            "SHA1PRNG" | "DRBG" => one(&upper),
            _ => Vec::new(),
        },
        "AlgorithmParameters" if upper == "OAEP" => one("RSAES-OAEP"),
        "AlgorithmParameters" if upper == "PSS" => one("RSASSA-PSS"),
        "AlgorithmParameters" if matches!(&*upper, "GCM" | "CCM") => one(&format!("AES-{upper}")),
        "AlgorithmParameters" if upper == "PBES2" => one("PBES2"),
        "AlgorithmParameters" if upper == "CHACHA20-POLY1305" => one("ChaCha20-Poly1305"),
        "KEM" if upper == "DHKEM" => one("HPKE"),
        "KeyAgreement" if matches!(upper.as_str(), "XDH" | "ECDHC") => one("ECDH"),
        _ => match upper.as_str() {
            "AES" => one("AES"),
            "AESCMAC" | "CMAC" => one("CMAC"),
            "ARCFOUR" | "RC4" => one("RC4"),
            "ARIA" => one("ARIA"),
            "BLOWFISH" => one("Blowfish"),
            "CAMELLIA" => one("Camellia"),
            "CAST5" => one("CAST5"),
            "CAST6" => one("CAST6"),
            "IDEA" => one("IDEA"),
            "SEED" => one("SEED"),
            "SERPENT" => one("Serpent"),
            "SM4" => one("SM4"),
            "TWOFISH" => one("Twofish"),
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

fn hybrid_group(upper: &str) -> Option<&'static str> {
    const GROUPS: &[(&[u8], &str)] = &[
        (&crate::turned(b"X25519MLKEM768"), "X25519 + ML-KEM-768"),
        (
            &crate::turned(b"SECP256R1MLKEM768"),
            "secp256r1 + ML-KEM-768",
        ),
        (
            &crate::turned(b"SECP384R1MLKEM1024"),
            "secp384r1 + ML-KEM-1024",
        ),
        (
            &crate::turned(b"X25519KYBER768DRAFT00"),
            "X25519 + Kyber768Draft00",
        ),
    ];
    GROUPS
        .iter()
        .find_map(|&(from, name)| symbol_matches(&[from], upper).then_some(name))
}

/// A name that a call can be given and that asks for no algorithm.
pub(super) fn is_nothing(on: &str, name: &str) -> bool {
    // Pieces of both can be in the same class.
    if (on == CONNECTION) != is_address(name) {
        return true;
    }
    match on {
        // By any other way than TLS.
        CONNECTION => !is_by_tls(name),
        "Digest" | "SignaturePadding" => name == "NONE",
        // They are those of the system.
        "SecureRandom" => name.starts_with("NativePRNG") || name == "Windows-PRNG",
        "EncryptionPadding" => matches!(name, "NoPadding" | "PKCS7Padding"),
        _ => false,
    }
}

/// The keys that Tink makes, by the names it has for them: `AES256_GCM`.
pub(super) fn tink_template(name: &str) -> Option<Algorithm> {
    let name = name.trim_end_matches("_RAW");
    let start = |text| name.starts_with(text);
    let bits = if start("AES256") {
        Some("256")
    } else if start("AES128") {
        Some("128")
    } else {
        None
    };
    let known = if start("AES") {
        // The longer ones come first.
        const MODES: &[(&str, &str)] = &[
            ("GCM_SIV", "AES-GCM-SIV"),
            ("GCM", "AES-GCM"),
            ("CTR_HMAC", "AES-CTR"),
            ("CMAC", "CMAC"),
            ("EAX", "AES-EAX"),
            ("SIV", "AES-SIV"),
        ];
        MODES.iter().find(|(mode, _)| name.contains(mode))?.1
    } else if start("XCHACHA20_POLY1305") {
        "XChaCha20-Poly1305"
    } else if start("CHACHA20_POLY1305") {
        "ChaCha20-Poly1305"
    } else if start("HMAC_SHA256") {
        "HMAC-SHA-256"
    } else if start("HMAC_SHA512") {
        "HMAC-SHA-512"
    } else if start("HKDF_SHA256") {
        "HKDF"
    } else if start("ECDSA_P") {
        "ECDSA"
    } else if start("ED25519") {
        "Ed25519"
    } else if start("DHKEM_") {
        "HPKE"
    } else if start("RSA_SSA_PKCS1") {
        "RSASSA-PKCS1"
    } else if start("RSA_SSA_PSS") {
        "RSASSA-PSS"
    } else {
        return None;
    };
    named(known).map(|algorithm| algorithm.with(bits))
}

fn pbe_cipher_name(upper: &str) -> &str {
    let suffix = if upper.contains("RC4") {
        "/ECB/NOPADDING"
    } else {
        "/CBC/PKCS5PADDING"
    };
    upper.strip_suffix(suffix).unwrap_or(upper)
}

pub(super) fn standard_pbes2(on: &str, name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    let algorithm = if on == "Cipher" {
        pbe_cipher_name(&upper)
    } else {
        &upper
    };
    algorithm
        .strip_prefix("PBEWITHHMAC")
        .and_then(|parts| parts.split_once("AND"))
        .is_some_and(|(hash, cipher)| {
            matches!(
                hash,
                "SHA1" | "SHA224" | "SHA256" | "SHA384" | "SHA512" | "SHA512/224" | "SHA512/256"
            ) && matches!(cipher, "AES_128" | "AES_256")
        })
}

fn password(upper: &str) -> Vec<Algorithm> {
    // PBEWithHmacSHA256AndAES_128 is the second scheme of PKCS #5.
    let scheme = if upper.starts_with("PBEWITHHMAC") {
        "PBES2"
    } else {
        "PBES1"
    };
    let named_parts = upper
        .strip_prefix("PBEWITH")
        .and_then(|tail| tail.split_once("AND"));
    let parts = match named_parts {
        Some((hash_name @ ("MD2" | "MD5" | "SHA1"), "DES" | "DES-CBC")) => [
            hash(hash_name),
            named("DES").map(|cipher| cipher.in_mode("cbc")),
        ],
        Some((hash_name @ ("MD2" | "MD5" | "SHA1"), "RC2" | "RC2-CBC")) => [
            hash(hash_name),
            named("RC2").map(|cipher| cipher.in_mode("cbc")),
        ],
        Some((
            "SHA" | "SHA1",
            "DESEDE" | "TRIPLEDES" | "2KEYTRIPLEDES" | "3KEYTRIPLEDES" | "2-KEYTRIPLEDES-CBC"
            | "3-KEYTRIPLEDES-CBC",
        )) => [
            hash("SHA-1"),
            named("3DES").map(|cipher| cipher.in_mode("cbc")),
        ],
        Some(("SHA" | "SHA1", cipher)) => {
            let cipher = match cipher {
                "RC4_40" | "40BITRC4" => named("RC4").map(|cipher| cipher.with(Some("40"))),
                "RC4_128" | "128BITRC4" => named("RC4").map(|cipher| cipher.with(Some("128"))),
                "RC2_40" | "40BITRC2" | "40BITRC2-CBC" => {
                    named("RC2").map(|cipher| cipher.in_mode("cbc").with(Some("40")))
                }
                "RC2_128" | "128BITRC2" | "128BITRC2-CBC" => {
                    named("RC2").map(|cipher| cipher.in_mode("cbc").with(Some("128")))
                }
                _ => None,
            };
            [cipher.and_then(|_| hash("SHA-1")), cipher]
        }
        _ => [None, None],
    };
    named(scheme)
        .into_iter()
        .chain(parts.into_iter().flatten())
        .collect()
}

fn cipher(upper: &str) -> Vec<Algorithm> {
    if upper.starts_with("PBE") {
        return password(pbe_cipher_name(upper));
    }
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
        ("RSA", _) if padding.starts_with("OAEP") => {
            let digest = padding
                .strip_prefix("OAEPWITH")
                .and_then(|rest| rest.split_once("AND"))
                // Without one every provider takes this.
                .map_or(hash("SHA-1"), |(digest, _)| hash(digest));
            return named("RSAES-OAEP").into_iter().chain(digest).collect();
        }
        // Without a padding every provider takes this one.
        ("RSA", None) => "RSAES-PKCS1",
        ("RSA", _) if padding == "PKCS1PADDING" => "RSAES-PKCS1",
        ("RSA", _) => "RSA",
        ("CHACHA20-POLY1305", _) => "ChaCha20-Poly1305",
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
    let upper = name.to_ascii_uppercase();
    let padding = if upper.starts_with("PBE") {
        upper
            .strip_prefix(pbe_cipher_name(&upper))?
            .rsplit_once('/')?
            .1
    } else {
        upper.split('/').nth(2)?
    };
    Some(match padding {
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
        // The second is Bouncy Castle's name.
        "RSA" | "RSAENCRYPTION" => "RSASSA-PKCS1",
        "RSA/PSS" | "RSAANDMGF1" | "RSASSA-PSS" => "RSASSA-PSS",
        "DSA" | "DSAINP1363FORMAT" => "DSA",
        "ECDSA" | "ECDSAINP1363FORMAT" | "PLAIN-ECDSA" => "ECDSA",
        _ if xmss_signature(digest, rest) => rest.split('-').next().unwrap_or(rest),
        _ => return Vec::new(),
    };
    named(scheme).into_iter().chain(hash(digest)).collect()
}

/// Bouncy Castle 1.82 lists these prehashes for XMSS and XMSSMT. The name
/// of the signature service does not choose a tree height or layer count.
fn xmss_signature(digest: &str, rest: &str) -> bool {
    const SCHEMES: &[&[u8]] = &[&crate::turned(b"XMSS"), &crate::turned(b"XMSSMT")];
    const DIGESTS: &[&[u8]] = &[
        &crate::turned(b"SHA256"),
        &crate::turned(b"SHA512"),
        &crate::turned(b"SHAKE128"),
        &crate::turned(b"SHAKE256"),
    ];
    let (scheme, suffix) = rest.split_once('-').unwrap_or((rest, digest));
    suffix == digest && symbol_matches(SCHEMES, scheme) && symbol_matches(DIGESTS, digest)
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
            (
                "RSA/ECB/OAEPWithSHA-256AndMGF1Padding",
                &["RSAES-OAEP", "SHA-256"][..],
            ),
            ("SHA256withRSA/PSS", &["RSASSA-PSS", "SHA-256"]),
            ("HmacSHA384", &["HMAC-SHA-384"]),
            ("SHA3-256", &["SHA3-256"]),
            ("ML-KEM-768", &["ML-KEM-768"]),
            ("HmacSHA", &["HMAC"]),
            ("AESWrap", &["AES-KW"]),
            ("withRSA", &["RSASSA-PKCS1"]),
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
            (CONNECTION, "https://example.com", &["TLS"]),
            (CONNECTION, "WSS://example.com", &["TLS"]),
            (CONNECTION, "jar:https://example.com/a.jar!/", &["TLS"]),
            (CONNECTION, "https", &["TLS"]),
            (CONNECTION, "http://example.com?to=https://example.com", &[]),
            (CONNECTION, "httpsx://example.com", &[]),
            ("Cipher", "AES_256/GCM/NoPadding", &["AES-GCM-256"]),
            ("Cipher", "AES", &["AES-ECB"]),
            (
                "Cipher",
                "RSA/ECB/OAEPWithSHA-256AndMGF1Padding",
                &["RSAES-OAEP", "SHA-256"],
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
            ("SecretKeyFactory", "PBKDF2WithHmacSHA", &["PBKDF2", "HMAC"]),
            ("KeyPairGenerator", "ML-KEM-768", &["ML-KEM-768"]),
            ("SSLContext", "TLSv1.3", &["TLS"]),
            ("KDF", "HKDF-SHA384", &["HKDF", "HMAC-SHA-384"]),
            ("SecureRandom", "DRBG", &["DRBG"]),
            ("SecureRandom", "MD5", &[]),
            ("AlgorithmParameters", "GCM", &["AES-GCM"]),
            ("AlgorithmParameters", "PSS", &["RSASSA-PSS"]),
            ("Cipher", "SunJCE", &[]),
        ] {
            assert_eq!(names(on, name), expected, "{on} {name}");
        }
    }
}
