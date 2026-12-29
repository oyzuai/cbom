//! The names that settings and commands use for algorithms: those of OpenSSL,
//! SSH, JSON Web Tokens, databases and the clouds. A name is only known when all
//! of it is: what is left over could change what it means.

use super::{
    super::algorithms::{curve, hash, hmac, named, size, Algorithm},
    suites::SUITES,
};

/// What one name stands for, which can be several algorithms at once.
pub(in crate::crypto) type Algorithms = Vec<Algorithm>;

fn all(names: &[&str]) -> Algorithms {
    names.iter().filter_map(|name| named(name)).collect()
}

fn with(name: &str, parameter: Option<&'static str>) -> Algorithms {
    named(name)
        .into_iter()
        .map(|algorithm| algorithm.with(parameter))
        .collect()
}

/// In capitals, without what is written between the parts of a name.
pub(super) fn plain(name: &str) -> String {
    let parts = name.chars().filter(|c| !"-_ ./:+".contains(*c));
    parts.collect::<String>().to_ascii_uppercase()
}

/// No name of an algorithm is longer.
const LONGEST: usize = 80;

/// The algorithms that a name stands for, whatever it is written for.
pub(super) fn algorithms(name: &str) -> Option<Algorithms> {
    let name = name.trim();
    if name.is_empty() || name.len() > LONGEST || !name.is_ascii() {
        return None;
    }
    if let Some(hash) = hash(name) {
        return Some(vec![hash]);
    }
    let plain = plain(name);
    let found = token(&plain)
        .or_else(|| cipher(&plain))
        .or_else(|| super::java::password(&plain))
        .or_else(|| code(&plain))
        .or_else(|| signature(&plain))
        .or_else(|| password(&plain))
        .or_else(|| key(&plain))
        .or_else(|| ssh(name))?;
    (!found.is_empty()).then_some(found)
}

/// The names of JSON Web Tokens.
fn token(plain: &str) -> Option<Algorithms> {
    Some(match plain {
        "HS256" => all(&["HMAC-SHA-256"]),
        "HS384" => all(&["HMAC-SHA-384"]),
        "HS512" => all(&["HMAC-SHA-512"]),
        "RS256" => all(&["RSASSA-PKCS1", "SHA-256"]),
        "RS384" => all(&["RSASSA-PKCS1", "SHA-384"]),
        "RS512" => all(&["RSASSA-PKCS1", "SHA-512"]),
        "PS256" => all(&["RSASSA-PSS", "SHA-256"]),
        "PS384" => all(&["RSASSA-PSS", "SHA-384"]),
        "PS512" => all(&["RSASSA-PSS", "SHA-512"]),
        "ES256" => [with("ECDSA", Some("P-256")), all(&["SHA-256"])].concat(),
        "ES384" => [with("ECDSA", Some("P-384")), all(&["SHA-384"])].concat(),
        "ES512" => [with("ECDSA", Some("P-521")), all(&["SHA-512"])].concat(),
        "ES256K" => all(&["ECDSA-secp256k1", "SHA-256"]),
        "A128CBCHS256" => [with("AES-CBC", Some("128")), all(&["HMAC-SHA-256"])].concat(),
        "A192CBCHS384" => [with("AES-CBC", Some("192")), all(&["HMAC-SHA-384"])].concat(),
        "A256CBCHS512" => [with("AES-CBC", Some("256")), all(&["HMAC-SHA-512"])].concat(),
        "ECDHES" => all(&["ECDH"]),
        _ => {
            let rest = plain.strip_prefix('A')?;
            let (bits, rest) = rest.split_at_checked(3)?;
            let bits = Some(size(bits.parse().ok()?)?);
            match rest {
                "GCM" | "GCMKW" => with("AES-GCM", bits),
                "KW" => with("AES-KW", bits),
                _ => return None,
            }
        }
    })
}

/// The first of these that a text begins with, and what is behind it.
fn starts<'a, T: Copy>(text: &'a str, known: &[(&str, T)]) -> Option<(T, &'a str)> {
    known
        .iter()
        .find_map(|(start, means)| Some((*means, text.strip_prefix(start)?)))
}

/// A cipher with its key size, mode and padding, in the usual orders.
fn cipher(plain: &str) -> Option<Algorithms> {
    let (name, mut rest) = starts(
        plain,
        &[
            ("XCHACHA20POLY1305", "XChaCha20-Poly1305"),
            ("XCHACHA20IETFPOLY1305", "XChaCha20-Poly1305"),
            ("CHACHA20IETFPOLY1305", "ChaCha20-Poly1305"),
            ("CHACHA20POLY1305", "ChaCha20-Poly1305"),
            ("CHACHA20", "ChaCha20"),
            ("XSALSA20POLY1305", "XSalsa20-Poly1305"),
            ("SALSA20", "Salsa20"),
            ("AES", "AES"),
            ("RIJNDAEL", "AES"),
            ("CAMELLIA", "Camellia"),
            ("ARIA", "ARIA"),
            ("SM4", "SM4"),
            ("SEED", "SEED"),
            ("IDEA", "IDEA"),
            ("TWOFISH", "Twofish"),
            ("SERPENT", "Serpent"),
            ("BLOWFISH", "Blowfish"),
            ("BF", "Blowfish"),
            ("CAST5", "CAST5"),
            ("CAST128", "CAST5"),
            ("TRIPLEDES3KEY", "3DES"),
            ("TRIPLEDES", "3DES"),
            ("DESEDE3", "3DES"),
            ("DESEDE", "3DES"),
            ("3DESEDE", "3DES"),
            ("3DES168", "3DES"),
            ("3DES", "3DES"),
            ("DES3", "3DES"),
            ("DES40", "DES"),
            ("DES", "DES"),
            ("RC2", "RC2"),
            ("RC4", "RC4"),
            ("ARCFOUR", "RC4"),
            ("ARC4", "RC4"),
        ],
    )?;
    const SIZES: &[(&str, &str)] = &[
        ("128", "128"),
        ("192", "192"),
        ("256", "256"),
        ("56", "56"),
        ("40", "40"),
    ];
    let mut bits = None;
    // Two bare letters aren't a name.
    if plain == "BF" {
        return None;
    }
    // Some write the mode first: `aes-xts-256`, `AES_CBC_128`.
    for _ in 0..2 {
        if let Some((size, after)) = starts(rest, SIZES).filter(|_| bits.is_none()) {
            bits = Some(size);
            rest = after;
        }
        if mode(rest).is_some() {
            break;
        }
    }
    let mut algorithm = named(name)?;
    let mut also = Vec::new();
    if let Some((mode, after)) = mode(rest) {
        if matches!(name, "RC4" | "ChaCha20" | "Salsa20") || algorithm.primitive == Some("ae") {
            return None;
        }
        rest = after;
        algorithm = match (name, mode) {
            ("AES", "xts" | "siv" | "kw") => named(&format!("AES-{}", mode.to_ascii_uppercase()))?,
            (_, "xts" | "siv" | "kw") => algorithm,
            _ => algorithm.in_mode(mode),
        };
    }
    if let Some((size, after)) = starts(rest, SIZES).filter(|_| bits.is_none()) {
        bits = Some(size);
        rest = after;
    }
    rest = starts(
        rest,
        &[
            ("PLAIN64BE", ()),
            ("PLAIN64", ()),
            ("PLAIN", ()),
            ("ESSIVSHA256", ()),
            ("PADPKCS", ()),
            ("PADNONE", ()),
            ("PKCS5PADDING", ()),
            ("PKCS7PADDING", ()),
            ("PKCS5", ()),
            ("PKCS7", ()),
            ("NOPADDING", ()),
        ],
    )
    .map_or(rest, |((), after)| after);
    if let Some(digest) = rest.strip_prefix("HMAC") {
        also.push(hmac(digest)?);
        rest = "";
    }
    let bits = bits.and_then(|bits| size(bits.parse().ok()?));
    (rest.is_empty() || rest == "OPENSSHCOM" || rest == "@OPENSSHCOM").then(|| {
        let mut out = vec![algorithm.with(bits)];
        out.extend(also);
        out
    })
}

fn mode(rest: &str) -> Option<(&'static str, &str)> {
    let found = starts(
        rest,
        &[
            ("GCM", "gcm"),
            ("CBC", "cbc"),
            ("CTR", "ctr"),
            ("CCM8", "ccm"),
            ("CCM", "ccm"),
            ("CFB128", "cfb"),
            ("CFB8", "cfb"),
            ("CFB1", "cfb"),
            ("CFB", "cfb"),
            ("OFB", "ofb"),
            ("ECB", "ecb"),
            ("XTS", "xts"),
            ("SIV", "siv"),
            ("KEYWRAP", "kw"),
            ("WRAP", "kw"),
            ("KW", "kw"),
        ],
    )?;
    // `GCM-SIV` is another one, which has no name here.
    (!found.1.starts_with("SIV")).then_some(found)
}

fn code(plain: &str) -> Option<Algorithms> {
    match plain {
        "HMAC" => return Some(all(&["HMAC"])),
        // What Kerberos has for old clients.
        "RC4HMAC" | "ARCFOURHMAC" => return Some(all(&["RC4", "HMAC-MD5"])),
        // The sizes that key services give their keys for HMAC.
        "HMAC224" | "HMAC256" | "HMAC384" | "HMAC512" => {
            return Some(all(&[&format!("HMAC-SHA-{}", &plain[4..])]));
        }
        _ => {}
    }
    let digest = plain.strip_prefix("HMAC")?;
    let digest = digest.strip_prefix("WITH").unwrap_or(digest);
    let short = digest.strip_suffix("96");
    let digest = short
        .filter(|short| hash(short).is_some())
        .unwrap_or(digest);
    // SSH writes `hmac-sha2-256`.
    let digest = match digest {
        "SHA2256" => "SHA256",
        "SHA2512" => "SHA512",
        _ => digest,
    };
    Some(vec![hmac(digest)?])
}

/// A signature, or a key that is only for one: `SHA256WithRSA`,
/// `RSASSA_PSS_SHA_256`, `RSA_SIGN_PKCS1_2048_SHA256`.
fn signature(plain: &str) -> Option<Algorithms> {
    // Certificates write the digest first.
    if let Some((digest, scheme)) = plain.split_once("WITH") {
        if let Some(digest) = hash(digest) {
            let scheme = match scheme {
                "RSA" | "RSAENCRYPTION" => "RSASSA-PKCS1",
                "RSAANDMGF1" | "RSAPSS" | "RSASSAPSS" => "RSASSA-PSS",
                "ECDSA" => "ECDSA",
                "DSA" => "DSA",
                _ => return None,
            };
            return Some(
                [all(&[scheme]), vec![digest]]
                    .concat()
                    .into_iter()
                    .map(Algorithm::for_signature)
                    .collect(),
            );
        }
        // `ecdsa-with-SHA256`.
        let (scheme, digest) = (digest, hash(scheme)?);
        let scheme = match scheme {
            "RSA" => "RSASSA-PKCS1",
            "ECDSA" | "DSA" => scheme,
            _ => return None,
        };
        return Some(
            [all(&[scheme]), vec![digest]]
                .concat()
                .into_iter()
                .map(Algorithm::for_signature)
                .collect(),
        );
    }
    let (scheme, mut rest) = starts(
        plain,
        &[
            ("RSASSAPKCS1V15", "RSASSA-PKCS1"),
            ("RSASIGNPKCS1", "RSASSA-PKCS1"),
            ("RSAPKCS1", "RSASSA-PKCS1"),
            ("RSASSAPSS", "RSASSA-PSS"),
            ("RSASIGNPSS", "RSASSA-PSS"),
            ("RSAPSSRSAE", "RSASSA-PSS"),
            ("RSAPSSPSS", "RSASSA-PSS"),
            ("RSAPSS", "RSASSA-PSS"),
            // OpenSSL writes `PSS+SHA256`.
            ("PSSSHA", "RSASSA-PSS"),
            ("RSAESOAEP", "RSAES-OAEP"),
            ("RSADECRYPTOAEP", "RSAES-OAEP"),
            ("RSAOAEP", "RSAES-OAEP"),
            ("ECDSA", "ECDSA"),
            ("ECSIGN", "ECDSA"),
            ("RSA", "RSASSA-PKCS1"),
        ],
    )?;
    if let Some(digest) = plain.strip_prefix("PSS") {
        rest = digest;
    }
    let mut parameter = None;
    if scheme == "ECDSA" {
        for start in [
            "SECP256R1",
            "SECP384R1",
            "SECP521R1",
            "P256",
            "P384",
            "SECP256K1",
        ] {
            if let Some(after) = rest.strip_prefix(start) {
                parameter = curve(start);
                rest = after;
            }
        }
    } else {
        for bits in ["2048", "3072", "4096"] {
            if let Some(after) = rest.strip_prefix(bits) {
                parameter = size(bits.parse().ok()?);
                rest = after;
            }
        }
    }
    let scheme = named(scheme)?.with(parameter);
    if rest.is_empty() {
        // `RSA` and `ECDSA` with a size are keys.
        let is_key = matches!(plain.as_bytes().first(), Some(b'E')) && !plain.starts_with("ECSIGN")
            || scheme.name == "RSASSA-PKCS1" && !plain.contains("PKCS1");
        return (!is_key).then(|| vec![scheme]);
    }
    if rest == "256" && scheme.name == "RSAES-OAEP" {
        return Some(vec![scheme, named("SHA-256")?]);
    }
    let digest = (rest.starts_with("SHA") || rest.starts_with("MD5")).then(|| hash(rest))??;
    if scheme.primitive == Some("signature") {
        return Some(vec![scheme.for_signature(), digest.for_signature()]);
    }
    Some(vec![scheme, digest])
}

/// How passwords are kept.
fn password(plain: &str) -> Option<Algorithms> {
    Some(match plain {
        "BCRYPT" => all(&["bcrypt"]),
        "SCRYPT" => all(&["scrypt"]),
        "ARGON2" | "ARGON2I" | "ARGON2D" | "ARGON2ID" => all(&["Argon2"]),
        "HKDF" => all(&["HKDF"]),
        // PBKDF2 under another name, and an HMAC with what comes out (RFC 5802).
        "SCRAMSHA1" => [with("PBKDF2", Some("SHA-1")), all(&["HMAC-SHA-1"])].concat(),
        "SCRAMSHA256" => [with("PBKDF2", Some("SHA-256")), all(&["HMAC-SHA-256"])].concat(),
        "SCRAMSHA384" => [with("PBKDF2", Some("SHA-384")), all(&["HMAC-SHA-384"])].concat(),
        "SCRAMSHA512" => [with("PBKDF2", Some("SHA-512")), all(&["HMAC-SHA-512"])].concat(),
        _ => {
            let digest = plain.strip_prefix("PBKDF2")?;
            let digest = digest.trim_start_matches("WITH").trim_start_matches("HMAC");
            match digest {
                "" => all(&["PBKDF2"]),
                _ => with("PBKDF2", Some(hash(digest)?.name)),
            }
        }
    })
}

/// The kind of a key, often with its size: `RSA_2048`, `EC_prime256v1`,
/// `ECC_NIST_P256`.
fn key(plain: &str) -> Option<Algorithms> {
    // What the key services of Amazon and Google make when nothing else is said,
    // as their documentation has it.
    if matches!(plain, "SYMMETRICDEFAULT" | "GOOGLESYMMETRICENCRYPTION") {
        return Some(with("AES-GCM", size(256)));
    }
    let known = match plain {
        "ED25519" | "ED25519SK" | "EDWARDS25519" | "ECSIGNED25519" => "Ed25519",
        "ED448" => "Ed448",
        "EDDSA" => "EdDSA",
        "X25519" | "CURVE25519" => "X25519",
        "X448" => "X448",
        "MLKEM512" => "ML-KEM-512",
        "MLKEM768" => "ML-KEM-768",
        "MLKEM1024" => "ML-KEM-1024",
        "MLDSA44" => "ML-DSA-44",
        "MLDSA65" => "ML-DSA-65",
        "MLDSA87" => "ML-DSA-87",
        "SM2" => "SM2",
        "DSA" | "DSS" => "DSA",
        "DH" | "DHE" => "DH",
        "ECDH" | "ECDHE" => "ECDH",
        "RSA15" => "RSAES-PKCS1",
        "EC" | "ECC" => "EC",
        "ECDSA" | "ECDSASK" => "ECDSA",
        _ => "",
    };
    if !known.is_empty() {
        return Some(all(&[known]));
    }
    if let Some(bits) = plain.strip_prefix("RSA") {
        let bits = bits.strip_prefix("KEY").unwrap_or(bits);
        return match bits {
            "" => Some(all(&["RSA"])),
            _ => Some(with("RSA", Some(size(bits.parse().ok()?)?))),
        };
    }
    let (name, rest) = starts(
        plain,
        &[
            ("ECDSA", "ECDSA"),
            ("ECCNIST", "EC"),
            ("ECCSEC", "EC"),
            ("ECNIST", "EC"),
            ("ECC", "EC"),
            ("EC", "EC"),
            ("", "EC"),
        ],
    )?;
    let curve = match rest {
        "256" if name == "ECDSA" => "P-256",
        "384" if name == "ECDSA" => "P-384",
        "521" if name == "ECDSA" => "P-521",
        "GP256K1" | "P256K1" => "secp256k1",
        _ => curve(rest)?,
    };
    Some(with(name, Some(curve)))
}

/// What SSH calls a cipher, a code, a key exchange or a key.
pub(super) fn ssh(name: &str) -> Option<Algorithms> {
    let name = name.trim();
    // Who made it, where it isn't in the standard.
    let own = ["@openssh.com", "@libssh.org", "@lysator.liu.se", "@ssh.com"];
    let short = own.iter().find_map(|end| name.strip_suffix(end));
    let short = short.unwrap_or(name);
    let short = short.strip_suffix("-cert-v01").unwrap_or(short);
    let short = short.strip_suffix("-etm").unwrap_or(short);
    Some(match short {
        "curve25519-sha256" => all(&["X25519", "SHA-256"]),
        "curve448-sha512" => all(&["X448", "SHA-512"]),
        "sntrup761x25519-sha512" => all(&["sntrup761", "X25519", "SHA-512"]),
        "mlkem768x25519-sha256" => all(&["ML-KEM-768", "X25519", "SHA-256"]),
        "mlkem768nistp256-sha256" => {
            let curve = with("ECDH", Some("P-256"));
            [all(&["ML-KEM-768"]), curve, all(&["SHA-256"])].concat()
        }
        "mlkem1024nistp384-sha384" => {
            let curve = with("ECDH", Some("P-384"));
            [all(&["ML-KEM-1024"]), curve, all(&["SHA-384"])].concat()
        }
        "ecdh-sha2-nistp256" => [with("ECDH", Some("P-256")), all(&["SHA-256"])].concat(),
        "ecdh-sha2-nistp384" => [with("ECDH", Some("P-384")), all(&["SHA-384"])].concat(),
        "ecdh-sha2-nistp521" => [with("ECDH", Some("P-521")), all(&["SHA-512"])].concat(),
        "diffie-hellman-group-exchange-sha1" => all(&["DH", "SHA-1"]),
        "diffie-hellman-group-exchange-sha256" => all(&["DH", "SHA-256"]),
        "ssh-ed25519" | "sk-ssh-ed25519" => all(&["Ed25519"]),
        "ssh-ed448" => all(&["Ed448"]),
        "ssh-rsa" => all(&["RSASSA-PKCS1", "SHA-1"]),
        "rsa-sha2-256" => all(&["RSASSA-PKCS1", "SHA-256"]),
        "rsa-sha2-512" => all(&["RSASSA-PKCS1", "SHA-512"]),
        "ssh-dss" => all(&["DSA", "SHA-1"]),
        "ecdsa-sha2-nistp256" | "sk-ecdsa-sha2-nistp256" | "webauthn-sk-ecdsa-sha2-nistp256" => {
            [with("ECDSA", Some("P-256")), all(&["SHA-256"])].concat()
        }
        "ecdsa-sha2-nistp384" => [with("ECDSA", Some("P-384")), all(&["SHA-384"])].concat(),
        "ecdsa-sha2-nistp521" => [with("ECDSA", Some("P-521")), all(&["SHA-512"])].concat(),
        "umac-64" | "umac-128" => all(&["UMAC"]),
        "hmac-ripemd160" => all(&["HMAC", "RIPEMD-160"]),
        "hmac-sha1-96" | "hmac-md5-96" => return code(&plain(short.strip_suffix("-96")?)),
        "arcfour128" | "arcfour256" | "arcfour" => all(&["RC4"]),
        _ => {
            let group = short.strip_prefix("diffie-hellman-group")?;
            let (number, digest) = group.split_once('-')?;
            let bits = match number {
                "1" => 1024,
                "14" => 2048,
                "15" => 3072,
                "16" => 4096,
                "17" => 6144,
                "18" => 8192,
                _ => return None,
            };
            [with("DH", size(bits)), vec![hash(digest)?]].concat()
        }
    })
}

/// The name of an SSH cipher or code. These are also written elsewhere.
pub(super) fn ssh_any(name: &str) -> Option<Algorithms> {
    ssh(name).or_else(|| {
        let short = name.split('@').next()?;
        algorithms(short.strip_suffix("-etm").unwrap_or(short))
    })
}

/// A cipher suite of TLS by any of its names: the one name it is reported by,
/// and what it is made of.
pub(in crate::crypto) fn suite(name: &str) -> Option<(&'static str, Algorithms)> {
    let upper = name.to_ascii_uppercase();
    // Java still calls some by the name they had in SSL.
    let upper = match upper.strip_prefix("SSL_") {
        Some(rest) => format!("TLS_{rest}"),
        None => upper,
    };
    // Go leaves out the end of these.
    let long = format!("{upper}_SHA256");
    let (iana, _) = SUITES.iter().find(|(iana, openssl)| {
        iana.eq_ignore_ascii_case(&upper)
            || openssl.eq_ignore_ascii_case(&upper)
            || upper.ends_with("CHACHA20_POLY1305") && iana.eq_ignore_ascii_case(&long)
    })?;
    Some((iana, parts(iana)?))
}

fn parts(iana: &str) -> Option<Algorithms> {
    let name = iana.strip_prefix("TLS_")?;
    let mut out = Vec::new();
    let rest = match name.split_once("_WITH_") {
        Some((exchange, rest)) => {
            // Without an exchange the key of the certificate does it.
            if exchange == "RSA" || exchange == "RSA_PSK" {
                out.extend(named("RSAES-PKCS1"));
            }
            for (at, word) in exchange.split('_').enumerate() {
                out.extend(match word {
                    "ECDHE" | "ECDH" => named("ECDH"),
                    "DHE" | "DH" => named("DH"),
                    "ECDSA" => named("ECDSA"),
                    "DSS" => named("DSA"),
                    // It signs, and TLS decides with which padding.
                    "RSA" if at > 0 => named("RSA"),
                    _ => None,
                });
            }
            rest
        }
        None => name,
    };
    if rest.ends_with("CCM") || rest.ends_with("CCM_8") {
        out.extend(algorithms(rest)?);
        return Some(out);
    }
    let (with, digest) = rest.rsplit_once('_')?;
    let digest = hash(digest)?;
    if with == "NULL" {
        out.push(hmac(digest.name)?);
        return Some(out);
    }
    let cipher = algorithms(with)?;
    // A cipher that protects itself has no code, and the hash derives the keys.
    let is_whole = cipher
        .iter()
        .any(|one| one.primitive == Some("ae") || matches!(one.mode, Some("gcm" | "ccm")));
    out.extend(cipher);
    out.push(if is_whole { digest } else { hmac(digest.name)? });
    Some(out)
}

/// A word in OpenSSL's language for lists of ciphers.
pub(super) enum Word {
    /// These are on, and what goes with them is up to the program.
    Some(Algorithms),
    /// What this means depends on the version of the program.
    Group,
    /// It names nothing: an order, or a kind of key that has no algorithm.
    Nothing,
}

pub(super) fn cipher_word(word: &str) -> Option<Word> {
    if word.starts_with('@') {
        return Some(match word.starts_with("@SECLEVEL") || word == "@STRENGTH" {
            true => Word::Nothing,
            false => Word::Group,
        });
    }
    let word = word.to_ascii_uppercase();
    Some(match word.as_str() {
        "HIGH"
        | "MEDIUM"
        | "LOW"
        | "ALL"
        | "DEFAULT"
        | "COMPLEMENTOFDEFAULT"
        | "COMPLEMENTOFALL"
        | "EXP"
        | "EXPORT"
        | "FIPS"
        | "TLSV1.2"
        | "TLSV1.0"
        | "TLSV1"
        | "SSLV3"
        | "SUITEB128"
        | "SUITEB192"
        | "SUITEB128ONLY" => Word::Group,
        _ if word.starts_with("PROFILE=") => Word::Group,
        "ENULL" | "NULL" | "ANULL" | "PSK" | "KPSK" | "APSK" | "SRP" | "ASRP" | "KSRP" => {
            Word::Nothing
        }
        "AES" => Word::Some(all(&["AES"])),
        "AES128" => Word::Some(with("AES", size(128))),
        "AES256" => Word::Some(with("AES", size(256))),
        "AESGCM" => Word::Some(all(&["AES-GCM"])),
        "AESCCM" | "AESCCM8" => Word::Some(all(&["AES-CCM"])),
        "CHACHA20" => Word::Some(all(&["ChaCha20-Poly1305"])),
        "ECDHE" | "EECDH" | "KECDHE" | "KEECDH" | "ECDH" | "AECDH" => Word::Some(all(&["ECDH"])),
        "DHE" | "EDH" | "KDHE" | "KEDH" | "DH" | "ADH" => Word::Some(all(&["DH"])),
        "KRSA" => Word::Some(all(&["RSAES-PKCS1"])),
        "ARSA" | "RSA" => Word::Some(all(&["RSA"])),
        "ECDSA" | "AECDSA" => Word::Some(all(&["ECDSA"])),
        "DSS" | "ADSS" => Word::Some(all(&["DSA"])),
        "SHA" | "SHA1" => Word::Some(all(&["HMAC-SHA-1"])),
        "SHA256" => Word::Some(all(&["HMAC-SHA-256"])),
        "SHA384" => Word::Some(all(&["HMAC-SHA-384"])),
        "MD5" => Word::Some(all(&["HMAC-MD5"])),
        "3DES" | "DES" | "RC4" | "RC2" | "IDEA" | "SEED" | "CAMELLIA" | "ARIA" | "CAMELLIA128"
        | "CAMELLIA256" | "ARIA128" | "ARIA256" => Word::Some(algorithms(&word)?),
        _ => return None,
    })
}

/// A version of TLS, however it is written: `TLSv1.2`, `VersionTLS12`, `TLS_1_2`.
/// A number alone counts only where nothing else can be meant.
pub(in crate::crypto) fn version(name: &str, is_tls: bool) -> Option<&'static str> {
    let mut plain = plain(name);
    // Clouds put the year of a list of ciphers behind it.
    if let Some((before, year)) = name.rsplit_once('_') {
        if year.len() == 4 && year.starts_with("20") {
            plain = self::plain(before);
        }
    }
    let rest = plain.strip_prefix("VERSION").unwrap_or(&plain);
    let (is_named, rest) = match rest
        .strip_prefix("TLSV")
        .or_else(|| rest.strip_prefix("TLS"))
    {
        Some(rest) => (true, rest),
        None => (false, rest),
    };
    if !is_named {
        match rest {
            "SSLV2" | "SSL2" => return Some("SSL 2.0"),
            "SSLV3" | "SSL3" | "SSL30" => return Some("SSL 3.0"),
            "DTLSV1" => return Some("DTLS 1.0"),
            "DTLSV12" => return Some("DTLS 1.2"),
            "DTLSV13" => return Some("DTLS 1.3"),
            _ if !is_tls => return None,
            _ => {}
        }
    }
    let rest = rest.strip_prefix('V').unwrap_or(rest);
    Some(match rest {
        "1" | "10" => "1.0",
        "11" => "1.1",
        "12" => "1.2",
        "13" => "1.3",
        _ => return None,
    })
}

/// A key exchange of TLS, by the names the other readers use.
pub(super) fn group(name: &str) -> Option<&'static str> {
    if let Some(group) = go_curve(name) {
        return Some(group);
    }
    Some(match plain(name).as_str() {
        "X25519" => "X25519",
        "X448" => "X448",
        "X25519MLKEM768" => "X25519MLKEM768",
        "SECP256R1MLKEM768" | "P256MLKEM768" => "SecP256r1MLKEM768",
        "SECP384R1MLKEM1024" | "P384MLKEM1024" => "SecP384r1MLKEM1024",
        "X25519KYBER768DRAFT00" | "X25519KYBER768" => "X25519Kyber768Draft00",
        "BRAINPOOLP256R1TLS13" => "brainpoolP256r1tls13",
        "BRAINPOOLP384R1TLS13" => "brainpoolP384r1tls13",
        "BRAINPOOLP512R1TLS13" => "brainpoolP512r1tls13",
        // Those that TLS had before version 1.3.
        "SECT163K1" | "K163" => "sect163k1",
        "SECT163R1" => "sect163r1",
        "SECT163R2" | "B163" => "sect163r2",
        "SECT193R1" => "sect193r1",
        "SECT193R2" => "sect193r2",
        "SECT233K1" | "K233" => "sect233k1",
        "SECT233R1" | "B233" => "sect233r1",
        "SECT239K1" => "sect239k1",
        "SECT283K1" | "K283" => "sect283k1",
        "SECT283R1" | "B283" => "sect283r1",
        "SECT409K1" | "K409" => "sect409k1",
        "SECT409R1" | "B409" => "sect409r1",
        "SECT571K1" | "K571" => "sect571k1",
        "SECT571R1" | "B571" => "sect571r1",
        "SECP160K1" => "secp160k1",
        "SECP160R1" => "secp160r1",
        "SECP160R2" => "secp160r2",
        "SECP192K1" => "secp192k1",
        "SECP224K1" => "secp224k1",
        "FFDHE2048" => "ffdhe2048",
        "FFDHE3072" => "ffdhe3072",
        "FFDHE4096" => "ffdhe4096",
        "FFDHE6144" => "ffdhe6144",
        "FFDHE8192" => "ffdhe8192",
        "MLKEM512" => "MLKEM512",
        "MLKEM768" => "MLKEM768",
        "MLKEM1024" => "MLKEM1024",
        "CURVEP256" => "P-256",
        "CURVEP384" => "P-384",
        "CURVEP521" => "P-521",
        _ => return curve(name),
    })
}

/// Exported CurveID names in Go's crypto/tls documentation.
pub(super) fn go_curve(name: &str) -> Option<&'static str> {
    Some(match name.strip_prefix("tls.").unwrap_or(name) {
        "CurveP256" => "P-256",
        "CurveP384" => "P-384",
        "CurveP521" => "P-521",
        "X25519" => "X25519",
        "X25519MLKEM768" => "X25519MLKEM768",
        "SecP256r1MLKEM768" => "SecP256r1MLKEM768",
        "SecP384r1MLKEM1024" => "SecP384r1MLKEM1024",
        "MLKEM1024" => "MLKEM1024",
        _ => return None,
    })
}

/// The versions that a ready-made policy of a cloud allows, where its name says
/// so in the cloud's own documentation. Its ciphers aren't known here.
pub(super) fn policy(name: &str) -> Option<&'static [&'static str]> {
    if let Some(rest) = name.strip_prefix("ELBSecurityPolicy-") {
        return Some(match rest {
            _ if rest.starts_with("TLS13-1-3-") => &["1.3"],
            _ if rest.starts_with("TLS13-1-2-") => &["1.2", "1.3"],
            _ if rest.starts_with("TLS13-1-1-") => &["1.1", "1.2", "1.3"],
            _ if rest.starts_with("TLS13-1-0-") => &["1.0", "1.1", "1.2", "1.3"],
            _ if rest.starts_with("TLS-1-2-") || rest.starts_with("FS-1-2-") => &["1.2"],
            _ if rest.starts_with("TLS-1-1-") || rest.starts_with("FS-1-1-") => &["1.1", "1.2"],
            "2016-08" | "2015-05" | "FS-2018-06" => &["1.0", "1.1", "1.2"],
            _ => return None,
        });
    }
    Some(match version(name, false)? {
        "1.0" => &["1.0"],
        "1.1" => &["1.1"],
        "1.2" => &["1.2"],
        "1.3" => &["1.3"],
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn told(found: Option<Algorithms>) -> String {
        let names = found.into_iter().flatten().map(Algorithm::full_name);
        names.collect::<Vec<_>>().join(" ")
    }

    #[test]
    fn names_from_many_programs() {
        for (name, expected) in [
            ("AES-256-GCM", "AES-GCM-256"),
            ("aes-128-cbc", "AES-CBC-128"),
            ("AES_256_CBC_HMAC_SHA256", "AES-CBC-256 HMAC-SHA-256"),
            ("aes-xts-plain64", "AES-XTS"),
            ("AES256", "AES-256"),
            ("aes", "AES"),
            ("aes-cbc/pad:pkcs", "AES-CBC"),
            ("des-ede3-cbc", "3DES-CBC"),
            ("DES", "DES"),
            ("bf-cbc", "Blowfish-CBC"),
            ("chacha20-poly1305", "ChaCha20-Poly1305"),
            ("sha256", "SHA-256"),
            ("SHA2_256", ""),
            ("HmacSHA256", "HMAC-SHA-256"),
            ("hmacWithSHA512", "HMAC-SHA-512"),
            ("RS256", "RSASSA-PKCS1 SHA-256"),
            ("ES384", "ECDSA-P-384 SHA-384"),
            ("A256GCM", "AES-GCM-256"),
            ("SHA256WithRSA", "RSASSA-PKCS1 SHA-256"),
            ("SHA256WITHECDSA", "ECDSA SHA-256"),
            ("ecdsa-with-SHA384", "ECDSA SHA-384"),
            ("RSASSA_PSS_SHA_256", "RSASSA-PSS SHA-256"),
            ("RSA_SIGN_PKCS1_4096_SHA512", "RSASSA-PKCS1-4096 SHA-512"),
            ("EC_SIGN_P256_SHA256", "ECDSA-P-256 SHA-256"),
            ("RSAES_OAEP_SHA_256", "RSAES-OAEP SHA-256"),
            ("RSA_2048", "RSA-2048"),
            ("RSA", "RSA"),
            ("rsa:4096", "RSA-4096"),
            ("ECC_NIST_P384", "EC-P-384"),
            ("ECC_SECG_P256K1", "EC-secp256k1"),
            ("EC_prime256v1", "EC-P-256"),
            ("ECDSA", "ECDSA"),
            ("ECDSA_P256", "ECDSA-P-256"),
            ("SYMMETRIC_DEFAULT", "AES-GCM-256"),
            ("HMAC_384", "HMAC-SHA-384"),
            ("ML_DSA_65", "ML-DSA-65"),
            ("argon2id", "Argon2"),
            ("scram-sha-256", "PBKDF2-SHA-256 HMAC-SHA-256"),
            ("PBKDF2WithHmacSHA256", "PBKDF2-SHA-256"),
            ("aes-256-gcm-siv", ""),
            ("round-robin", ""),
            ("256", ""),
            ("rsa-key.pem", ""),
            ("AES everywhere", ""),
            ("desc", ""),
            ("design", ""),
            ("bf", ""),
            ("", ""),
        ] {
            assert_eq!(told(algorithms(name)), expected, "{name}");
        }
    }

    #[test]
    fn names_of_ssh() {
        for (name, expected) in [
            ("curve25519-sha256@libssh.org", "X25519 SHA-256"),
            ("diffie-hellman-group16-sha512", "DH-4096 SHA-512"),
            ("aes256-gcm@openssh.com", "AES-GCM-256"),
            ("aes128-ctr", "AES-CTR-128"),
            ("rijndael-cbc@lysator.liu.se", "AES-CBC"),
            ("chacha20-poly1305@openssh.com", "ChaCha20-Poly1305"),
            ("hmac-sha2-256-etm@openssh.com", "HMAC-SHA-256"),
            ("hmac-sha1-96", "HMAC-SHA-1"),
            ("umac-128-etm@openssh.com", "UMAC"),
            ("ssh-ed25519-cert-v01@openssh.com", "Ed25519"),
            ("rsa-sha2-512", "RSASSA-PKCS1 SHA-512"),
            ("sntrup761x25519-sha512", "sntrup761 X25519 SHA-512"),
            ("made-up", ""),
        ] {
            assert_eq!(told(ssh_any(name)), expected, "{name}");
        }
    }

    #[test]
    fn suites_are_taken_apart() {
        for (name, expected) in [
            (
                "ECDHE-RSA-AES128-GCM-SHA256",
                "ECDH RSA AES-GCM-128 SHA-256",
            ),
            ("TLS_AES_256_GCM_SHA384", "AES-GCM-256 SHA-384"),
            (
                "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305",
                "ECDH ECDSA ChaCha20-Poly1305 SHA-256",
            ),
            ("AES128-SHA", "RSAES-PKCS1 AES-CBC-128 HMAC-SHA-1"),
            ("DES-CBC3-SHA", "RSAES-PKCS1 3DES-CBC HMAC-SHA-1"),
            ("RC4-MD5", "RSAES-PKCS1 RC4-128 HMAC-MD5"),
            ("SSL_RSA_WITH_RC4_128_MD5", "RSAES-PKCS1 RC4-128 HMAC-MD5"),
        ] {
            assert_eq!(told(suite(name).map(|suite| suite.1)), expected, "{name}");
        }
        for (iana, _) in SUITES {
            assert!(parts(iana).is_some_and(|parts| !parts.is_empty()), "{iana}");
        }
        assert!(suite("ECDHE-RSA-AES128").is_none());
    }

    #[test]
    fn versions_in_many_spellings() {
        for (name, is_tls, expected) in [
            ("TLSv1.2", false, Some("1.2")),
            ("VersionTLS13", false, Some("1.3")),
            ("TLS_1_1", false, Some("1.1")),
            ("TLSV1_2", false, Some("1.2")),
            ("TLSv1", false, Some("1.0")),
            ("TLSv1.2_2021", false, Some("1.2")),
            ("TLSv1_2016", false, Some("1.0")),
            ("SSLv3", false, Some("SSL 3.0")),
            ("1.2", true, Some("1.2")),
            ("1.2", false, None),
            ("2.0", true, None),
            ("tls", true, None),
        ] {
            assert_eq!(version(name, is_tls), expected, "{name}");
        }
    }
}
