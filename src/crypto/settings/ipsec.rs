//! Public key and authentication settings shared by the IPsec readers.

use super::{
    super::{
        algorithms::{hash, named, size, Algorithm},
        material, Evidence,
    },
    meaning::{is_open, Reader, CHOSEN, LEFT, TOO_MUCH, UNKNOWN},
};
use crate::{mark, turned};

const MAX_KEY_TEXT: usize = 32 << 10;
static CONFIG: [u8; 10] = turned(b"ipsec.conf");
static CONNECTION: [u8; 4] = turned(b"conn");
static AUTH: [u8; 6] = turned(b"authby");
static OWN_AUTH: [u8; 4] = turned(b"auth");
static OWN_AUTH_SECOND: [u8; 5] = turned(b"auth2");
static RSA: [u8; 9] = turned(b"rsasigkey");
static ECDSA: [u8; 8] = turned(b"ecdsakey");
static SIG: [u8; 6] = turned(b"sigkey");
static PUBLIC: [u8; 6] = turned(b"pubkey");
static IDENTIFIER: [u8; 5] = turned(b"ckaid");
static CERTIFICATE: [u8; 4] = turned(b"cert");
static CERTIFICATE_SECOND: [u8; 5] = turned(b"cert2");

pub(super) fn is_config(name: &str) -> bool {
    name.as_bytes().eq_ignore_ascii_case(&mark(&CONFIG))
}

/// `conn NAME`, which starts the settings of a connection.
pub(super) fn is_connection(row: &str) -> bool {
    if row.starts_with([' ', '\t']) {
        return false;
    }
    let Some((word, name)) = row.split_once([' ', '\t']) else {
        return false;
    };
    if word.as_bytes() != mark(&CONNECTION) {
        return false;
    }
    let name = name.trim_start_matches([' ', '\t']);
    if let Some(quoted) = name.strip_prefix('"') {
        let mut letters = quoted.char_indices();
        while let Some((at, letter)) = letters.next() {
            match letter {
                '\\' => {
                    letters.next();
                }
                '"' => {
                    let tail = quoted[at + 1..].trim_start();
                    return at != 0 && (tail.is_empty() || tail.starts_with('#'));
                }
                _ => {}
            }
        }
        return false;
    }
    let mut words = name.split_whitespace();
    words.next().is_some_and(|name| {
        name.bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"%-_.".contains(&byte))
    }) && words.next().is_none_or(|word| word.starts_with('#'))
}

pub(super) fn has_connections(text: &str) -> bool {
    text.trim_start_matches('\u{feff}')
        .lines()
        .any(is_connection)
}

enum Field {
    Rsa,
    Ecdsa,
    Signature,
    Public,
    Identifier,
    Certificate,
    Auth,
}

fn field(name: &str) -> Option<Field> {
    let name = name.as_bytes();
    if name.eq_ignore_ascii_case(&mark(&AUTH)) {
        return Some(Field::Auth);
    }
    let suffix = [b"left".as_slice(), b"right"]
        .into_iter()
        .find_map(|side| {
            let (prefix, rest) = name.split_at_checked(side.len())?;
            prefix.eq_ignore_ascii_case(side).then_some(rest)
        })?;
    [
        (mark(&OWN_AUTH).as_slice(), Field::Auth),
        (mark(&OWN_AUTH_SECOND).as_slice(), Field::Auth),
        (mark(&RSA).as_slice(), Field::Rsa),
        (mark(&ECDSA).as_slice(), Field::Ecdsa),
        (mark(&SIG).as_slice(), Field::Signature),
        (mark(&PUBLIC).as_slice(), Field::Public),
        (mark(&IDENTIFIER).as_slice(), Field::Identifier),
        (mark(&CERTIFICATE).as_slice(), Field::Certificate),
        (mark(&CERTIFICATE_SECOND).as_slice(), Field::Certificate),
    ]
    .into_iter()
    .find_map(|(name, field)| suffix.eq_ignore_ascii_case(name).then_some(field))
}

pub(super) fn recognizes(name: &str) -> bool {
    field(name).is_some()
}

pub(super) fn setting(reader: &mut Reader, name: &str, value: &str, line: u32) -> bool {
    let Some(field) = field(name) else {
        return false;
    };
    if value.len() > MAX_KEY_TEXT || reader.file.budget.spend(8 * value.len()).is_none() {
        reader.missed(name, line, TOO_MUCH);
    } else if is_open(value) {
        reader.missed(name, line, CHOSEN);
    } else {
        match field {
            Field::Auth => authentication(reader, name, value, line),
            Field::Identifier => reader.missed(name, line, "refers to a key by its identifier"),
            Field::Certificate => reader.missed(name, line, "refers to a certificate"),
            Field::Ecdsa => {
                reader.missed(name, line, "has a public key whose encoding is not read")
            }
            _ => key(reader, field, name, value, line),
        }
    }
    true
}

fn authentication(reader: &mut Reader, name: &str, value: &str, line: u32) {
    let peer = !name.as_bytes().eq_ignore_ascii_case(&mark(&AUTH));
    for method in value
        .split(',')
        .flat_map(|method| method.trim().split(move |ch| !peer && ch == ' '))
    {
        if let Some((algorithm, digests)) = auth_constraint(method).filter(|_| peer) {
            reader.set(&[algorithm.for_signature()], name, line);
            for digest in digests
                .into_iter()
                .flat_map(|list| list.split('-'))
                .filter_map(hash)
            {
                reader.set(&[digest.for_signature()], name, line);
            }
            continue;
        }
        const SHA2: &[&str] = &["SHA-256", "SHA-384", "SHA-512"];
        let (algorithm, digests): (&str, &[&str]) = match method {
            "rsa" | "rsasig" | "xauthrsasig" => ("RSA", &[]),
            "ecdsa" | "ecdsasig" => ("ECDSA", &[]),
            "ecdsa-sha2" if !peer => ("ECDSA", SHA2),
            "ecdsa-sha2_256" => ("ECDSA", &["SHA-256"]),
            "ecdsa-sha2_384" => ("ECDSA", &["SHA-384"]),
            "ecdsa-sha2_512" => ("ECDSA", &["SHA-512"]),
            "eddsa" => ("EdDSA", &[]),
            "rsa-sha1" => ("RSASSA-PKCS1", &["SHA-1"]),
            "rsa-sha2" if !peer => ("RSASSA-PSS", SHA2),
            "rsa-sha2" | "rsa-sha2_256" => ("RSASSA-PSS", &["SHA-256"]),
            "rsa-sha2_384" => ("RSASSA-PSS", &["SHA-384"]),
            "rsa-sha2_512" => ("RSASSA-PSS", &["SHA-512"]),
            "never" | "null" | "psk" | "secret" | "xauthpsk" => continue,
            _ => {
                reader.missed(name, line, UNKNOWN);
                continue;
            }
        };
        if !peer && digests.is_empty() && matches!(algorithm, "RSA" | "ECDSA") {
            reader.missed(name, line, LEFT);
        }
        if let Some(algorithm) = named(algorithm) {
            for digest in digests.iter().filter_map(|digest| named(digest)) {
                reader.set(&[digest.for_signature()], name, line);
            }
            reader.set(
                &[Algorithm {
                    primitive: Some("signature"),
                    ..algorithm.for_signature()
                }],
                name,
                line,
            );
        } else {
            reader.missed(name, line, UNKNOWN);
        }
    }
}

fn auth_constraint(method: &str) -> Option<(Algorithm, Option<&str>)> {
    let method = method.strip_prefix("ike:").unwrap_or(method);
    let (kind, constraint) = method.split_once('-')?;
    if kind == "rsa/pss" {
        let (strength, digests) = match constraint.split_once('-') {
            Some((strength, digests)) if strength.bytes().all(|b| b.is_ascii_digit()) => {
                (Some(size(strength.parse().ok()?)?), digests)
            }
            _ => (None, constraint),
        };
        let known = digests.split('-').all(|name| {
            matches!(
                name,
                "sha1"
                    | "sha224"
                    | "sha256"
                    | "sha384"
                    | "sha512"
                    | "sha3_224"
                    | "sha3_256"
                    | "sha3_384"
                    | "sha3_512"
            )
        });
        return known.then_some((named("RSASSA-PSS")?.with(strength), Some(digests)));
    }
    let (strength, digests) = match constraint.split_once('-') {
        Some((strength, digests)) => (strength, Some(digests)),
        None => (constraint, None),
    };
    if !matches!(kind, "rsa" | "ecdsa")
        || strength.is_empty()
        || !strength.bytes().all(|b| b.is_ascii_digit())
        || digests.is_some_and(|list| {
            !list.split('-').all(|name| {
                matches!(name, "sha1" | "sha256" | "sha384" | "sha512")
                    || kind == "rsa" && name == "sha224"
            })
        })
    {
        return None;
    }
    let key = &method[..kind.len() + 1 + strength.len()];
    let algorithms = super::names::algorithms(key)?;
    let [algorithm] = algorithms.as_slice() else {
        return None;
    };
    let algorithm = if kind == "rsa" && digests.is_some() {
        named("RSASSA-PKCS1")?.with(algorithm.parameter)
    } else {
        Algorithm {
            primitive: Some("signature"),
            ..*algorithm
        }
    };
    Some((algorithm, digests))
}

fn key(reader: &mut Reader, field: Field, name: &str, value: &str, line: u32) {
    match value {
        "%none" => return,
        "%cert" => return reader.missed(name, line, "takes the public key from a certificate"),
        "%dns" | "%dnsonload" | "%dnsondemand" => {
            return reader.missed(name, line, "takes the public key from DNS");
        }
        _ => {}
    }
    let Some((algorithm, exact_bits)) = public_key(field, value) else {
        return reader.missed(
            name,
            line,
            "has a public key or reference whose value could not be read",
        );
    };
    let label = exact_bits.map_or_else(
        || algorithm.full_name(),
        |bits| format!("{}-{bits}", algorithm.name),
    );
    reader.set(&[algorithm], name, line);
    let at = reader.place(name, line, Evidence::Config);
    let entry = if reader.flat {
        reader.next_key += 1;
        reader.next_key
    } else {
        0
    };
    material::key_at(reader.into, &label, "public-key", false, at, entry);
}

fn public_key(field: Field, value: &str) -> Option<(Algorithm, Option<i32>)> {
    let (format, text) = value.split_once(':').unwrap_or(("", value));
    let bytes = decode(text)?;
    let rsa = matches!(field, Field::Rsa);
    let parsed = match format {
        "dns" => dns_rsa(&bytes),
        "ssh" => material::ssh_public_algorithm(&bytes),
        "" if rsa => dns_rsa(&bytes),
        "" => material::der_public_algorithm(&bytes),
        _ => None,
    }?;
    (!rsa || parsed.0.name == "RSA" || parsed.0.name == "RSASSA-PSS").then_some(parsed)
}

fn decode(text: &str) -> Option<Vec<u8>> {
    if let Some(text) = text.strip_prefix("0s") {
        let digits = text.trim_end_matches('=');
        let padding = text.len() - digits.len();
        if digits.is_empty()
            || digits.len() % 4 == 1
            || padding > 2
            || padding != 0 && !text.len().is_multiple_of(4)
            || !digits
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"+/".contains(&byte))
        {
            return None;
        }
        material::base64(text.as_bytes())
    } else {
        let hex = text.strip_prefix("0x")?;
        let (pairs, rest) = hex.as_bytes().as_chunks::<2>();
        if !rest.is_empty() || !hex.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return None;
        }
        pairs
            .iter()
            .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
            .collect()
    }
}

/// RFC 3110's exponent length, exponent and modulus.
fn dns_rsa(bytes: &[u8]) -> Option<(Algorithm, Option<i32>)> {
    let (first, rest) = bytes.split_first()?;
    let (length, key) = if *first == 0 {
        let (length, key) = rest.split_first_chunk::<2>()?;
        let length = usize::from(u16::from_be_bytes(*length));
        (length > 255).then_some((length, key))?
    } else {
        (usize::from(*first), rest)
    };
    let (exponent, modulus) = key.split_at_checked(length)?;
    let bits = material::checked_rsa_public_bits(modulus, exponent)?;
    Some((named("RSA")?.with(size(bits)), Some(bits)))
}
