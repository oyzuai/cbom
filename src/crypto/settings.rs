//! Text files: settings, scripts and lists. What a setting means depends on the
//! program that reads it, so a text that names cryptography is reported as not
//! read, and one that doesn't has nothing to report. Certificates and keys in
//! it are found as in any other file.

use super::{material, Cryptography, Evidence, File, Occurrence};

/// Enough of a file to tell text from other bytes.
const SAMPLE: usize = 8 << 10;

/// Words that settings use only for cryptography.
const WORDS: &[&str] = &[
    "3des",
    "aes",
    "aes128",
    "aes256",
    "arcfour",
    "bcrypt",
    "blowfish",
    "chacha20",
    "cipher",
    "ciphers",
    "ciphersuite",
    "ciphersuites",
    "curve25519",
    "des3",
    "desede",
    "dhparam",
    "dsa",
    "ecdh",
    "ecdhe",
    "ecdsa",
    "ed25519",
    "encryption",
    "hmac",
    "hmacsha256",
    "hs256",
    "keystore",
    "kexalgorithms",
    "md5",
    "ml-kem",
    "mlkem",
    "mlkem768",
    "openssl",
    "pbkdf2",
    "rc4",
    "rs256",
    "rsa",
    "scrypt",
    "sha1",
    "sha256",
    "sha384",
    "sha512",
    "ssl",
    "sslv3",
    "tls",
    "tlsv1",
    "truststore",
];

pub(super) fn is_text(bytes: &[u8]) -> bool {
    let sample = &bytes[..bytes.len().min(SAMPLE)];
    if sample.contains(&0) {
        return false;
    }
    match std::str::from_utf8(sample) {
        Ok(_) => true,
        // Cut in the middle of a letter.
        Err(error) => error.valid_up_to() + 4 > sample.len() && sample.len() == SAMPLE,
    }
}

pub(super) fn read(into: &mut Cryptography, file: &File) {
    let mut named = None;
    // The body of a key can spell a word by chance.
    let mut inside = false;
    for line in file.bytes.split(|byte| *byte == b'\n') {
        if inside || has(line, b"-----BEGIN ") {
            inside = !has(line, b"-----END ");
            continue;
        }
        if let Some((algorithm, comment)) = material::ssh_key(line) {
            into.found(
                algorithm,
                None,
                Occurrence {
                    evidence: Evidence::Certificate,
                    location: file.path.to_owned(),
                    symbol: comment.clone(),
                    caller: None,
                },
            );
            material::key(into, file, &algorithm.full_name(), "public-key", false);
        } else if named.is_none() {
            named = word(line);
        }
    }
    if named.is_some() {
        into.missed(
            file.path,
            "is text that names cryptography, and what it sets is not read yet",
        );
    }
}

fn has(line: &[u8], wanted: &[u8]) -> bool {
    line.windows(wanted.len()).any(|window| window == wanted)
}

/// The first word for cryptography. A digest next to its algorithm's name, as
/// in `sha256:0a1b`, says which file is meant and uses nothing.
fn word(line: &[u8]) -> Option<&'static str> {
    let part = |byte: &u8| byte.is_ascii_alphanumeric();
    let mut at = 0;
    while at < line.len() {
        let start = at + line[at..].iter().position(part)?;
        let end = line[start..]
            .iter()
            .position(|byte| !part(byte))
            .map_or(line.len(), |length| start + length);
        at = end;
        let known = WORDS
            .iter()
            .find(|word| word.as_bytes().eq_ignore_ascii_case(&line[start..end]));
        let Some(known) = known else { continue };
        let after = &line[end..line.len().min(end + 3)];
        let digest = matches!(*known, "md5" | "sha1" | "sha256" | "sha384" | "sha512")
            && (after.contains(&b':') || after.starts_with(b"-") || after.starts_with(b"="));
        if !digest {
            return Some(known);
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::word;

    #[test]
    fn settings_are_told_from_digests() {
        for (line, expected) in [
            ("ssl_ciphers HIGH:!aNULL;", Some("ssl")),
            ("server.ssl.key-store-type=PKCS12", Some("ssl")),
            ("SSLProtocol: TLSv1", Some("tlsv1")),
            ("algorithm: SHA256", Some("sha256")),
            ("image: app@sha256:0a1b2c", None),
            ("\"sha512\": \"sha512-AbC==\"", None),
            ("the rsaquo of a page", None),
            ("name: hello", None),
        ] {
            assert_eq!(word(line.as_bytes()), expected, "{line}");
        }
    }
}
