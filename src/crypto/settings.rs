//! Text files: settings, scripts and lists. What a setting means depends on the
//! program that reads it, so a text that names cryptography is reported as not
//! read, and one that doesn't has nothing to report. Certificates and keys in
//! it are found as in any other file.

use super::{material, Cryptography, Evidence, File, Occurrence};
use aho_corasick::AhoCorasick;
use std::sync::LazyLock;

/// Words that are only used for cryptography, also with more behind them:
/// `sha256sum`, `hmacsha1`, `aes256gcm`.
const STARTS: &[&str] = &[
    "a128gcm",
    "a192gcm",
    "a256gcm",
    "a128cbc",
    "a192cbc",
    "a256cbc",
    "a128kw",
    "a192kw",
    "a256kw",
    "aes128",
    "aes192",
    "aes256",
    "aescbc",
    "aesgcm",
    "arcfour",
    "argon2",
    "bcrypt",
    "blake2",
    "blake3",
    "blowfish",
    "boringssl",
    "brainpool",
    "camellia",
    "cast5",
    "chacha20",
    "ciphersuite",
    "curve25519",
    "curve448",
    "des3",
    "desede",
    "descbc",
    "desecb",
    "dhparam",
    "diffiehellman",
    "dilithium",
    "ecdh",
    "ecdsa",
    "ed25519",
    "ed448",
    "gnutls",
    "hkdf",
    "hmac",
    "hostkeyalg",
    "ipsec",
    "kexalgorithms",
    "keystore",
    "kyber",
    "libressl",
    "libsodium",
    "md2with",
    "md4",
    "md5",
    "mldsa",
    "mlkem",
    "openpgp",
    "openssl",
    "pbes",
    "pbewith",
    "pbkdf",
    "pkcs",
    "poly1305",
    "prime256v1",
    "pubkeyacc",
    "ripemd",
    "rsaencryption",
    "rsaes",
    "rsassa",
    "salsa20",
    "scrypt",
    "secp",
    "sect163",
    "sect193",
    "sect233",
    "sect239",
    "sect283",
    "sect409",
    "sect571",
    "sha1",
    "sha2",
    "sha3",
    "sha512",
    "shake128",
    "shake256",
    "slhdsa",
    "sntrup",
    "sphincs",
    "sslv",
    "tlsv",
    "tripledes",
    "truststore",
    "twofish",
    "wireguard",
    "x25519",
    "x448",
    "xchacha20",
    "xsalsa20",
];
/// Words that mean something else as the beginning of a longer one.
const WHOLE: &[&str] = &[
    "3des",
    "aes",
    "cipher",
    "ciphers",
    "crypto",
    "cryptography",
    "decrypt",
    "decryption",
    "des",
    "dhe",
    "dsa",
    "ecdhe",
    "ecies",
    "eddsa",
    "encrypt",
    "encryption",
    "es256",
    "es256k",
    "es384",
    "es512",
    "gost",
    "gpg",
    "gpg2",
    "hs256",
    "hs384",
    "hs512",
    "jks",
    "jwe",
    "jws",
    "p12",
    "pfx",
    "pgp",
    "ps256",
    "ps384",
    "ps512",
    "rc2",
    "rc4",
    "rc5",
    "rc6",
    "rs256",
    "rs384",
    "rs512",
    "rsa",
    "sha",
    "sm2",
    "sm3",
    "sm4",
    "ssl",
    "tls",
    "whirlpool",
    "x509",
];

/// All words by their first two letters or digits, and whether more may follow.
static WORDS: LazyLock<Vec<Vec<(&str, bool)>>> = LazyLock::new(|| {
    let mut words = vec![Vec::new(); LETTERS * LETTERS];
    let whole = WHOLE.iter().map(|word| (*word, false));
    for (word, longer) in STARTS.iter().map(|word| (*word, true)).chain(whole) {
        let (first, second) = (word.as_bytes()[0], word.as_bytes()[1]);
        words[pair(first, second).expect("words have letters and digits")].push((word, longer));
    }
    words
});

const LETTERS: usize = 36;

/// The number of each letter and digit, or one that is too high.
const NUMBERS: [u8; 256] = {
    let mut numbers = [u8::MAX; 256];
    let mut byte = 0;
    while byte < 128 {
        numbers[byte] = match byte as u8 {
            digit @ b'0'..=b'9' => digit - b'0',
            letter @ b'a'..=b'z' => letter - b'a' + 10,
            letter @ b'A'..=b'Z' => letter - b'A' + 10,
            _ => u8::MAX,
        };
        byte += 1;
    }
    numbers
};

fn pair(first: u8, second: u8) -> Option<usize> {
    let number = |byte: u8| usize::from(NUMBERS[usize::from(byte)]);
    let (first, second) = (number(first), number(second));
    (first < LETTERS && second < LETTERS).then_some(first * LETTERS + second)
}

/// Text to its end, in any of the ways to write letters that are not ASCII.
pub(super) fn is_text(bytes: &[u8]) -> bool {
    let odd = |byte: &u8| matches!(byte, 0..=8 | 0x0e..=0x1a | 0x1c..=0x1f | 0x7f);
    if bytes.iter().any(odd) {
        return false;
    }
    std::str::from_utf8(bytes).is_ok()
        || bytes.iter().filter(|byte| !byte.is_ascii()).count() < bytes.len() / 8
}

pub(super) fn read(into: &mut Cryptography, file: &File, marks: &material::Marks) {
    let mut named = None;
    // The body of a key can spell a word by chance.
    let mut inside = false;
    for line in file.bytes.split(|byte| *byte == b'\n') {
        // The shortest word has three letters.
        if line.len() < 3 && !inside {
            continue;
        }
        let key = marks.ssh.then(|| material::ssh_key(line)).flatten();
        if let Some((algorithm, comment)) = key {
            into.found(
                algorithm,
                None,
                Occurrence {
                    evidence: Evidence::Certificate,
                    location: file.path.to_owned(),
                    line: None,
                    symbol: comment.clone(),
                    caller: None,
                    source: None,
                },
            );
            material::key(into, file, &algorithm.full_name(), "public-key", false);
        } else if named.is_some() {
            if !marks.ssh {
                break;
            }
        } else if !marks.pem {
            named = word(line);
        } else {
            outside(line, &mut inside, |part| {
                named = named.or_else(|| word(part))
            });
        }
    }
    if named.is_some() {
        into.missed(
            file.path,
            "is text that names cryptography, and what it sets is not read yet",
        );
    }
}

/// What of a line is not part of a certificate or key. They can begin and end
/// in the middle of one, and one that never ends must not hide what follows.
fn outside(line: &[u8], inside: &mut bool, mut part: impl FnMut(&[u8])) {
    // Most lines are short or have no such mark.
    static FIND: LazyLock<[AhoCorasick; 3]> =
        LazyLock::new(|| ["-----BEGIN ", "-----END ", "-----"].map(|text| crate::finder(&[text])));
    let [begin, end, dashes] = &*FIND;
    let find = |text: &AhoCorasick, rest: &[u8]| {
        let found = (rest.len() >= 5).then(|| text.find(rest))?;
        found.map(|found| (found.start(), found.end()))
    };
    let mut rest = line;
    loop {
        let Some((at, behind)) = find(if *inside { end } else { begin }, rest) else {
            *inside &= is_body(rest);
            if !*inside {
                part(rest);
            }
            return;
        };
        if !*inside {
            part(&rest[..at]);
        }
        rest = &rest[behind..];
        let label = find(dashes, rest).map_or(0, |(_, behind)| behind);
        rest = &rest[label..];
        *inside = !*inside;
    }
}

/// A line within a certificate or key.
fn is_body(line: &[u8]) -> bool {
    let line = line.trim_ascii();
    [&b"Proc-Type:"[..], b"DEK-Info:"]
        .iter()
        .any(|start| line.starts_with(start))
        || line
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || b"+/=".contains(byte))
}

/// More than the longest word has.
const LONGEST: usize = 20;

/// The first word for cryptography. It is written in many ways: `SHA-256`,
/// `sha_256`, `SHA 256`, `useSha256`. A digest next to its algorithm's name, as
/// in `sha256:0a1b`, says which file is meant and uses nothing.
pub(super) fn word(line: &[u8]) -> Option<&'static str> {
    let mut at = 0;
    while at < line.len() {
        let begins = line[at].is_ascii_alphanumeric()
            && (at == 0 || !line[at - 1].is_ascii_alphanumeric() || is_hump(line, at));
        if begins {
            if let Some((word, end)) = word_at(line, at) {
                match digest(word, &line[end..]) {
                    Some(length) => {
                        at = end + length;
                        continue;
                    }
                    None => return Some(word),
                }
            }
        }
        at += 1;
    }
    None
}

/// Where a new word starts without anything between: `useSha`.
fn is_hump(line: &[u8], at: usize) -> bool {
    line[at].is_ascii_uppercase() && line[at - 1].is_ascii_lowercase()
}

/// The word that starts here, and where it ends in the line.
fn word_at(line: &[u8], start: usize) -> Option<(&'static str, usize)> {
    let is_between = |byte: &u8| matches!(byte, b'-' | b'_' | b' ' | b'.' | b'/');
    let second = match line.get(start + 1)? {
        between if is_between(between) => line.get(start + 2)?,
        letter => letter,
    };
    let words = &WORDS[pair(line[start], *second)?];
    if words.is_empty() {
        return None;
    }
    let mut letters = [0; LONGEST];
    // Where in the line each letter ends, and whether the word may end there.
    let mut ends = [(0, false); LONGEST];
    let (mut count, mut at) = (0, start);
    while count < LONGEST && at < line.len() {
        letters[count] = line[at].to_ascii_lowercase();
        at += 1;
        let next = line.get(at).copied().unwrap_or(b' ');
        let number = line[at - 1].is_ascii_alphabetic() && next.is_ascii_digit();
        let ends_here =
            !next.is_ascii_alphanumeric() || number || is_hump(line, at.min(line.len() - 1));
        ends[count] = (at, ends_here);
        count += 1;
        if is_between(&next) {
            at += 1;
        }
        if !line.get(at).is_some_and(u8::is_ascii_alphanumeric) {
            break;
        }
    }
    let known = words.iter().find(|(word, longer)| {
        letters[..count].starts_with(word.as_bytes())
            && (*longer || ends[word.len() - 1].1)
            // In small letters it is a word of several languages.
            && (*word != "des" || line[start..].starts_with(b"DES"))
    });
    // The rest of the number belongs to it: `sha2` is found in `sha256`.
    known.map(|(word, _)| {
        let mut end = ends[word.len() - 1].0;
        while line.get(end).is_some_and(u8::is_ascii_digit) {
            end += 1;
        }
        (*word, end)
    })
}

/// How long the digest after the name of its algorithm is, if there is one.
fn digest(word: &str, rest: &[u8]) -> Option<usize> {
    if !word.starts_with("sha") && word != "md5" {
        return None;
    }
    let before = rest
        .iter()
        .take_while(|byte| b"\"' :=-".contains(byte))
        .count();
    if before == 0 || before > 4 {
        return None;
    }
    let value = &rest[before..];
    let part = |byte: &&u8| byte.is_ascii_alphanumeric() || b"+/=-_".contains(byte);
    let value = &value[..value.iter().take_while(part).count()];
    let is_digest = value.len() >= 6 && value.iter().all(u8::is_ascii_hexdigit)
        || value.ends_with(b"=")
        || value.len() >= 40;
    is_digest.then_some(before + value.len())
}

#[cfg(test)]
mod tests {
    use super::word;

    #[test]
    fn settings_are_told_from_digests() {
        for (line, expected) in [
            ("ssl_ciphers HIGH:!aNULL;", Some("ssl")),
            ("server.ssl.key-store-type=PKCS12", Some("ssl")),
            ("SSLProtocol: TLSv1", Some("tlsv")),
            ("algorithm: SHA256", Some("sha2")),
            ("image: app@sha256:0a1b2c", None),
            ("\"sha512\": \"sha512-AbC==\"", None),
            ("\"integrity\": \"sha1-2jmj7l5rSw0yVb/vlWAYkK/YBwk=\"", None),
            ("the rsaquo of a page", None),
            ("algorithm: SHA-256", Some("sha2")),
            ("digest = sha_256", Some("sha2")),
            ("uses SHA 256 for it", Some("sha2")),
            ("mac: HmacSHA1", Some("hmac")),
            ("exchange: x25519", Some("x25519")),
            ("alg=ES256", Some("es256")),
            ("enc: A256GCM", Some("a256gcm")),
            ("sha224", Some("sha2")),
            ("hash: argon2id", Some("argon2")),
            ("echo x | sha256sum", Some("sha2")),
            ("gpg --sign file", Some("gpg")),
            ("hashlib.new(\"ripemd160\")", Some("ripemd")),
            ("HashAlgorithm::Create(\"SHA-1\")", Some("sha1")),
            ("AES-256-GCM", Some("aes256")),
            ("useAes: true", Some("aes")),
            ("rsa2048", Some("rsa")),
            ("le nom des sections", None),
            ("algorithm=DES", Some("des")),
            ("cipher: des-cbc", Some("cipher")),
            ("mode: des-cbc", Some("descbc")),
            ("SHA256:", Some("sha2")),
            ("name: hello", None),
        ] {
            assert_eq!(word(line.as_bytes()), expected, "{line}");
        }
    }
}
