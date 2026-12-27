//! Ways to get a key from a secret that a program writes out itself. They are little
//! more than a hash in a loop, so no number in them says which one it is. What they are
//! called does, where they take a hash as well.

/// What is in a name, in small letters without what is between words.
const NAMES: &[(&str, &str)] = &[
    ("ansix963", "ANSI X9.63 KDF"),
    ("concatenationkdf", "ConcatKDF"),
    ("concatkdf", "ConcatKDF"),
    ("evpbytestokey", "EVP_BytesToKey"),
    ("hkdf", "HKDF"),
    ("kbkdf", "SP800-108"),
    ("pbkdf1", "PBKDF1"),
    ("pbkdf2", "PBKDF2"),
    ("rfc5869", "HKDF"),
    ("sp800108", "SP800-108"),
    ("x963kdf", "ANSI X9.63 KDF"),
];
/// `getHkdfInfo`, `IsPbkdf2` and `test_hkdf` only tell something about it, or ask for it.
const ASKS: &[&str] = &[
    "check", "create", "get", "has", "is", "new", "set", "supports", "test", "with",
];
/// These only hand it out or try it.
const BESIDE: &[&str] = &["Factory", "Provider", "Test", "Tests", "_test"];
/// Longer names are not looked at.
const MAX_NAME: usize = 128;

/// Those that a class or function is named after.
pub(super) fn named(name: &str) -> impl Iterator<Item = &'static str> {
    let asks = ASKS.iter().any(|word| {
        let (start, rest) = name.split_at_checked(word.len()).unwrap_or_default();
        let is_word = start.eq_ignore_ascii_case(word) && start[1..] == word[1..];
        is_word && rest.starts_with(|first: char| first.is_ascii_uppercase() || first == '_')
    });
    let is_beside = BESIDE.iter().any(|word| name.ends_with(word));
    let name = match asks || is_beside || name.len() > MAX_NAME {
        true => "",
        false => name,
    };
    let letters = name.chars().filter(char::is_ascii_alphanumeric);
    let small: String = letters.map(|letter| letter.to_ascii_lowercase()).collect();
    let known = NAMES.iter().filter(move |(part, _)| small.contains(part));
    let known = known.map(|(_, algorithm)| *algorithm);
    known.chain(is_scrypt(name).then_some("scrypt"))
}

/// `SCrypt` and `MyScrypt`, and neither `AESCrypt` nor `descrypt`.
fn is_scrypt(name: &str) -> bool {
    let bytes = name.as_bytes();
    let mut places = bytes.windows(6).enumerate();
    places.any(|(at, word)| {
        let before = at.checked_sub(1).map(|at| bytes[at]);
        word.eq_ignore_ascii_case(b"scrypt")
            && before.is_none_or(|before| match word[0] {
                b'S' => !before.is_ascii_uppercase(),
                _ => !before.is_ascii_alphabetic(),
            })
    })
}

/// The one that is told by having both of its steps, where they take an HMAC.
pub(super) fn of_steps<'a>(names: impl Iterator<Item = &'a str>) -> Option<&'static str> {
    let (mut extracts, mut expands) = (false, false);
    for name in names {
        extracts |= matches!(name, "extract" | "Extract");
        expands |= matches!(name, "expand" | "Expand");
    }
    (extracts && expands).then_some("HKDF")
}

/// What is said of one that is found by its name.
pub(super) fn symbol(algorithm: &str) -> String {
    format!("the code of {algorithm}")
}

#[test]
fn a_name_says_which_key_derivation_it_is() {
    for (name, algorithms) in [
        ("HKDF", "HKDF"),
        ("hkdf_expand", "HKDF"),
        ("HkdfSha256", "HKDF"),
        ("RFC5869", "HKDF"),
        ("ConcatKDF", "ConcatKDF"),
        ("SP800_108", "SP800-108"),
        ("deriveWithPbkdf2", "PBKDF2"),
        ("HkdfAndPbkdf2", "HKDF PBKDF2"),
        ("EVP_BytesToKey", "EVP_BytesToKey"),
        ("evpBytesToKey", "EVP_BytesToKey"),
        ("SCrypt", "scrypt"),
        ("scrypt_block", "scrypt"),
        ("MyScrypt", "scrypt"),
        ("AESCrypt", ""),
        ("aesCrypt", ""),
        ("descrypt", ""),
        ("getHkdfInfo", ""),
        ("isPBKDF2", ""),
        ("IsPBKDF2", ""),
        ("test_hkdf", ""),
        ("hkdf_test", ""),
        ("", ""),
        ("supportsHkdf", ""),
        ("HkdfProvider", ""),
        ("issuer", ""),
        ("digest", ""),
    ] {
        let found: Vec<_> = named(name).collect();
        assert_eq!(found.join(" "), algorithms, "{name}");
    }
}
