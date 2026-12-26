//! Ways to get a key from a secret that a program writes out itself. They are little
//! more than a hash in a loop, so no number in them says which one it is. What they are
//! called does, where they take a hash as well.

/// What is in a name, in small letters without what is between words.
const NAMES: &[(&str, &str)] = &[
    ("ansix963", "ANSI X9.63 KDF"),
    ("concatenationkdf", "ConcatKDF"),
    ("concatkdf", "ConcatKDF"),
    ("hkdf", "HKDF"),
    ("kbkdf", "SP800-108"),
    ("pbkdf1", "PBKDF1"),
    ("pbkdf2", "PBKDF2"),
    ("sp800108", "SP800-108"),
    ("x963kdf", "ANSI X9.63 KDF"),
];
/// Longer names are not looked at.
const MAX_NAME: usize = 128;

/// The one that a class or function is named after.
pub(super) fn named(name: &str) -> Option<&'static str> {
    // `getHkdfInfo` and `isPbkdf2` only tell something about it.
    let asks = ["get", "set", "is", "has", "with"].iter().any(|word| {
        let rest = name.strip_prefix(word);
        rest.is_some_and(|rest| rest.starts_with(|first: char| first.is_ascii_uppercase()))
    });
    if asks || name.len() > MAX_NAME {
        return None;
    }
    let letters = name.chars().filter(char::is_ascii_alphanumeric);
    let small: String = letters.map(|letter| letter.to_ascii_lowercase()).collect();
    let mut known = NAMES.iter().filter(|(part, _)| small.contains(part));
    known.next().map(|(_, algorithm)| *algorithm)
}

/// What is said of one that is found by its name.
pub(super) fn symbol(algorithm: &str) -> String {
    format!("the code of {algorithm}")
}

#[test]
fn a_name_says_which_key_derivation_it_is() {
    for (name, algorithm) in [
        ("HKDF", Some("HKDF")),
        ("hkdf_expand", Some("HKDF")),
        ("HkdfSha256", Some("HKDF")),
        ("ConcatKDF", Some("ConcatKDF")),
        ("SP800_108", Some("SP800-108")),
        ("deriveWithPbkdf2", Some("PBKDF2")),
        ("getHkdfInfo", None),
        ("isPBKDF2", None),
        ("issuer", None),
        ("digest", None),
    ] {
        assert_eq!(named(name), algorithm, "{name}");
    }
}
