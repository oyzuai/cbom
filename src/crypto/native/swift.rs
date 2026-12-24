//! Names of Swift. Each function has the module, the types it is in and its own
//! name in what the linker sees, so a call to Apple's CryptoKit says by itself
//! which algorithm it is for (Swift's `docs/ABI/Mangling.rst`).

use super::names::{Known, Meaning};
use crate::crypto::algorithms::{curve, named};

/// Real names are far shorter.
const MAX_NAME: usize = 1 << 10;
const MAX_WORDS: usize = 26;

struct Reader<'a> {
    rest: &'a str,
    /// A word that was there before is only pointed to.
    words: Vec<&'a str>,
    /// How much longer the whole name can get, which has each word written out.
    room: usize,
}

impl<'a> Reader<'a> {
    fn number(&mut self) -> Option<usize> {
        let digits = self.rest.bytes().take_while(u8::is_ascii_digit).count();
        let (number, rest) = self.rest.split_at(digits);
        self.rest = rest;
        number.parse().ok()
    }

    fn identifier(&mut self) -> Option<String> {
        if !self.rest.starts_with(|c: char| c.is_ascii_digit()) {
            return None;
        }
        let mut points = false;
        if let Some(rest) = self.rest.strip_prefix('0') {
            // Letters that aren't of English are put in another way.
            if rest.starts_with('0') {
                return None;
            }
            (self.rest, points) = (rest, true);
        }
        let mut whole = String::new();
        loop {
            while let Some(letter) = self.rest.bytes().next().filter(u8::is_ascii_alphabetic) {
                if !points {
                    break;
                }
                self.rest = &self.rest[1..];
                // The last one is a capital letter.
                points = letter.is_ascii_lowercase();
                let index = letter.to_ascii_lowercase() - b'a';
                let word = *self.words.get(usize::from(index))?;
                self.room = self.room.checked_sub(word.len())?;
                whole += word;
            }
            if let Some(rest) = self.rest.strip_prefix('0') {
                self.rest = rest;
                break;
            }
            let count = self.number().filter(|count| *count > 0)?;
            let (text, rest) = self.rest.split_at_checked(count)?;
            self.rest = rest;
            self.room = self.room.checked_sub(count)?;
            whole += text;
            self.remember(text);
            if !points {
                break;
            }
        }
        Some(whole)
    }

    fn remember(&mut self, text: &'a str) {
        let bytes = text.as_bytes();
        let mut start = None;
        for at in 0..=bytes.len() {
            let byte = bytes.get(at).copied();
            if let Some(from) = start {
                let ends = byte.is_none_or(|byte| {
                    byte == b'_' || byte.is_ascii_uppercase() && !bytes[at - 1].is_ascii_uppercase()
                });
                if ends {
                    if at - from >= 2 && self.words.len() < MAX_WORDS {
                        self.words.extend(text.get(from..at));
                    }
                    start = None;
                }
            }
            if start.is_none() && byte.is_some_and(|byte| !byte.is_ascii_digit() && byte != b'_') {
                start = Some(at);
            }
        }
    }
}

/// A function or a type, and what it is in, from the module on.
struct Name {
    types: Vec<String>,
    /// What it is called in the last of these.
    member: Option<String>,
}

fn read(symbol: &str) -> Option<Name> {
    let rest = symbol
        .strip_prefix("$s")
        .or_else(|| symbol.strip_prefix("$S"))
        .filter(|_| symbol.len() < MAX_NAME)?;
    let mut reader = Reader {
        rest,
        words: Vec::new(),
        room: MAX_NAME,
    };
    let mut types = vec![reader.identifier()?];
    loop {
        let Some(name) = reader.identifier() else {
            return Some(Name {
                types,
                member: None,
            });
        };
        // What is private to a file has a mark for the file.
        if reader.rest.starts_with(|c: char| c.is_ascii_digit()) {
            let after = reader.rest;
            let private = reader.identifier().filter(|mark| mark.starts_with('_'));
            match reader.rest.strip_prefix("LL").filter(|_| private.is_some()) {
                Some(rest) => reader.rest = rest,
                None => reader.rest = after,
            }
        }
        // A type by its kind: a class, a structure, one of several, a protocol.
        if let Some(rest) = reader.rest.strip_prefix(['C', 'V', 'O', 'P']) {
            reader.rest = rest;
            types.push(name);
        } else {
            let member = Some(name);
            return Some(Name { types, member });
        }
    }
}

/// `Vault.Keys.seal`, or the symbol itself if it is none of Swift's.
pub(super) fn plain(symbol: &str) -> String {
    let Some(name) = read(symbol).filter(|name| name.types.len() > 1 || name.member.is_some())
    else {
        return symbol.to_owned();
    };
    let mut all = name.types;
    all.extend(name.member);
    all.join(".")
}

const CRYPTOKIT: &str = "uses Apple's CryptoKit in a way that is not read yet";

/// Whether the module that it is in is CryptoKit, by however much of the name can
/// be read.
fn is_of_cryptokit(symbol: &str) -> bool {
    let rest = symbol.strip_prefix("$s").or(symbol.strip_prefix("$S"));
    const MODULES: &[&str] = &["9CryptoKit", "6Crypto", "12CryptoExtras", "13_CryptoExtras"];
    rest.is_some_and(|rest| MODULES.iter().any(|module| rest.starts_with(module)))
}

/// Keys, texts, errors and what several algorithms have in common. A program that
/// uses these names the algorithm as well.
const SHARED: &[&str] = &[
    "CryptoKitASN1Error",
    "CryptoKitError",
    "CryptoKitMetaError",
    "DiffieHellmanKeyAgreement",
    "Digest",
    "HashFunction",
    "HashedAuthenticationCode",
    "KEM",
    "KEMPrivateKey",
    "KEMPublicKey",
    "MessageAuthenticationCode",
    "SHA256Digest",
    "SHA384Digest",
    "SHA3_256Digest",
    "SHA3_384Digest",
    "SHA3_512Digest",
    "SHA512Digest",
    "SymmetricKey",
    "SymmetricKeySize",
];

/// Whether it is of a library that the system brings. What a program has of
/// these itself is only made for using them.
pub(super) fn is_of_system(symbol: &str) -> bool {
    symbol.starts_with("$s9CryptoKit") || symbol.starts_with("$S9CryptoKit")
}

/// What a function or a type of CryptoKit is for. The open version of it, for
/// other systems, is called `Crypto`.
pub(super) fn function(symbol: &str) -> Option<Meaning> {
    let unread = is_of_cryptokit(symbol).then_some(Meaning::Unread(CRYPTOKIT));
    let Some(name) = read(symbol) else {
        return unread;
    };
    let (module, types) = name.types.split_first()?;
    if module == "Network" && types.first().is_some_and(|first| first == "NWProtocolTLS") {
        return Some(Meaning::Tls(None));
    }
    if !matches!(
        &**module,
        "CryptoKit" | "Crypto" | "_CryptoExtras" | "CryptoExtras"
    ) {
        return None;
    }
    let mut types: Vec<_> = types.iter().map(String::as_str).collect();
    // The same with a key that never leaves the processor.
    if types.first() == Some(&"SecureEnclave") {
        types.remove(0);
    }
    let member = name.member.as_deref().unwrap_or_default();
    let what = match member {
        "seal" | "encrypt" | "wrap" => Some("encrypt"),
        "open" | "decrypt" | "unwrap" => Some("decrypt"),
        "signature" => Some("sign"),
        "isValidSignature" => Some("verify"),
        "sharedSecretFromKeyAgreement" => Some("keyderive"),
        "encapsulate" => Some("encapsulate"),
        "decapsulate" => Some("decapsulate"),
        _ => None,
    };
    let on = |name: &str, on: &str| Some(named(name)?.with(Some(curve(on)?)));
    let algorithm = match types[..] {
        ["AES", "GCM", ..] => named("AES-GCM"),
        ["AES", "KeyWrap", ..] => named("AES-KW"),
        ["AES", "_CBC", ..] => named("AES-CBC"),
        ["AES", "_CTR", ..] => named("AES-CTR"),
        ["AES", "GCM_SIV" | "_GCM_SIV", ..] => named("AES-GCM-SIV"),
        ["ChaChaPoly", ..] => named("ChaCha20-Poly1305"),
        ["HMAC", ..] => named("HMAC"),
        ["HKDF", ..] => named("HKDF"),
        ["HPKE", ..] => named("HPKE"),
        ["SHA256"] => named("SHA-256"),
        ["SHA384"] => named("SHA-384"),
        ["SHA512"] => named("SHA-512"),
        ["SHA3_256"] => named("SHA3-256"),
        ["SHA3_384"] => named("SHA3-384"),
        ["SHA3_512"] => named("SHA3-512"),
        ["Insecure", "MD5"] => named("MD5"),
        ["Insecure", "SHA1"] => named("SHA-1"),
        [curve @ ("P256" | "P384" | "P521"), "Signing", ..] => on("ECDSA", curve),
        [curve @ ("P256" | "P384" | "P521"), "KeyAgreement", ..] => on("ECDH", curve),
        ["Curve25519", "Signing", ..] => named("Ed25519"),
        ["Curve25519", "KeyAgreement", ..] => named("X25519"),
        ["MLKEM768", ..] => named("ML-KEM-768"),
        ["MLKEM1024", ..] => named("ML-KEM-1024"),
        ["MLDSA65", ..] => named("ML-DSA-65"),
        ["MLDSA87", ..] => named("ML-DSA-87"),
        ["XWingMLKEM768X25519", ..] => named("X-Wing"),
        ["_RSA", "Signing", ..] => named("RSASSA-PSS"),
        ["_RSA", "Encryption", ..] => named("RSAES-OAEP"),
        ["KDF", "Scrypt", ..] => named("scrypt"),
        ["KDF", "Insecure", "PBKDF2", ..] => named("PBKDF2"),
        ["SharedSecret"] => match member {
            "hkdfDerivedSymmetricKey" => named("HKDF"),
            "x963DerivedSymmetricKey" => named("ANSI X9.63 KDF"),
            "" | "description" | "hash" | "withUnsafeBytes" => return None,
            _ => None,
        },
        ["Insecure", "MD5Digest" | "SHA1Digest"] => return None,
        // A protocol's name can stand where a function has its own.
        [first, ..] if SHARED.contains(&first) => return None,
        [] if SHARED.contains(&member) => return None,
        _ => None,
    };
    let Some(algorithm) = algorithm else {
        return unread;
    };
    let known: Known = (algorithm, what);
    Some(Meaning::Uses(vec![known]))
}

#[cfg(test)]
mod tests {
    use super::{function, plain, Meaning};

    /// Names that Swift's own compiler wrote.
    #[test]
    fn names_are_read_with_the_words_they_point_to() {
        for (symbol, expected) in [
            (
                "$s9CryptoKit03ChaC4PolyO4open_5using14authenticating10Foundation4DataVAC9SealedBoxV_AA12SymmetricKeyVxtKAG0I8ProtocolRzlFZ",
                "CryptoKit.ChaChaPoly.open",
            ),
            (
                "$s9CryptoKit10Curve25519O12KeyAgreementO07PrivateD0V016sharedSecretFromdE04withAA06SharedH0VAE06PublicD0V_tKF",
                "CryptoKit.Curve25519.KeyAgreement.PrivateKey.sharedSecretFromKeyAgreement",
            ),
            (
                "$s19DwcCryptoKitInterop11HmacWrapper33_775D4AFABC95C3720D494FFE66E7C1D7LLC6update",
                "DwcCryptoKitInterop.HmacWrapper.update",
            ),
            ("$s9CryptoKit6SHA256VMa", "CryptoKit.SHA256"),
            ("_ZN3foo3barEv", "_ZN3foo3barEv"),
            ("$s", "$s"),
        ] {
            assert_eq!(plain(symbol), expected);
        }
    }

    #[test]
    fn a_short_name_cannot_stand_for_a_long_one() {
        let word = "a".repeat(500);
        let long = format!("$s500{word}0{}A3FooC", "a".repeat(400));
        assert_eq!(plain(&long), long);
    }

    #[test]
    fn a_function_says_its_algorithm() {
        for (symbol, name, what) in [
            (
                "$s9CryptoKit3AESO3GCMO4seal_5using5nonce14authenticatingAE9SealedBoxVx_AA12SymmetricKeyVAE5NonceVSgq_tK10Foundation12DataProtocolRzAqRR_r0_lFZ",
                "AES-GCM",
                Some("encrypt"),
            ),
            (
                "$s9CryptoKit4P384O7SigningO10PrivateKeyV9signature3forAE14ECDSASignatureVx_tKAA6DigestRzlF",
                "ECDSA-P-384",
                Some("sign"),
            ),
            ("$s9CryptoKit8InsecureO3MD5VMa", "MD5", None),
            (
                "$s9CryptoKit12SharedSecretV23hkdfDerivedSymmetricKey5using4salt10sharedInfo15outputByteCountAA0cD0Vxm_q_q0_SitAA12HashFunctionRzAA12DataProtocolR_r1_lF",
                "HKDF",
                None,
            ),
            (
                "$s9CryptoKit12SharedSecretV23x963DerivedSymmetricKey5using10sharedInfo15outputByteCountAA0cD0Vxm_q_SitAA12HashFunctionRzAA12DataProtocolR_r0_lF",
                "ANSI X9.63 KDF",
                None,
            ),
        ] {
            let Some(Meaning::Uses(all)) = function(symbol) else {
                panic!("{symbol}");
            };
            assert_eq!((&*all[0].0.full_name(), all[0].1), (name, what));
        }
        let options = "$s7Network13NWProtocolTLSC7OptionsCAEycfC";
        assert!(matches!(function(options), Some(Meaning::Tls(None))));
        for other in [
            "$s9CryptoKit12SymmetricKeyVMa",
            "$s5Vault6SHA256VMa",
            "$s09Aaa",
            "$s1",
            "$s9CryptoKit12SharedSecretV15withUnsafeBytesyxxSWKXEKlF",
            "$s9CryptoKit12HashFunctionPAAE4hash4data6DigestQzx_tAA12DataProtocolRd__lFZ",
        ] {
            assert!(function(other).is_none(), "{other}");
        }
        // What isn't known is never left out.
        let long = format!("$s9CryptoKit3NewO1000{}yyF", "a".repeat(1000));
        for other in [
            "$s9CryptoKit3NewO4sealyyF",
            "$s9CryptoKit12SharedSecretV3newyyF",
            "$s9CryptoKit00AbcyyF",
            &long,
        ] {
            assert!(
                matches!(function(other), Some(Meaning::Unread(_))),
                "{other}"
            );
        }
    }
}
