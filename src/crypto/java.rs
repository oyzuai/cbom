//! Java classes, from any language that compiles to them. The platform's
//! cryptography is asked for by name, `Cipher.getInstance("AES/GCM/NoPadding")`,
//! so the calls are read together with the constants that go into them.

use super::{
    algorithms::{bouncy_castle, curve, hash, hmac, named, size, tls, Algorithm},
    archives, shortened, Cryptography, Evidence, File, Occurrence, LIBRARY, MORE_PLACES,
};

use crate::Budget;

/// These contain every algorithm they offer, which says nothing about use.
const LIBRARIES: &[&str] = &[
    "org/bouncycastle/",
    "com/google/crypto/tink/",
    "org/conscrypt/",
];

/// The Java machine takes no more code in one method.
const MAX_CODE: usize = 65_535;
/// How many names of one class are kept. Real classes stay far below.
const MAX_NAMES: usize = 10_000;

const DAMAGED: &str = "is not a class that can be read";

#[derive(Clone, Copy)]
enum Constant<'a> {
    Text(&'a [u8]),
    Int(i32),
    /// The text's index, for a class or a string.
    Class(u16),
    String(u16),
    /// The class's index and the name and type's.
    Member(u16, u16),
    NameAndType(u16, u16),
    Other,
}

/// Reads big-endian values; `None` once the bytes run out.
struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, count: usize) -> Option<&'a [u8]> {
        let taken = self.bytes.get(self.at..self.at.checked_add(count)?)?;
        self.at += count;
        Some(taken)
    }

    fn u1(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }

    fn u2(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes(self.take(2)?.try_into().ok()?))
    }

    fn u4(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?))
    }
}

struct Class<'a> {
    constants: Vec<Constant<'a>>,
}

impl<'a> Class<'a> {
    fn constants(reader: &mut Reader<'a>) -> Option<Self> {
        reader.take(8)?;
        let count = usize::from(reader.u2()?);
        let mut constants = vec![Constant::Other];
        while constants.len() < count {
            let tag = reader.u1()?;
            let constant = match tag {
                1 => {
                    let length = usize::from(reader.u2()?);
                    Constant::Text(reader.take(length)?)
                }
                3 => Constant::Int(reader.u4()? as i32),
                5 | 6 => {
                    reader.take(8)?;
                    // These two take up two places.
                    constants.push(Constant::Other);
                    Constant::Other
                }
                7 => Constant::Class(reader.u2()?),
                8 => Constant::String(reader.u2()?),
                9..=11 => Constant::Member(reader.u2()?, reader.u2()?),
                12 => Constant::NameAndType(reader.u2()?, reader.u2()?),
                4 | 17 | 18 => {
                    reader.take(4)?;
                    Constant::Other
                }
                15 => {
                    reader.take(3)?;
                    Constant::Other
                }
                16 | 19 | 20 => {
                    reader.take(2)?;
                    Constant::Other
                }
                _ => return None,
            };
            constants.push(constant);
        }
        Some(Self { constants })
    }

    fn get(&self, index: u16) -> Constant<'a> {
        let constant = self.constants.get(usize::from(index));
        constant.copied().unwrap_or(Constant::Other)
    }

    fn text(&self, index: u16) -> Option<&'a str> {
        match self.get(index) {
            Constant::Text(text) => std::str::from_utf8(text).ok(),
            _ => None,
        }
    }

    fn class(&self, index: u16) -> Option<&'a str> {
        match self.get(index) {
            Constant::Class(name) => self.text(name),
            _ => None,
        }
    }

    /// The class, name and descriptor of a method.
    fn method(&self, index: u16) -> Option<(&'a str, &'a str, &'a str)> {
        let Constant::Member(class, member) = self.get(index) else {
            return None;
        };
        let Constant::NameAndType(name, kind) = self.get(member) else {
            return None;
        };
        Some((self.class(class)?, self.text(name)?, self.text(kind)?))
    }
}

pub(super) fn read(into: &mut Cryptography, file: &File) -> Result<(), &'static str> {
    let mut reader = Reader {
        bytes: file.bytes,
        at: 0,
    };
    let class = Class::constants(&mut reader).ok_or(DAMAGED)?;
    let this = reader
        .take(2)
        .and_then(|_| class.class(reader.u2()?))
        .ok_or(DAMAGED)?;
    if LIBRARIES.iter().any(|library| this.starts_with(library)) {
        into.missed(file.path, LIBRARY);
        return Ok(());
    }
    let evidence = if into.is_dependency(file.path, this) {
        Evidence::DependencyCall
    } else {
        Evidence::OwnCall
    };
    let seen = |symbol: String| Occurrence {
        evidence,
        location: file.path.to_owned(),
        symbol,
        caller: Some(this.replace('/', ".")),
    };
    let mut calls = Calls::default();
    methods(&class, &mut reader, &mut calls, file.budget).ok_or(DAMAGED)?;
    if calls.left_out {
        into.missed(file.path, "names more algorithms than are listed");
    }
    for found in calls.found {
        let finding = into.found(found.algorithm, found.function, seen(found.symbol));
        finding.paddings.extend(found.padding);
    }
    let archive = file
        .path
        .rsplit_once("!/")
        .map_or("", |(archive, _)| archive);
    if calls.chosen_later {
        into.missed(file.path, "an algorithm is chosen when it runs");
        if into.keep(archive) {
            into.chosen_later.insert(archive.to_owned());
        }
    }
    for name in calls.names {
        for algorithm in choice(&name) {
            let place = Occurrence {
                evidence: Evidence::LibraryName,
                ..seen(format!("\"{name}\""))
            };
            if !into.keep(archive) || !into.keep(file.path) || !into.keep(this) {
                into.missed(file.path, MORE_PLACES);
                continue;
            }
            let choices = into.choices.entry(archive.to_owned()).or_default();
            if choices.len() < MAX_CHOICES {
                choices.insert((algorithm, place));
            }
        }
    }
    for name in calls.unknown {
        into.missed(
            file.path,
            format!("asks for {name:?}, which is not a known algorithm"),
        );
    }
    // Bouncy Castle's own classes are algorithms by themselves.
    for constant in &class.constants {
        let Constant::Class(name) = constant else {
            continue;
        };
        let Some(name) = class.text(*name) else {
            continue;
        };
        let last = name.rsplit('/').next().unwrap_or(name);
        let known = if name.starts_with("org/bouncycastle/") {
            bouncy_castle(last)
        } else if name.ends_with("/BCryptPasswordEncoder") || name == "org/mindrot/jbcrypt/BCrypt" {
            named("bcrypt").map(|algorithm| (algorithm, None))
        } else {
            None
        };
        if let Some((algorithm, function)) = known {
            into.found(algorithm, function, seen(last.to_owned()));
        }
    }
    Ok(())
}

impl Cryptography {
    /// A jar in a jar holds a dependency. Classes that were copied into the
    /// project's own jar are told apart by the group of a known package.
    fn is_dependency(&self, path: &str, class: &str) -> bool {
        let nested = archives(path, &[".jar", ".war", ".ear"]) > 1;
        let class = class.replace('/', ".").to_lowercase();
        nested
            || self.packages.iter().any(|package| {
                let group = package.split_once(':').map(|(group, _)| group);
                group.is_some_and(|group| {
                    let rest = class.strip_prefix(group);
                    rest.is_some_and(|rest| rest.starts_with('.'))
                })
            })
    }
}

struct Found {
    symbol: String,
    algorithm: Algorithm,
    function: Option<&'static str>,
    padding: Option<&'static str>,
}

#[derive(Default)]
struct Calls {
    found: Vec<Found>,
    chosen_later: bool,
    unknown: Vec<String>,
    /// Texts that no call took by itself.
    names: Vec<String>,
    /// There was more than fits in any of these.
    left_out: bool,
}

impl Calls {
    fn is_full(&mut self) -> bool {
        let most = self
            .found
            .len()
            .max(self.unknown.len())
            .max(self.names.len());
        self.left_out |= most >= MAX_NAMES;
        self.left_out
    }
}

const MAX_CHOICES: usize = 10_000;

/// A name that can only be meant for Java's cryptography.
fn choice(name: &str) -> Vec<Algorithm> {
    let upper = name.to_ascii_uppercase();
    let on = if upper.starts_with("HMACSHA") || upper == "HMACMD5" {
        "Mac"
    } else if upper.starts_with("PBKDF2WITH") {
        "SecretKeyFactory"
    } else if upper.contains("WITH") {
        "Signature"
    } else if name.contains('/') {
        "Cipher"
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
        if !NAMES.contains(&name) {
            return Vec::new();
        }
        if hash(name).is_some() {
            "MessageDigest"
        } else {
            "KeyFactory"
        }
    };
    asked(on, name)
}

/// Where code asks for whatever name it is given, the names in the same archive
/// are what it can be given. They are there, and their use isn't shown.
pub(super) fn choices(into: &mut Cryptography) {
    let archives = std::mem::take(&mut into.chosen_later);
    let mut choices = std::mem::take(&mut into.choices);
    for archive in archives {
        for (algorithm, place) in choices.remove(&archive).into_iter().flatten() {
            into.found(algorithm, None, place);
        }
    }
}

fn methods(class: &Class, reader: &mut Reader, calls: &mut Calls, budget: &Budget) -> Option<()> {
    reader.take(2)?;
    let interfaces = usize::from(reader.u2()?);
    reader.take(interfaces * 2)?;
    // Fields and methods have the same form, and only methods have code.
    for _ in 0..2 {
        for _ in 0..reader.u2()? {
            reader.take(6)?;
            for _ in 0..reader.u2()? {
                let name = reader.u2()?;
                let length = reader.u4()? as usize;
                let body = reader.take(length)?;
                if class.text(name) == Some("Code") {
                    let mut code = Reader { bytes: body, at: 4 };
                    let length = code.u4()? as usize;
                    if length > MAX_CODE {
                        return None;
                    }
                    instructions(class, code.take(length)?, calls, budget)?;
                }
            }
        }
    }
    Some(())
}

/// Read the instructions in order, keeping the constants of the statement so
/// far. That is less than running them, and enough for how these calls are
/// written: with a constant, or with something only known later.
fn instructions(class: &Class, code: &[u8], calls: &mut Calls, budget: &Budget) -> Option<()> {
    let mut strings: Vec<&str> = Vec::new();
    let mut number = None;
    // The generators of this method that have no size yet.
    let mut generators: Vec<Found> = Vec::new();
    let mut reader = Reader { bytes: code, at: 0 };
    while reader.at < code.len() {
        let start = reader.at;
        let opcode = reader.u1()?;
        match opcode {
            // iconst, bipush, sipush
            0x02..=0x08 => number = Some(i32::from(opcode) - 3),
            0x10 => number = Some(i32::from(reader.u1()? as i8)),
            0x11 => number = Some(i32::from(reader.u2()? as i16)),
            // ldc, ldc_w
            0x12 | 0x13 => {
                let index = if opcode == 0x12 {
                    u16::from(reader.u1()?)
                } else {
                    reader.u2()?
                };
                match class.get(index) {
                    Constant::String(text) => {
                        if let Some(text) = class.text(text) {
                            budget.spend(text.len())?;
                            strings.push(text);
                            if text.len() < 64 && !calls.is_full() {
                                calls.names.push(text.to_owned());
                            }
                        }
                    }
                    Constant::Int(value) => number = Some(value),
                    _ => {}
                }
            }
            // invokevirtual, invokespecial, invokestatic, invokeinterface
            0xb6..=0xb9 => {
                let method = class.method(reader.u2()?);
                if opcode == 0xb9 {
                    reader.take(2)?;
                }
                if let Some((owner, name, kind)) = method {
                    // Each of these can be looked at once more for this call.
                    budget.spend(owner.len() + generators.len() + strings.len())?;
                    let on = owner.rsplit('/').next().unwrap_or(owner);
                    if name == "getInstance" && kind.starts_with("(Ljava/lang/String;") {
                        ask(owner, on, &strings, &mut generators, calls);
                    } else if matches!(name, "initialize" | "init") && kind.starts_with("(I") {
                        let wanted = on.strip_prefix("Key").map(|_| on);
                        let bits = number.and_then(size);
                        let wanted = wanted.map(|on| format!("{on}.getInstance"));
                        let last = generators.iter_mut().rev();
                        let of = last.filter(|found| Some(&found.symbol) == wanted.as_ref());
                        for found in of.take(1) {
                            found.algorithm = found.algorithm.with(bits);
                        }
                    } else if owner == "java/security/spec/ECGenParameterSpec" {
                        let on = strings.iter().rev().find_map(|text| curve(text));
                        let last = generators.iter_mut().rev();
                        for found in last.filter(|found| found.algorithm.name == "EC").take(1) {
                            found.algorithm = found.algorithm.with(on);
                        }
                    }
                    // A provider made on the way takes nothing from before it.
                    if !kind.starts_with("()") {
                        strings.clear();
                        number = None;
                    }
                }
            }
            0xba => {
                reader.take(4)?;
                strings.clear();
            }
            // Storing or returning a value ends the statement.
            0x36..=0x3a | 0xb3 | 0xb5 => {
                reader.take(if opcode < 0xb0 { 1 } else { 2 })?;
                strings.clear();
                number = None;
            }
            0x3b..=0x4e | 0x57 | 0x58 | 0xac..=0xb1 => {
                strings.clear();
                number = None;
            }
            // tableswitch, lookupswitch
            0xaa | 0xab => {
                reader.take((4 - reader.at % 4) % 4 + 4)?;
                let first = reader.u4()? as i32;
                let entries = if opcode == 0xaa {
                    let last = i64::from(reader.u4()? as i32);
                    usize::try_from(last - i64::from(first) + 1).ok()? * 4
                } else {
                    usize::try_from(first).ok()? * 8
                };
                reader.take(entries)?;
            }
            // wide
            0xc4 => {
                let longer = reader.u1()? == 0x84;
                reader.take(if longer { 4 } else { 2 })?;
            }
            0x14 | 0x84 | 0x99..=0xa8 | 0xb2 | 0xb4 | 0xbb | 0xbd | 0xc0 | 0xc1 | 0xc6 | 0xc7 => {
                reader.take(2)?;
            }
            0x15..=0x19 | 0xa9 | 0xbc => {
                reader.take(1)?;
            }
            0xc5 => {
                reader.take(3)?;
            }
            0xc8 | 0xc9 => {
                reader.take(4)?;
            }
            0xca.. => return None,
            _ => {}
        }
        debug_assert!(reader.at > start);
    }
    calls.found.append(&mut generators);
    Some(())
}

/// One call to `getInstance` with a name.
fn ask(owner: &str, on: &str, strings: &[&str], generators: &mut Vec<Found>, calls: &mut Calls) {
    if !matches!(
        owner,
        "javax/crypto/Cipher"
            | "javax/crypto/KEM"
            | "javax/crypto/KeyAgreement"
            | "javax/crypto/KeyGenerator"
            | "javax/crypto/Mac"
            | "javax/crypto/SecretKeyFactory"
            | "javax/net/ssl/SSLContext"
            | "java/security/KeyFactory"
            | "java/security/KeyPairGenerator"
            | "java/security/MessageDigest"
            | "java/security/Signature"
    ) {
        return;
    }
    let symbol = format!("{on}.getInstance");
    let mut any = false;
    // Both names of `strong ? "SHA-512" : "SHA-256"` count.
    for text in strings {
        // Real names are short, and longer ones are only looked at to say so.
        if text.len() > 200 || calls.is_full() {
            continue;
        }
        for algorithm in asked(on, text) {
            any = true;
            let generator = on.ends_with("Generator");
            let found = Found {
                symbol: symbol.clone(),
                algorithm,
                function: generator.then_some("keygen"),
                padding: (on == "Cipher").then(|| padding(text)).flatten(),
            };
            if generator {
                generators.push(found);
            } else {
                calls.found.push(found);
            }
        }
    }
    match (any, strings.first()) {
        (true, _) => {}
        (false, Some(_)) if calls.left_out => {}
        (false, Some(name)) => calls.unknown.push(shortened(name, 200).into_owned()),
        (false, None) => calls.chosen_later = true,
    }
}

/// What a name means to the class that is asked for it. A signature names two.
fn asked(on: &str, name: &str) -> Vec<Algorithm> {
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
            return asked("", other)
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
fn padding(name: &str) -> Option<&'static str> {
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
        return asked("", upper);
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
        asked(on, name)
            .into_iter()
            .map(Algorithm::full_name)
            .collect()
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
