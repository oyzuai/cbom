use super::{
    format::{Line, Target},
    terms::{Terms, Value},
};
use crate::{
    crypto::{algorithms, checks, name, settings, Cryptography, Evidence, Occurrence},
    File, SPENT,
};
use std::collections::BTreeSet;

pub(super) const CHOSEN: &str = "uses a BEAM call whose algorithm is chosen when it runs";
pub(super) const DYNAMIC: &str = "has a BEAM call whose target is chosen when it runs";
pub(super) const ESCAPED: &str = "has an external BEAM fun whose invocation is not known";
pub(super) const TLS_OPTIONS: &str = "has BEAM TLS options that could not be read completely";

macro_rules! keys {
    ($($word:literal),+ $(,)?) => {{
        static KEYS: &[&[u8]] = &[$(&crate::turned($word)),+];
        KEYS
    }};
}

fn among(text: &str, keys: &[&[u8]]) -> bool {
    keys.iter().any(|key| {
        let key = std::hint::black_box(*key);
        text.len() == key.len() && text.bytes().zip(key).all(|(one, two)| one == !*two)
    })
}

macro_rules! at {
    ($text:expr, $($word:literal),+ $(,)?) => { among($text, keys!($($word),+)) };
}

#[derive(Clone, Copy)]
enum Call {
    Hash(usize),
    Mac,
    Cipher,
    Sign(&'static str),
    Key(usize),
    Pbkdf2(usize),
    PublicKey,
    Tls,
    Scheme,
    Web(usize),
    Plain(&'static str, &'static str),
    Token,
    Runtime,
}

pub(super) fn relevant(target: Target<'_>) -> bool {
    meaning(target).is_some()
}

pub(super) fn fun_hint(hint: &str) -> bool {
    at!(hint, b"safe", b"unsafe")
}

fn meaning(target: Target<'_>) -> Option<Call> {
    let Target {
        module,
        function,
        arity,
    } = target;
    if at!(module, b"crypto") {
        let call = match arity {
            1 if at!(function, b"hash_init") => Call::Hash(0),
            2 if at!(function, b"hash") => Call::Hash(0),
            3 | 4 if at!(function, b"mac", b"mac_init") => Call::Mac,
            3 | 4 if at!(function, b"crypto_init") => Call::Cipher,
            4 | 5 if at!(function, b"crypto_one_time") => Call::Cipher,
            4 if at!(function, b"crypto_one_time_aead_init") => Call::Cipher,
            6 | 7 if at!(function, b"crypto_one_time_aead") => Call::Cipher,
            4 if at!(function, b"crypto_one_time_aead") => Call::Runtime,
            4 | 5 if at!(function, b"sign") => Call::Sign("sign"),
            5 | 6 if at!(function, b"verify") => Call::Sign("verify"),
            2 | 3 if at!(function, b"generate_key") => Call::Key(1),
            4 if at!(function, b"compute_key") => Call::Key(3),
            5 if at!(function, b"pbkdf2_hmac") => Call::Pbkdf2(0),
            4..=6 if at!(function, b"macN") => Call::Mac,
            _ => return None,
        };
        return Some(call);
    }
    if at!(module, b"public_key") {
        return Some(Call::PublicKey);
    }
    if at!(module, b"ssl")
        && ((arity == 2 && at!(function, b"listen"))
            || (2..=4).contains(&arity) && at!(function, b"connect"))
    {
        return Some(Call::Tls);
    }
    if at!(
        module,
        b"Elixir.Mint.HTTP",
        b"Elixir.Mint.HTTP1",
        b"Elixir.Mint.HTTP2"
    ) && (3..=4).contains(&arity)
        && at!(function, b"connect")
    {
        return Some(Call::Scheme);
    }
    if at!(module, b"Elixir.Finch") && (2..=5).contains(&arity) && at!(function, b"build") {
        return Some(Call::Web(1));
    }
    if (at!(
        module,
        b"Elixir.Req",
        b"Elixir.HTTPoison",
        b"Elixir.HTTPoison.Base"
    ) && arity > 0
        && at!(
            function,
            b"get",
            b"get!",
            b"post",
            b"post!",
            b"put",
            b"put!",
            b"patch",
            b"patch!",
            b"delete",
            b"delete!",
            b"head",
            b"head!",
            b"options",
            b"options!"
        ))
        || (at!(module, b"hackney") && arity == 1 && at!(function, b"request"))
    {
        return Some(Call::Web(0));
    }
    if at!(module, b"Elixir.Req") && arity > 0 && at!(function, b"request", b"request!") {
        return Some(Call::Web(0));
    }
    if at!(module, b"Elixir.Finch")
        && at!(
            function,
            b"request",
            b"request!",
            b"stream",
            b"stream_while"
        )
    {
        return Some(Call::Web(0));
    }
    if at!(
        module,
        b"hackney",
        b"Elixir.HTTPoison",
        b"Elixir.HTTPoison.Base"
    ) && arity > 1
        && at!(function, b"request", b"request!")
    {
        return Some(Call::Web(1));
    }
    if at!(module, b"Elixir.Plug.Crypto.KeyGenerator")
        && (2..=3).contains(&arity)
        && at!(function, b"generate")
    {
        return Some(Call::Plain("PBKDF2", "keyderive"));
    }
    if at!(
        module,
        b"Elixir.Plug.Crypto.MessageVerifier",
        b"Elixir.Plug.Crypto"
    ) && arity > 0
        && at!(function, b"sign", b"verify")
    {
        return Some(Call::Runtime);
    }
    if at!(
        module,
        b"Elixir.Plug.Crypto.MessageEncryptor",
        b"Elixir.Plug.Crypto"
    ) && arity > 0
        && at!(function, b"encrypt", b"decrypt")
    {
        return Some(Call::Runtime);
    }
    if at!(module, b"Elixir.Joken.Signer") && (2..=3).contains(&arity) && at!(function, b"create") {
        return Some(Call::Token);
    }
    if at!(
        module,
        b"Elixir.Joken",
        b"Elixir.Joken.Signer",
        b"Elixir.JOSE.JWT",
        b"Elixir.JOSE.JWK",
        b"Elixir.JOSE.JWS",
        b"Elixir.JOSE.JWE",
        b"jose_jwt",
        b"jose_jwk",
        b"jose_jws",
        b"jose_jwe"
    ) && arity > 0
        && at!(
            function,
            b"sign",
            b"verify",
            b"verify_strict",
            b"encrypt",
            b"decrypt",
            b"generate_and_sign",
            b"generate_and_sign!",
            b"verify_and_validate",
            b"verify_and_validate!",
            b"block_encrypt",
            b"block_decrypt",
            b"generate_key",
            b"derive_key"
        )
    {
        return Some(Call::Runtime);
    }
    if arity > 0
        && at!(
            function,
            b"hash_pwd_salt",
            b"verify_pass",
            b"add_hash",
            b"dummy_check",
            b"hash_password",
            b"verify_password",
            b"hash_secret",
            b"checkpass",
            b"gen_salt",
            b"pbkdf2",
            b"pbkdf2_hmac"
        )
        || arity == 0 && at!(function, b"no_user_verify", b"dummy_check", b"gen_salt")
    {
        let algorithm = if at!(
            module,
            b"Elixir.Bcrypt",
            b"Elixir.Bcrypt.Base",
            b"bcrypt",
            b"bcrypt_nif"
        ) {
            "bcrypt"
        } else if at!(
            module,
            b"Elixir.Argon2",
            b"Elixir.Argon2.Base",
            b"argon2",
            b"argon2_nif"
        ) {
            "Argon2"
        } else if at!(module, b"Elixir.Pbkdf2", b"Elixir.Pbkdf2.Base", b"pbkdf2") {
            "PBKDF2"
        } else if at!(
            module,
            b"Elixir.Comeonin",
            b"Elixir.Comeonin.Bcrypt",
            b"Elixir.Comeonin.Argon2",
            b"Elixir.Comeonin.Pbkdf2"
        ) {
            return Some(Call::Runtime);
        } else {
            return None;
        };
        return Some(Call::Plain(algorithm, "keyderive"));
    }
    None
}

#[derive(Clone, Copy)]
pub(super) enum Dispatch {
    Apply,
    MakeFun,
    Spawn(usize, bool),
}

pub(super) fn dispatch(target: Target<'_>) -> Option<Dispatch> {
    let Target {
        module,
        function,
        arity,
    } = target;
    if !at!(module, b"erlang") {
        return None;
    }
    if (2..=3).contains(&arity) && at!(function, b"apply") {
        return Some(Dispatch::Apply);
    }
    if arity == 3 && at!(function, b"make_fun") {
        return Some(Dispatch::MakeFun);
    }
    let arities = if at!(
        function,
        b"spawn",
        b"spawn_link",
        b"spawn_monitor",
        b"spawn_request"
    ) {
        (1, 3)
    } else if at!(function, b"spawn_opt") {
        (2, 4)
    } else if at!(function, b"hibernate") {
        (0, 3)
    } else {
        return None;
    };
    match arity {
        value if value == arities.1 => Some(Dispatch::Spawn(0, true)),
        value if value == arities.1 + 1 => Some(Dispatch::Spawn(1, true)),
        value if arities.0 != 0 && value == arities.0 => Some(Dispatch::Spawn(0, false)),
        value if arities.0 != 0 && value == arities.0 + 1 => Some(Dispatch::Spawn(1, false)),
        _ => None,
    }
}

pub(super) struct Site<'a, 'f, 'i> {
    pub into: &'i mut Cryptography,
    pub file: &'f File<'f>,
    pub caller: &'i str,
    pub line: Line<'a>,
}

impl Site<'_, '_, '_> {
    pub fn missed(&mut self, reason: &'static str) {
        self.into.missed(self.file.path, reason);
    }

    fn place(&self, target: Target<'_>) -> Occurrence {
        Occurrence {
            evidence: Evidence::OwnCall,
            location: self.file.path.to_owned(),
            line: self.line.number,
            symbol: format!(
                "{}:{}/{}",
                name(target.module),
                name(target.function),
                target.arity
            ),
            caller: Some(name(self.caller)),
            source: self.line.source.map(name),
        }
    }

    pub fn call<'a>(
        &mut self,
        target: Target<'_>,
        args: impl Fn(usize) -> Value<'a>,
        terms: &Terms<'a>,
    ) -> Result<(), &'static str> {
        let Some(call) = meaning(target) else {
            return Ok(());
        };
        // A long path or atom may be reused by every instruction.
        self.file
            .budget
            .spend(
                self.file.path.len()
                    + self.caller.len()
                    + target.module.len()
                    + target.function.len()
                    + 64,
            )
            .ok_or(SPENT)?;
        let place = self.place(target);
        match call {
            Call::Hash(at) => {
                self.algorithm(args(at).atom().and_then(algorithms::hash), "digest", &place)
            }
            Call::Mac => {
                let subtype = args(1).atom();
                let algorithm = match args(0).atom() {
                    Some(kind) if at!(kind, b"hmac") => {
                        let known = subtype.and_then(algorithms::hmac);
                        if known.is_none() {
                            self.missed(CHOSEN);
                        }
                        known.or_else(|| algorithms::named("HMAC"))
                    }
                    Some(kind) if at!(kind, b"cmac") => {
                        self.algorithm(subtype.and_then(cipher), "tag", &place);
                        algorithms::named("CMAC")
                    }
                    Some(kind) if at!(kind, b"poly1305") => algorithms::named("Poly1305"),
                    _ => None,
                };
                self.algorithm(algorithm, "tag", &place);
            }
            Call::Cipher => {
                if let Some(algorithm) = args(0).atom().and_then(cipher) {
                    let flags = args(target.arity - 1);
                    let flag = flags.atom().or_else(|| {
                        option(flags, keys!(b"encrypt"), terms, self.file).and_then(Value::atom)
                    });
                    let operation = match flag {
                        Some(flag) if at!(flag, b"false") => Some("decrypt"),
                        Some(flag) if at!(flag, b"true") => Some("encrypt"),
                        _ => None,
                    };
                    self.into.found(algorithm, operation, place);
                } else {
                    self.missed(CHOSEN);
                }
            }
            Call::Sign(operation) => {
                let extended = if operation == "sign" { 5 } else { 6 };
                let options = if target.arity == extended {
                    args(extended - 1)
                } else {
                    Value::Nil
                };
                let scheme = args(0)
                    .atom()
                    .and_then(|kind| signature(kind, options, terms));
                self.algorithm(scheme, operation, &place);
                let digest = args(1).atom();
                if !digest.is_some_and(|digest| at!(digest, b"none")) {
                    self.algorithm(digest.and_then(algorithms::hash), "digest", &place);
                }
            }
            Call::Key(parameter) => {
                let detail = args(parameter);
                let kind = args(0).atom();
                let algorithm = kind.and_then(|kind| key(kind, detail, terms));
                self.algorithm(
                    algorithm,
                    if parameter == 1 {
                        "keygen"
                    } else {
                        "keyderive"
                    },
                    &place,
                );
                if let Some(kind) = kind {
                    if at!(kind, b"ecdh", b"eddh", b"eddsa", b"ecdsa") && detail.atom().is_none() {
                        self.missed(CHOSEN);
                    }
                }
            }
            Call::Pbkdf2(at) => {
                self.algorithm(algorithms::named("PBKDF2"), "keyderive", &place);
                self.algorithm(args(at).atom().and_then(algorithms::hmac), "tag", &place);
            }
            Call::PublicKey => self.public_key(target, args, terms, &place),
            Call::Tls => {
                let options = match target.arity {
                    2 => args(1),
                    3 if terms.pair(args(1)).is_some() || matches!(args(1), Value::Nil) => args(1),
                    3 | 4 => args(2),
                    _ => Value::Unknown,
                };
                self.tls(options, terms, place);
            }
            Call::Scheme => match args(0).atom() {
                Some(scheme) if at!(scheme, b"https") => {
                    self.into.found_checked(checks::Checks::Unseen, place);
                }
                Some(scheme) if at!(scheme, b"http") => {}
                _ => self.missed(crate::crypto::ADDRESS),
            },
            Call::Web(at) => {
                let argument = args(at);
                let url = option(argument, keys!(b"url"), terms, self.file).unwrap_or(argument);
                match url.text() {
                    Some(url) if url.starts_with("https://") => {
                        self.into.found_checked(checks::Checks::Unseen, place);
                    }
                    Some(url) if url.starts_with("http://") => {}
                    _ => self.missed(crate::crypto::ADDRESS),
                }
            }
            Call::Plain(algorithm, operation) => {
                self.algorithm(algorithms::named(algorithm), operation, &place)
            }
            Call::Token => {
                let known = args(0).text().map(algorithms::token).unwrap_or_default();
                if known.is_empty() {
                    self.missed(CHOSEN);
                }
                for algorithm in known {
                    self.into.found(algorithm, None, place.clone());
                }
            }
            Call::Runtime => self
                .into
                .missed(self.file.path, format!("{CHOSEN} at {}", place.symbol)),
        }
        if self.file.budget.is_spent() {
            return Err(SPENT);
        }
        Ok(())
    }

    fn algorithm(
        &mut self,
        algorithm: Option<algorithms::Algorithm>,
        function: &'static str,
        place: &Occurrence,
    ) {
        if let Some(algorithm) = algorithm {
            self.into.found(algorithm, Some(function), place.clone());
        } else {
            self.missed(CHOSEN);
        }
    }

    fn public_key<'a>(
        &mut self,
        target: Target<'_>,
        args: impl Fn(usize) -> Value<'a>,
        terms: &Terms<'a>,
        place: &Occurrence,
    ) {
        let Target {
            function, arity, ..
        } = target;
        if at!(function, b"sign", b"verify") {
            if !args(1).atom().is_some_and(|digest| at!(digest, b"none")) {
                self.algorithm(args(1).atom().and_then(algorithms::hash), "digest", place);
            }
            self.missed(CHOSEN); // The type of the key selects the signature.
        } else if at!(
            function,
            b"encrypt_private",
            b"encrypt_public",
            b"decrypt_private",
            b"decrypt_public"
        ) {
            let options = if arity == 2 { Value::Nil } else { args(2) };
            let padding = option(options, keys!(b"rsa_padding"), terms, self.file);
            let algorithm = match padding.and_then(Value::atom) {
                Some(padding) if at!(padding, b"rsa_pkcs1_oaep_padding") => {
                    algorithms::named("RSAES-OAEP")
                }
                Some(padding) if at!(padding, b"rsa_pkcs1_padding") => {
                    algorithms::named("RSAES-PKCS1")
                }
                None if matches!(options, Value::Nil) => algorithms::named("RSAES-PKCS1"),
                _ => None,
            };
            let action = if at!(function, b"encrypt_private", b"encrypt_public") {
                "encrypt"
            } else {
                "decrypt"
            };
            self.algorithm(algorithm, action, place);
        } else if at!(function, b"generate_key") {
            let algorithm = match terms.elements(args(0)) {
                Some([Value::Atom(kind), bits, _]) if at!(kind, b"rsa") => key(kind, *bits, terms),
                Some([Value::Atom(kind), detail]) if at!(kind, b"namedCurve") => {
                    key("ecdh", *detail, terms)
                }
                _ => None,
            };
            self.algorithm(algorithm, "keygen", place);
        } else if !at!(
            function,
            b"pem_decode",
            b"pem_encode",
            b"der_decode",
            b"der_encode",
            b"pkix_decode_cert",
            b"pkix_encode",
            b"pkix_is_issuer",
            b"pkix_issuer_id",
            b"pkix_subject_id",
            b"pkix_normalize_name",
            b"pkix_dist_point",
            b"pkix_dist_points",
            b"pkix_match_dist_point",
            b"pkix_crl_issuer",
            b"cacerts_get",
            b"cacerts_load",
            b"cacerts_clear"
        ) {
            self.missed(CHOSEN);
        }
    }

    fn tls(&mut self, options: Value<'_>, terms: &Terms<'_>, place: Occurrence) {
        let mut checks = checks::Checks::Unseen;
        let mut versions = BTreeSet::new();
        let mut suites = BTreeSet::new();
        let protocols = BTreeSet::from(["TLS"]);
        let mut tail = options;
        while let Some((head, rest)) = terms.pair(tail) {
            if self.file.budget.spend(1).is_none() {
                break;
            }
            tail = rest;
            let Some([Value::Atom(key), value]) = terms.elements(head) else {
                if head.atom().is_none() {
                    self.missed(TLS_OPTIONS);
                }
                continue;
            };
            if at!(key, b"verify") {
                match value.atom() {
                    Some(mode) if at!(mode, b"verify_none") => checks = checks::Checks::Off,
                    Some(mode) if at!(mode, b"verify_peer") => {}
                    _ => self.missed(checks::MAYBE),
                }
            } else if at!(key, b"verify_fun") {
                self.missed(checks::MAYBE);
            } else if at!(key, b"versions") {
                if let Some(items) = terms.list(*value, 256, self.file.budget) {
                    for item in items {
                        if let Some(version) = item
                            .atom()
                            .and_then(|text| settings::names::version(text, true))
                        {
                            versions.insert(version);
                        } else {
                            self.missed(TLS_OPTIONS);
                        }
                    }
                } else {
                    self.missed(TLS_OPTIONS);
                }
            } else if at!(key, b"ciphers") {
                if let Some(text) = value.text() {
                    for suite in text.split(':') {
                        self.suite(suite, &mut suites, &protocols, &place);
                    }
                } else if let Some(items) = terms.list(*value, 256, self.file.budget) {
                    for item in items {
                        if let Some(suite) = item.text() {
                            self.suite(suite, &mut suites, &protocols, &place);
                        } else {
                            self.missed(TLS_OPTIONS);
                        }
                    }
                } else {
                    self.missed(TLS_OPTIONS);
                }
            }
        }
        if !matches!(tail, Value::Nil) {
            self.missed(TLS_OPTIONS);
            self.missed(checks::MAYBE);
        }
        let found = self.into.found_checked(checks, place);
        found.versions.extend(versions);
        found.suites.extend(suites);
    }

    fn suite(
        &mut self,
        suite: &str,
        suites: &mut BTreeSet<&'static str>,
        protocols: &BTreeSet<&'static str>,
        place: &Occurrence,
    ) {
        if self
            .file
            .budget
            .spend(suite.len() + place.size() + 256)
            .is_none()
        {
            return;
        }
        if let Some((suite, algorithms)) = settings::names::suite(suite) {
            suites.insert(suite);
            for algorithm in algorithms {
                self.into
                    .found_in(algorithm, None, place.clone(), protocols);
            }
        } else {
            self.missed(TLS_OPTIONS);
        }
    }
}

fn option<'a>(
    options: Value<'a>,
    keys: &[&[u8]],
    terms: &Terms<'a>,
    file: &File<'_>,
) -> Option<Value<'a>> {
    if let Some(items) = terms.map(options) {
        for pair in items.as_chunks::<2>().0 {
            file.budget.spend(1)?;
            if pair[0].atom().is_some_and(|key| among(key, keys)) {
                return Some(pair[1]);
            }
        }
    }
    let mut tail = options;
    while let Some((head, rest)) = terms.pair(tail) {
        file.budget.spend(1)?;
        if let Some([Value::Atom(key), value]) = terms.elements(head) {
            if among(key, keys) {
                return Some(*value);
            }
        }
        tail = rest;
    }
    None
}

fn cipher(kind: &str) -> Option<algorithms::Algorithm> {
    let (name, bits) = if at!(kind, b"chacha20_poly1305") {
        ("ChaCha20-Poly1305", None)
    } else if at!(kind, b"chacha20") {
        ("ChaCha20", None)
    } else if at!(kind, b"des_ede3_cbc", b"des3_cbc") {
        ("3DES-CBC", None)
    } else if at!(kind, b"des_cbc") {
        ("DES-CBC", None)
    } else if at!(kind, b"rc4") {
        ("RC4", None)
    } else {
        let rest = kind.split_once('_')?;
        if !at!(rest.0, b"aes") {
            return None;
        }
        let (size, mode) = match rest.1.split_once('_') {
            Some((size, mode)) => (algorithms::size(size.parse().ok()?), mode),
            None => (None, rest.1),
        };
        let name = if at!(mode, b"gcm") {
            "AES-GCM"
        } else if at!(mode, b"ccm") {
            "AES-CCM"
        } else if at!(mode, b"cbc") {
            "AES-CBC"
        } else if at!(mode, b"ctr") {
            "AES-CTR"
        } else if at!(mode, b"ecb") {
            "AES-ECB"
        } else if at!(mode, b"cfb8", b"cfb128") {
            "AES-CFB"
        } else if at!(mode, b"ofb") {
            "AES-OFB"
        } else if at!(mode, b"xts") {
            "AES-XTS"
        } else {
            return None;
        };
        (name, size)
    };
    algorithms::named(name).map(|algorithm| algorithm.with(bits))
}

fn signature(kind: &str, options: Value<'_>, terms: &Terms<'_>) -> Option<algorithms::Algorithm> {
    let name = if at!(kind, b"rsa") {
        match options {
            Value::Nil => "RSASSA-PKCS1",
            _ => {
                let mut tail = options;
                let mut pss = false;
                // Options longer than this cannot prove which padding will be used.
                for _ in 0..32 {
                    let Some((head, rest)) = terms.pair(tail) else {
                        break;
                    };
                    tail = rest;
                    let [Value::Atom(key), value] = terms.elements(head)? else {
                        return None;
                    };
                    if at!(key, b"rsa_padding") {
                        let value = value.atom()?;
                        if at!(value, b"rsa_pkcs1_pss_padding") {
                            pss = true;
                        } else if !at!(value, b"rsa_pkcs1_padding") {
                            return None;
                        }
                    }
                }
                if !matches!(tail, Value::Nil) {
                    return None;
                }
                if pss {
                    "RSASSA-PSS"
                } else {
                    "RSASSA-PKCS1"
                }
            }
        }
    } else if at!(kind, b"ecdsa") {
        "ECDSA"
    } else if at!(kind, b"eddsa") {
        "EdDSA"
    } else if at!(kind, b"dss") {
        "DSA"
    } else {
        return None;
    };
    algorithms::named(name)
}

fn key(kind: &str, parameter: Value<'_>, terms: &Terms<'_>) -> Option<algorithms::Algorithm> {
    let curve = || parameter.atom().and_then(algorithms::curve);
    if at!(kind, b"rsa") {
        let size = parameter
            .integer()
            .or_else(|| terms.elements(parameter)?.first()?.integer())
            .and_then(|bits| i32::try_from(bits).ok())
            .and_then(algorithms::size);
        algorithms::named("RSA").map(|algorithm| algorithm.with(size))
    } else if at!(kind, b"ecdh", b"eddh") {
        match parameter.atom() {
            Some(curve) if at!(curve, b"x25519") => algorithms::named("X25519"),
            Some(curve) if at!(curve, b"x448") => algorithms::named("X448"),
            _ => algorithms::named("ECDH").map(|algorithm| algorithm.with(curve())),
        }
    } else if at!(kind, b"ecdsa") {
        algorithms::named("ECDSA").map(|algorithm| algorithm.with(curve()))
    } else if at!(kind, b"eddsa") {
        match parameter.atom() {
            Some(curve) if at!(curve, b"ed25519") => algorithms::named("Ed25519"),
            Some(curve) if at!(curve, b"ed448") => algorithms::named("Ed448"),
            _ => algorithms::named("EdDSA"),
        }
    } else if at!(kind, b"dh") {
        algorithms::named("DH")
    } else {
        None
    }
}
