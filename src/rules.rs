//! Opt-in build rules over what the scanner or a saved CycloneDX document says.

use crate::{
    crypto::{self, tls_version, TlsVersions, TLS_VERSIONS},
    cyclonedx, path_text, terminal_name, Budget,
};
use serde::{de, Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs::OpenOptions,
    io::Read,
    path::Path,
};

const RULE_BYTES: usize = 256 * 1024;
const MAX_RULES: usize = 128;
// Across all observations, path and embedded property bytes fit the document.
// A structural token pays for fixed per-observation and canonical-name work.
const WORK: usize =
    MAX_RULES.saturating_mul(cyclonedx::DOCUMENT_BYTES + 256 * cyclonedx::DOCUMENT_TOKENS);
const EXAMPLES: usize = 5;
const OPEN_USE: u8 = 1 << 7;
const MODES: &[&str] = &[
    "cbc", "ccm", "cfb", "ctr", "cts", "eax", "ecb", "gcm", "gcm-siv", "ocb", "ofb", "siv", "xts",
];
const EVIDENCE: &[&str] = &[
    "own-call",
    "dependency-call",
    "source",
    "config",
    "linked",
    "certificate",
    "library-name",
];

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Rule {
    pub(crate) id: String,
    pub(crate) because: String,
    #[serde(default, deserialize_with = "present")]
    algorithm: Option<String>,
    #[serde(default, deserialize_with = "present")]
    family: Option<String>,
    #[serde(default, deserialize_with = "present")]
    min_bits: Option<u32>,
    #[serde(default, deserialize_with = "present")]
    min_level: Option<u32>,
    #[serde(default, deserialize_with = "present")]
    mode: Option<String>,
    #[serde(default, deserialize_with = "present")]
    curve: Option<String>,
    #[serde(default, deserialize_with = "present")]
    protocol_version: Option<String>,
    #[serde(rename = "use", default, deserialize_with = "present")]
    use_as: Option<String>,
    #[serde(default, deserialize_with = "present")]
    evidence: Option<String>,
    #[serde(default, deserialize_with = "present")]
    ships: Option<String>,
    #[serde(default, deserialize_with = "present")]
    certificate_check: Option<String>,
    #[serde(default, deserialize_with = "present")]
    path: Option<String>,
}

fn present<'de, D, T>(input: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(input).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Options {
    unsure: Unsure,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Unsure {
    Allow,
    Fail,
}

pub struct Rules {
    rules: Vec<Rule>,
    fail_unsure: bool,
    built_in: bool,
}

fn read(path: &Path, most: usize) -> Result<Vec<u8>, String> {
    let error = |error: std::io::Error| format!("{}: {error}", path_text(path));
    if !path.metadata().map_err(error)?.is_file() {
        return Err(format!("{}: expected a regular file", path_text(path)));
    }
    let mut open = OpenOptions::new();
    open.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open.custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32);
    }
    let file = open.open(path).map_err(error)?;
    let metadata = file.metadata().map_err(error)?;
    if !metadata.is_file() {
        return Err(format!("{}: expected a regular file", path_text(path)));
    }
    if metadata.len() > most as u64 {
        return Err(format!(
            "{}:1: file is too large (limit {most} bytes)",
            path_text(path)
        ));
    }
    let mut bytes = Vec::new();
    file.take(most as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(error)?;
    if bytes.len() > most {
        return Err(format!(
            "{}:1: file is too large (limit {most} bytes)",
            path_text(path)
        ));
    }
    Ok(bytes)
}

impl Rules {
    pub fn load(path: &Path) -> Result<Self, String> {
        if path == Path::new("broken-today") {
            return Self::built_in();
        }
        let bytes = read(path, RULE_BYTES)?;
        Self::parse(&bytes).map_err(|error| format!("{}:{error}", path_text(path)))
    }

    fn built_in() -> Result<Self, String> {
        // Keep the rule text out of the scanner's own string tables.
        const LENGTH: usize = include_bytes!("rules/broken-today.jsonl").len();
        static TURNED: [u8; LENGTH] = crate::turned(include_bytes!("rules/broken-today.jsonl"));
        let bytes = crate::mark(&TURNED);
        let mut rules = Self::parse(&bytes).map_err(|error| format!("broken-today:{error}"))?;
        rules.built_in = true;
        Ok(rules)
    }

    /// A JSON object on each nonblank physical line. Deserialize the row directly
    /// so duplicate fields are errors as well as unknown ones.
    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        if bytes.len() > RULE_BYTES {
            return Err("1: rules file is too large".to_owned());
        }
        let mut rules = Vec::new();
        let mut options: Option<Options> = None;
        let mut ids = BTreeSet::new();
        for (index, row) in bytes.split(|&byte| byte == b'\n').enumerate() {
            if row.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            let error = |why: &str| format!("{}: {why}", index + 1);
            if row.len() > 4096 {
                return Err(error("rule line is too long"));
            }
            if row.iter().copied().find(|byte| !byte.is_ascii_whitespace()) != Some(b'{') {
                return Err(error("expected a JSON object"));
            }
            if let Ok(settings) = serde_json::from_slice::<Options>(row) {
                if options.replace(settings).is_some() {
                    return Err(error("duplicate unsure setting"));
                }
                continue;
            }
            let rule: Rule = serde_json::from_slice(row).map_err(|why| error(&why.to_string()))?;
            if rules.len() == MAX_RULES {
                return Err(error("too many rules"));
            }
            rule.validate().map_err(|why| error(&why))?;
            if !ids.insert(rule.id.clone()) {
                return Err(error("duplicate rule id"));
            }
            rules.push(rule);
        }
        if rules.is_empty() {
            return Err("1: expected at least one rule".to_owned());
        }
        Ok(Self {
            rules,
            fail_unsure: options.is_some_and(|settings| matches!(settings.unsure, Unsure::Fail)),
            built_in: false,
        })
    }
}

fn rsa(name: &str) -> bool {
    [
        "RSA",
        "RSAES-OAEP",
        "RSAES-PKCS1",
        "RSASSA-PKCS1",
        "RSASSA-PSS",
    ]
    .iter()
    .any(|base| variant(base, name))
}

fn variant(base: &str, name: &str) -> bool {
    let Some(prefix) = name
        .get(..base.len())
        .filter(|prefix| prefix.eq_ignore_ascii_case(base))
    else {
        return false;
    };
    let suffix = &name[prefix.len()..];
    if suffix.is_empty() {
        return true;
    }
    let Some(suffix) = suffix.strip_prefix('-') else {
        return false;
    };
    let suffix = if let Some((head, tail)) = suffix.split_once('-') {
        if MODES.iter().any(|mode| mode.eq_ignore_ascii_case(head)) {
            tail
        } else {
            suffix
        }
    } else {
        suffix
    };
    key_bits(suffix).is_some()
        || crypto::rule_curve(suffix)
        || MODES.iter().any(|mode| mode.eq_ignore_ascii_case(suffix))
}

fn algorithm_matches(wanted: &str, name: &str) -> bool {
    variant(wanted, name)
        || wanted == "RSA" && rsa(name)
        || wanted == "3DES" && name.eq_ignore_ascii_case("3DES-MAC")
        || wanted == "PBKDF2" && pbkdf2_digest(name)
}

fn pbkdf2_digest(name: &str) -> bool {
    name.get(..7)
        .is_some_and(|prefix| prefix.eq_ignore_ascii_case("PBKDF2-"))
        && crypto::rule_catalog().any(|item| {
            item.primitive == Some("hash") && item.name.eq_ignore_ascii_case(&name[7..])
        })
}

fn key_bits(parameter: &str) -> Option<u32> {
    let digits = parameter.strip_prefix("ffdhe").unwrap_or(parameter);
    if !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    digits.parse().ok().filter(|size| *size != 0)
}

fn known(value: Option<&str>, field: &str, words: &[&str]) -> Result<(), String> {
    if value.is_some_and(|value| !words.contains(&value)) {
        return Err(format!("unknown {field} value"));
    }
    Ok(())
}

impl Rule {
    fn validate(&self) -> Result<(), String> {
        if self.id.is_empty()
            || self.id.len() > 64
            || !self
                .id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"-_.".contains(&byte))
        {
            return Err(
                "id must have 1 to 64 letters, digits, dots, dashes or underscores".to_owned(),
            );
        }
        if self.because.trim().is_empty() || self.because.len() > 512 {
            return Err("because must have 1 to 512 bytes of text".to_owned());
        }
        let (algorithm, family) = (self.algorithm.as_deref(), self.family.as_deref());
        if algorithm.is_some_and(|word| !crypto::rule_catalog().any(|item| item.name == word)) {
            return Err("unknown algorithm".to_owned());
        }
        if family.is_some_and(|word| !crypto::rule_catalog().any(|item| item.family == Some(word)))
        {
            return Err("unknown family".to_owned());
        }
        known(self.mode.as_deref(), "mode", MODES)?;
        known(
            self.protocol_version.as_deref(),
            "protocol_version",
            TLS_VERSIONS,
        )?;
        known(
            self.use_as.as_deref(),
            "use",
            &["signature", "key-exchange", "hash", "cipher", "password"],
        )?;
        known(self.evidence.as_deref(), "evidence", EVIDENCE)?;
        known(
            self.ships.as_deref(),
            "ships",
            &["yes", "dependency", "not-found"],
        )?;
        known(
            self.certificate_check.as_deref(),
            "certificate_check",
            &["on", "off", "hostname-off"],
        )?;
        if self
            .curve
            .as_deref()
            .is_some_and(|curve| !crypto::rule_curve(curve))
        {
            return Err("unknown curve".to_owned());
        }
        if self.path.as_ref().is_some_and(|path| {
            path.is_empty() || path.len() > 512 || path.chars().any(char::is_control)
        }) {
            return Err("path must have 1 to 512 bytes of literal path text".to_owned());
        }
        if self
            .min_bits
            .is_some_and(|bits| !(2..=65_536).contains(&bits))
            || self
                .min_level
                .is_some_and(|bits| !(2..=512).contains(&bits))
        {
            return Err("min_bits must be 2 to 65536 and min_level 2 to 512".to_owned());
        }
        if !crypto::rule_catalog().any(|item| self.could_match(item)) {
            return Err("rule cannot match: its fields contradict each other".to_owned());
        }
        if [
            algorithm,
            family,
            self.mode.as_deref(),
            self.curve.as_deref(),
            self.protocol_version.as_deref(),
            self.use_as.as_deref(),
            self.evidence.as_deref(),
            self.ships.as_deref(),
            self.certificate_check.as_deref(),
            self.path.as_deref(),
        ]
        .into_iter()
        .all(|field| field.is_none())
            && self.min_bits.is_none()
            && self.min_level.is_none()
        {
            return Err("rule cannot match: name at least one condition".to_owned());
        }
        Ok(())
    }

    fn could_match(&self, item: crypto::RuleAlgorithm) -> bool {
        let tls = self.protocol_version.is_some() || self.certificate_check.is_some();
        let parameters = self.min_bits.is_some()
            || self.min_level.is_some()
            || self.mode.is_some()
            || self.curve.is_some()
            || self.use_as.is_some();
        self.algorithm
            .as_deref()
            .is_none_or(|name| algorithm_matches(name, item.name))
            && self
                .family
                .as_deref()
                .is_none_or(|name| item.family == Some(name))
            && (!tls || item.name == "TLS")
            && (!parameters || item.primitive.is_some())
            && self.mode.as_deref().is_none_or(|mode| {
                matches!(
                    item.primitive,
                    Some("ae" | "block-cipher" | "stream-cipher" | "key-wrap")
                ) && item.mode.is_none_or(|known| known == mode)
            })
            && self.curve.as_deref().is_none_or(|curve| {
                item.name == "EC"
                    || matches!(item.family, Some("ECDSA" | "ECDH" | "EdDSA" | "SM2"))
                        && item.parameter.is_none_or(|parameter| parameter == curve)
            })
            && self.min_bits.is_none_or(|limit| {
                known_size(item, item.parameter.unwrap_or("1")).is_some_and(|bits| bits < limit)
            })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Answer {
    Broken,
    Kept,
    Unknown,
}

impl Answer {
    fn known(answer: Option<bool>) -> Self {
        match answer {
            Some(true) => Self::Broken,
            Some(false) => Self::Kept,
            None => Self::Unknown,
        }
    }

    // A known mismatch rules out a candidate even if another field is absent.
    fn and(self, condition: Self) -> Self {
        match (self, condition) {
            (Self::Kept, _) | (_, Self::Kept) => Self::Kept,
            (Self::Unknown, _) | (_, Self::Unknown) => Self::Unknown,
            _ => Self::Broken,
        }
    }
}

#[derive(Default)]
struct Asset<'a> {
    name: Option<&'a str>,
    family: Option<&'a str>,
    mode: Option<&'a str>,
    curve: Option<&'a str>,
    bits: Option<u32>,
    level: Option<u64>,
    reported_version: Option<u8>,
    functions: u8,
    rsa_signature: bool,
    protocol: Option<bool>,
    combined: bool,
}

fn functions(list: &Value) -> u8 {
    list.as_array().into_iter().flatten().fold(0, |mask, word| {
        let bit = word.as_str().map_or(0, crypto::use_bit);
        mask | if bit == 0 { OPEN_USE } else { bit }
    })
}

pub(crate) fn place_versions(value: &Value) -> Option<TlsVersions> {
    let fields = value.as_object()?;
    let bits = |list: &Value| {
        list.as_array()?.iter().try_fold(0, |bits, word| {
            Some(bits | (1 << tls_version(word.as_str()?)?))
        })
    };
    if let Some(list) = fields.get("list") {
        if fields.len() != 1 {
            return None;
        }
        return Some(TlsVersions::List(bits(list)?));
    }
    if let Some(excluded) = fields.get("excluded") {
        let excluded = bits(excluded)?;
        let named = bits(fields.get("named")?)?;
        return (fields.len() == 2 && excluded != 0 && named & excluded == 0)
            .then_some(TlsVersions::Restricted { named, excluded });
    }
    let (mut min, mut max) = (None, None);
    let mut named = 0;
    let mut open = false;
    for (key, word) in fields {
        match key.as_str() {
            "min" => min = Some(tls_version(word.as_str()?)?),
            "max" => max = Some(tls_version(word.as_str()?)?),
            "named" => {
                let mask = bits(word)?;
                if mask == 0 {
                    return None;
                }
                named = mask;
            }
            "conflict" if fields.len() == 1 && word == true => return Some(TlsVersions::Conflict),
            "open" if word == true => open = true,
            _ => return None,
        }
    }
    if open {
        return (min.is_none() && max.is_none()).then_some(TlsVersions::Open(named));
    }
    if min.is_some() || max.is_some() {
        return Some(match TlsVersions::bounds(min, max) {
            TlsVersions::Bounds { .. } => TlsVersions::Bounds { min, max, named },
            TlsVersions::Open(bits) => TlsVersions::Open(bits | named),
            bounds => bounds,
        });
    }
    (named != 0).then_some(TlsVersions::Named(named))
}

fn property_values<'a>(value: &'a Value, field: &'a str) -> impl Iterator<Item = &'a Value> {
    value["properties"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(move |prop| prop["name"] == field)
        .map(|prop| &prop["value"])
}

fn properties<'a>(value: &'a Value, field: &'a str) -> impl Iterator<Item = &'a str> {
    property_values(value, field).filter_map(Value::as_str)
}

fn only<'a>(mut words: impl Iterator<Item = &'a str>) -> Option<&'a str> {
    let first = words.next()?;
    words.all(|word| word == first).then_some(first)
}

fn catalog_name(name: &str) -> Option<crypto::RuleAlgorithm> {
    if name.len() > 128 {
        return None;
    }
    crypto::rule_catalog()
        .filter(|item| variant(item.name, name) || item.name == "PBKDF2" && pbkdf2_digest(name))
        .max_by_key(|item| item.name.len())
}

fn known_size(item: crypto::RuleAlgorithm, parameter: &str) -> Option<u32> {
    if item.name == "DH" {
        if parameter.starts_with("ffdhe") {
            return crypto::security_levels::ffdhe_strength(parameter)
                .and_then(|_| key_bits(parameter));
        }
        return key_bits(parameter);
    }
    if rsa(item.name)
        || matches!(
            item.primitive,
            Some("block-cipher" | "stream-cipher" | "ae" | "key-wrap")
        )
        || item.name == "DSA"
    {
        return key_bits(parameter).filter(|_| !parameter.starts_with("ffdhe"));
    }
    None
}

fn saved_size(item: crypto::RuleAlgorithm, name: &str, parameter: Option<&str>) -> Option<u32> {
    let sized = name
        .get(item.name.len()..)?
        .strip_prefix('-')
        .and_then(|suffix| {
            let candidate = suffix.split_once('-').map_or(suffix, |(mode, size)| {
                if MODES.iter().any(|word| word.eq_ignore_ascii_case(mode)) {
                    size
                } else {
                    suffix
                }
            });
            known_size(item, candidate)
        });
    match parameter {
        Some(parameter) => known_size(item, parameter)
            .filter(|recorded| sized.is_none_or(|named| named == *recorded)),
        None => sized.or_else(|| known_size(item, item.parameter?)),
    }
}

impl<'a> Asset<'a> {
    fn saved(component: &'a Value) -> Self {
        let crypto = &component["cryptoProperties"];
        let algorithm = &crypto["algorithmProperties"];
        let protocol = &crypto["protocolProperties"];
        let protocol_name = protocol["type"].as_str().unwrap_or_default();
        let reported = component["name"].as_str().filter(|name| name.len() <= 128);
        let alias = reported.and_then(|name| match name.to_ascii_uppercase().as_str() {
            "SHA1WITHRSA" | "SHA-1WITHRSA" => Some(("SHA-1", true)),
            "SHA1" => Some(("SHA-1", false)),
            "DESEDE" => Some(("3DES", false)),
            "ARCFOUR" => Some(("RC4", false)),
            _ => None,
        });
        let candidate = match protocol_name {
            "tls" | "ssl" | "dtls" => Some("TLS"),
            _ => alias.map(|(name, _)| name).or(reported),
        };
        let item = candidate.and_then(catalog_name);
        let name = candidate.filter(|_| item.is_some());
        let parameter = algorithm["parameterSetIdentifier"].as_str();
        let protocol_type = match crypto["assetType"].as_str() {
            Some("protocol") => Some(true),
            Some("algorithm" | "certificate" | "related-crypto-material") => Some(false),
            _ if matches!(name, Some("TLS" | "SSH")) => Some(true),
            _ => None,
        };
        Self {
            name,
            family: item.and_then(|item| {
                let family = item.family?;
                algorithm["algorithmFamily"]
                    .as_str()
                    .is_none_or(|recorded| recorded == family)
                    .then_some(family)
            }),
            mode: item.and_then(|item| {
                let mode = algorithm["mode"].as_str();
                match (item.mode, mode) {
                    (Some(known), Some(mode)) if known != mode => None,
                    (known, mode) => known.or(mode.filter(|mode| MODES.contains(mode))),
                }
            }),
            curve: algorithm["ellipticCurve"]
                .as_str()
                .or(parameter)
                .and_then(|word| {
                    let tail = word.rsplit('/').next()?;
                    match tail {
                        "Curve25519" => Some("X25519"),
                        "Curve448" => Some("X448"),
                        _ if crypto::rule_curve(tail) => Some(tail),
                        _ => None,
                    }
                }),
            bits: item.and_then(|item| saved_size(item, name?, parameter)),
            level: algorithm["classicalSecurityLevel"]
                .as_u64()
                .filter(|level| *level != 0),
            reported_version: protocol["version"].as_str().and_then(|word| {
                let full = match (protocol_name, word) {
                    ("ssl" | "tls", "2.0") => "SSL 2.0",
                    ("ssl" | "tls", "3.0") => "SSL 3.0",
                    ("dtls", "1.0") => "DTLS 1.0",
                    ("dtls", "1.2") => "DTLS 1.2",
                    ("dtls", "1.3") => "DTLS 1.3",
                    _ => word,
                };
                tls_version(full)
            }),
            functions: functions(&algorithm["cryptoFunctions"])
                | alias
                    .filter(|(_, signature)| *signature)
                    .map_or(0, |_| crypto::use_bit("signature")),
            rsa_signature: alias.is_some_and(|(_, signature)| signature),
            protocol: protocol_type,
            combined: component["evidence"]["occurrences"]
                .as_array()
                .is_some_and(|places| places.len() > 1)
                || properties(component, "oyzu-cbom:occurrences")
                    .next()
                    .is_some(),
        }
    }
}

#[derive(Clone, Copy, Default)]
struct Place<'a> {
    path: Option<&'a str>,
    line: Option<u64>,
    evidence: Option<&'a str>,
    ships: Option<&'a str>,
    check: Option<&'a str>,
    password: bool,
    uses: Option<u8>,
    versions: TlsVersions,
    invalid: bool,
    fields: u8,
    aggregate: bool,
}

impl<'a> Place<'a> {
    fn live(place: &'a Value) -> Self {
        Self {
            path: place["location"].as_str().filter(|path| !path.is_empty()),
            line: place["line"].as_u64(),
            evidence: place["evidence"].as_str(),
            ships: place["ships"].as_str(),
            check: place["certificate_check"].as_str(),
            password: place["password_stretching"]["scheme"].is_string()
                || place["password"] == true,
            uses: place["uses"].as_array().map(|_| functions(&place["uses"])),
            versions: place_versions(&place["versions"]).unwrap_or_default(),
            ..Self::default()
        }
    }

    fn saved(place: &'a Value, asset_place: &Self, facts: Self) -> Self {
        let context = place["additionalContext"]
            .as_str()
            .and_then(|context| context.split([' ', ',', ';']).next());
        let evidence = context
            .filter(|word| EVIDENCE.contains(word))
            .or(asset_place.evidence);
        Self {
            path: place["location"].as_str().filter(|path| !path.is_empty()),
            line: place["line"].as_u64(),
            evidence,
            ships: facts.ships.or(asset_place.ships),
            check: facts.check.or(asset_place.check),
            password: facts.password,
            uses: facts.uses.or(asset_place.uses),
            versions: facts.versions,
            invalid: facts.invalid,
            ..Self::default()
        }
    }
}

fn test<T>(wanted: Option<T>, observed: Option<T>, predicate: impl FnOnce(T, T) -> bool) -> Answer {
    match wanted {
        None => Answer::Broken,
        Some(wanted) => Answer::known(observed.map(|value| predicate(wanted, value))),
    }
}

fn equal(wanted: &str, value: &str) -> bool {
    wanted == value
}

impl Rule {
    fn ask(&self, asset: &Asset<'_>, place: &Place<'_>, built_in: bool) -> Answer {
        if place.invalid {
            return Answer::Unknown;
        }
        let asks_algorithm = self.algorithm.is_some()
            || self.family.is_some()
            || self.min_bits.is_some()
            || self.min_level.is_some()
            || self.mode.is_some()
            || self.curve.is_some()
            || self.use_as.is_some();
        if asks_algorithm && asset.name.is_none() {
            return Answer::Unknown;
        }
        if matches!(asset.name, Some("PBES1" | "PBES2"))
            && (self.family.is_some()
                || self.algorithm.as_deref().is_some_and(|name| {
                    !matches!(name, "PBES1" | "PBES2")
                        && crypto::rule_catalog().any(|item| {
                            item.name == name
                                && matches!(
                                    item.primitive,
                                    Some(
                                        "hash"
                                            | "block-cipher"
                                            | "stream-cipher"
                                            | "ae"
                                            | "mac"
                                            | "kdf"
                                    )
                                )
                        })
                }))
        {
            // A scheme name leaves its constituent algorithms open.
            return Answer::Unknown;
        }
        let mut scope = test(self.algorithm.as_deref(), asset.name, |wanted, name| {
            algorithm_matches(wanted, name)
                || asset.rsa_signature && algorithm_matches(wanted, "RSASSA-PKCS1")
        })
        .and(test(self.family.as_deref(), asset.family, equal));
        let is_tls_rule = self.protocol_version.is_some() || self.certificate_check.is_some();
        if is_tls_rule {
            scope = scope.and(Answer::known(asset.protocol.and_then(|protocol| {
                if protocol {
                    asset.name.map(|name| name.eq_ignore_ascii_case("TLS"))
                } else {
                    Some(false)
                }
            })));
        }
        if scope == Answer::Kept {
            return scope;
        }
        let evidence = place.evidence.filter(|word| EVIDENCE.contains(word));
        if built_in
            && (evidence == Some("library-name") || evidence.is_none() && place.path.is_none())
        {
            return Answer::Unknown;
        }
        let use_as = self.use_as.as_deref().map(|wanted| {
            let usage = crypto::use_bit(wanted);
            if wanted == "password" && place.password {
                return Some(true);
            }
            let uses = place.uses.unwrap_or(0)
                | if asset.rsa_signature {
                    crypto::use_bit("signature")
                } else {
                    0
                };
            if uses & usage != 0 {
                return Some(true);
            }
            if uses == 0
                || uses & OPEN_USE != 0
                || wanted == "signature" && uses == crypto::use_bit("hash")
            {
                // A digest alone doesn't show where the resulting bytes go.
                return None;
            }
            if wanted == "password" {
                return None;
            }
            Some(false)
        });
        let version = self.protocol_version.as_deref().map(|wanted| {
            let wanted = tls_version(wanted)?;
            if place.versions == TlsVersions::Unseen
                && !asset.combined
                && asset.reported_version == Some(wanted)
            {
                return Some(true);
            }
            place.versions.answer(wanted)
        });
        let check = place
            .check
            .filter(|word| matches!(*word, "on" | "off" | "hostname-off"));
        let answer = scope
            .and(test(self.min_bits, asset.bits, |limit, bits| bits < limit))
            .and(test(
                self.min_level.map(u64::from),
                asset.level,
                |limit, bits| bits < limit,
            ))
            .and(test(self.mode.as_deref(), asset.mode, equal))
            .and(test(self.curve.as_deref(), asset.curve, equal))
            .and(test(self.path.as_deref(), place.path, |prefix, path| {
                path.strip_prefix(prefix).is_some_and(|suffix| {
                    suffix.is_empty()
                        || prefix.ends_with('/')
                        || suffix.starts_with('/')
                        || suffix.starts_with("!/")
                })
            }))
            .and(test(self.evidence.as_deref(), evidence, equal))
            .and(test(
                self.ships.as_deref(),
                place
                    .ships
                    .filter(|word| matches!(*word, "yes" | "dependency" | "not-found")),
                equal,
            ))
            .and(test(
                self.certificate_check.as_deref(),
                check,
                |wanted, check| wanted == check || wanted == "off" && check == "hostname-off",
            ))
            .and(use_as.map_or(Answer::Broken, Answer::known))
            .and(version.map_or(Answer::Broken, Answer::known));
        if built_in && evidence.is_none() && answer == Answer::Kept {
            Answer::Unknown
        } else {
            answer
        }
    }
}

#[derive(Default, Serialize)]
struct Row<'a> {
    id: &'a str,
    because: String,
    broken: usize,
    kept: usize,
    unknown: usize,
    broken_at: Vec<String>,
    unknown_at: Vec<String>,
}

#[derive(Serialize)]
pub struct Report<'a> {
    rules: Vec<Row<'a>>,
    unread: usize,
    unread_at: Vec<String>,
    status: u8,
    #[serde(skip)]
    hits: BTreeMap<PlaceKey, VecDeque<Option<usize>>>,
}

type PlaceKey = (String, String, Option<u64>, String);

fn place_key(name: &str, place: &Value) -> PlaceKey {
    (
        name.to_owned(),
        place["location"].as_str().unwrap_or_default().to_owned(),
        place["line"].as_u64(),
        place["symbol"].as_str().unwrap_or_default().to_owned(),
    )
}

impl Report<'_> {
    pub(crate) fn take_break(&mut self, name: &str, place: &Value) -> Option<(&str, &str)> {
        let index = self
            .hits
            .get_mut(&place_key(name, place))?
            .pop_front()
            .flatten()?;
        let row = &self.rules[index];
        Some((row.id, &row.because))
    }
    pub fn status(&self) -> u8 {
        self.status
    }

    pub fn text(&self) -> String {
        use std::fmt::Write;
        let mut out = String::new();
        if self.status != 3 {
            out.push_str("No rule is broken in what was read. ");
        }
        if self.unread == 1 {
            out.push_str("1 part was not read.\n");
        } else {
            let _ = writeln!(out, "{} parts were not read.", self.unread);
        }
        write_examples(&mut out, &self.unread_at, self.unread);
        for row in &self.rules {
            let _ = writeln!(
                out,
                "{}: {} broken, {} kept, {} couldn't tell. {}",
                row.id, row.broken, row.kept, row.unknown, row.because
            );
            if row.broken != 0 {
                out.push_str("  broken at:\n");
                write_examples(&mut out, &row.broken_at, row.broken);
            }
            if row.unknown != 0 {
                out.push_str("  couldn't tell at:\n");
                write_examples(&mut out, &row.unknown_at, row.unknown);
            }
        }
        out
    }
}

fn write_examples(out: &mut String, examples: &[String], total: usize) {
    use std::fmt::Write;
    for example in examples {
        let _ = writeln!(out, "    {example}");
    }
    if total > examples.len() {
        let _ = writeln!(out, "    and {} more", total - examples.len());
    }
}

fn clean(text: &str) -> String {
    terminal_name(&crypto::name(text))
}

struct Evaluation<'a> {
    rules: &'a Rules,
    report: Report<'a>,
    budget: Budget,
    track_hits: bool,
}

impl<'a> Evaluation<'a> {
    fn new(rules: &'a Rules, track_hits: bool) -> Self {
        Self {
            rules,
            report: Report {
                rules: rules
                    .rules
                    .iter()
                    .map(|rule| Row {
                        id: &rule.id,
                        because: clean(&rule.because),
                        ..Row::default()
                    })
                    .collect(),
                unread: 0,
                unread_at: Vec::new(),
                status: 0,
                hits: BTreeMap::new(),
            },
            budget: Budget::of(WORK),
            track_hits,
        }
    }

    fn spend(&self, amount: usize) -> Result<(), String> {
        self.budget
            .spend(amount)
            .ok_or_else(|| "rules evaluation asks for too much work".to_owned())
    }

    fn missed(&mut self, where_: &str) {
        self.report.unread += 1;
        if self.report.unread_at.len() < EXAMPLES {
            self.report.unread_at.push(clean(where_));
        }
    }

    fn observe(
        &mut self,
        asset: &Asset<'_>,
        place: &Place<'_>,
        fallback: &str,
    ) -> Result<(), String> {
        self.observe_count(asset, place, fallback, 1).map(|_| ())
    }

    fn observe_count(
        &mut self,
        asset: &Asset<'_>,
        place: &Place<'_>,
        fallback: &str,
        observations: usize,
    ) -> Result<Option<usize>, String> {
        // Every repetition of a rule can compare a prefix and several short words.
        self.spend(
            self.rules.rules.len() * (256 + place.path.map_or(0, |path| path.len().min(513))),
        )?;
        let mut first_break = None;
        for (index, (rule, row)) in self
            .rules
            .rules
            .iter()
            .zip(&mut self.report.rules)
            .enumerate()
        {
            if place.aggregate
                && (rule.certificate_check.is_none()
                    || rule.path.is_some()
                    || rule.evidence.is_some()
                    || rule.ships.is_some())
            {
                continue;
            }
            let (count, places) = match rule.ask(asset, place, self.rules.built_in) {
                Answer::Kept => {
                    row.kept = row.kept.saturating_add(observations);
                    continue;
                }
                Answer::Broken => {
                    first_break.get_or_insert(index);
                    (&mut row.broken, &mut row.broken_at)
                }
                Answer::Unknown => (&mut row.unknown, &mut row.unknown_at),
            };
            *count = count.saturating_add(observations);
            if !place.aggregate && places.len() < EXAMPLES {
                let mut path = clean(place.path.unwrap_or(fallback));
                if let Some(line) = place.line.filter(|line| *line != 0) {
                    use std::fmt::Write;
                    let _ = write!(path, ":{line}");
                }
                places.push(path);
            }
        }
        Ok(first_break)
    }

    fn finish(mut self, strict: bool) -> Report<'a> {
        self.report.status = if self.report.rules.iter().any(|row| row.broken != 0) {
            3
        } else if (strict || self.rules.fail_unsure)
            && (self.report.unread != 0 || self.report.rules.iter().any(|row| row.unknown != 0))
        {
            4
        } else {
            0
        };
        self.report
    }
}

impl Rules {
    pub fn scan(
        &self,
        artifacts: &[cyclonedx::Artifact<'_>],
        strict: bool,
    ) -> Result<Report<'_>, String> {
        self.check_document(&cyclonedx::bill(artifacts), strict)
    }

    pub fn check_document(&self, document: &Value, strict: bool) -> Result<Report<'_>, String> {
        cyclonedx::validate_export(document)?;
        self.evaluate(document, strict, false)
    }

    pub fn scan_sarif(
        &self,
        artifacts: &[cyclonedx::Artifact<'_>],
        strict: bool,
    ) -> Result<Report<'_>, String> {
        let document = cyclonedx::bill(artifacts);
        cyclonedx::validate_export(&document)?;
        self.evaluate(&document, strict, true)
    }

    pub fn check(&self, path: &Path, strict: bool) -> Result<Report<'_>, String> {
        let bytes = read(path, cyclonedx::DOCUMENT_BYTES)?;
        self.check_bytes(&bytes, strict)
            .map_err(|error| format!("{}: {error}", path_text(path)))
    }

    pub fn check_bytes(&self, bytes: &[u8], strict: bool) -> Result<Report<'_>, String> {
        let document = document(bytes)?;
        self.evaluate(&document, strict, false)
    }

    fn evaluate(
        &self,
        document: &Value,
        strict: bool,
        track_hits: bool,
    ) -> Result<Report<'_>, String> {
        let mut evaluation = Evaluation::new(self, track_hits);
        let mut has_coverage = false;
        let mut named_gaps = BTreeSet::new();
        let components = list(document, "components")?;
        let supports_crypto = matches!(document["specVersion"].as_str(), Some("1.6" | "1.7"));
        let own = supports_crypto
            && document["metadata"]["tools"]["components"]
                .as_array()
                .is_some_and(|tools| tools.iter().any(|tool| tool["name"] == crate::TOOL));
        for component in components {
            evaluation.component(component, &mut has_coverage, &mut named_gaps)?;
        }
        if let Some(component) = document["metadata"].get("component") {
            evaluation.component(component, &mut has_coverage, &mut named_gaps)?;
        }
        let compositions = list(document, "compositions")?;
        let mut inventory = BTreeSet::new();
        let mut complete = BTreeSet::new();
        let mut all_identified = crypto_refs(components, &mut inventory);
        if let Some(root) = document["metadata"].get("component") {
            all_identified &= crypto_refs(std::slice::from_ref(root), &mut inventory);
        }
        for composition in compositions {
            let assemblies = list(composition, "assemblies")?;
            let refs = list(composition, "dependencies")?;
            let applies = supports_crypto
                && (own
                    || assemblies.iter().chain(refs).any(|value| {
                        value
                            .as_str()
                            .is_some_and(|value| inventory.contains(value))
                    }));
            if !applies {
                continue;
            }
            if composition["aggregate"] != "complete" {
                for reference in refs.iter().chain(assemblies) {
                    let reference = reference
                        .as_str()
                        .ok_or("CBOM dependency reference must be text")?;
                    if reference.len() > 1024 || !named_gaps.contains(reference) {
                        evaluation.missed(reference);
                    }
                }
                if refs.is_empty() && assemblies.is_empty() {
                    evaluation.missed("CBOM reports incomplete or unknown coverage");
                }
            } else {
                complete.extend(assemblies.iter().chain(refs).filter_map(Value::as_str));
            }
        }
        if !(own && has_coverage
            || all_identified && !inventory.is_empty() && inventory.is_subset(&complete))
        {
            evaluation.missed("CBOM has no coverage information");
        }
        Ok(evaluation.finish(strict))
    }
}

fn crypto_refs<'a>(components: &'a [Value], refs: &mut BTreeSet<&'a str>) -> bool {
    let mut identified = true;
    for component in components {
        if component["type"] == "cryptographic-asset" {
            identified &= component["bom-ref"]
                .as_str()
                .is_some_and(|id| refs.insert(id));
        }
        if let Some(inner) = component["components"].as_array() {
            identified &= crypto_refs(inner, refs);
        }
    }
    identified
}

fn list<'a>(document: &'a Value, key: &str) -> Result<&'a [Value], String> {
    match document.get(key) {
        None => Ok(&[]),
        Some(Value::Array(values)) => Ok(values),
        _ => Err(format!("CBOM {key} must be an array")),
    }
}

impl Evaluation<'_> {
    fn retained(
        &mut self,
        component: &Value,
        asset: &Asset<'_>,
        fallback: &str,
    ) -> Result<(), String> {
        let expected =
            properties(component, "oyzu-cbom:occurrences").try_fold(0_usize, |total, text| {
                let (seen, _) = text.split_once(" in ")?;
                let (_, shown) = text.rsplit_once(", ")?;
                let shown: usize = shown.strip_suffix(" listed")?.parse().ok()?;
                total.checked_add(seen.parse::<usize>().ok()?.checked_sub(shown)?)
            });
        let mut total = 0_usize;
        for text in properties(component, "oyzu-cbom:retained-evidence") {
            self.spend(text.len())?;
            cyclonedx::DocumentLimit::default()
                .charge(text.as_bytes())
                .map_err(|error| error.to_string())?;
            let Unique(records) = serde_json::from_str(text).map_err(|error| error.to_string())?;
            let prefix = records["prefix"]
                .as_str()
                .filter(|prefix| prefix.len() <= 4096)
                .ok_or("CBOM retained evidence has an invalid path prefix")?;
            let records = records["places"]
                .as_object()
                .ok_or("CBOM retained evidence must be an object")?;
            for (facts, count) in records {
                self.spend(prefix.len())?;
                let count = count
                    .as_u64()
                    .and_then(|count| usize::try_from(count).ok())
                    .filter(|count| *count > 0 && *count <= cyclonedx::DOCUMENT_TOKENS)
                    .ok_or("CBOM retained evidence has an invalid count")?;
                let Unique(facts) =
                    serde_json::from_str(facts).map_err(|error| error.to_string())?;
                let mut place = Place::live(&facts);
                let path = facts["location"]
                    .as_str()
                    .map(|suffix| format!("{prefix}{suffix}"));
                place.path = path.as_deref().filter(|path| !path.is_empty());
                place.invalid = !facts.is_object()
                    || facts.get("versions").is_some() && place.versions == TlsVersions::Unseen
                    || facts.get("uses").is_some()
                        && place.uses.is_none_or(|uses| uses & OPEN_USE != 0)
                    || facts.get("certificate_check").is_some()
                        && !matches!(place.check, Some("on" | "off" | "hostname-off"))
                    || facts.get("ships").is_some()
                        && !matches!(
                            place.ships,
                            Some("yes" | "dependency" | "not-found" | "unknown")
                        );
                self.observe_count(asset, &place, fallback, count)?;
                total = total.saturating_add(count);
            }
        }
        if expected != Some(total) {
            self.missed("additional finding locations were not recorded");
        }
        Ok(())
    }

    fn place_facts(
        &mut self,
        component: &Value,
        count: usize,
    ) -> Result<(BTreeMap<u64, Place<'static>>, usize), String> {
        let mut places = BTreeMap::<u64, Place<'static>>::new();
        let mut orphaned = 0;
        for (slot, field) in [
            "oyzu-cbom:occurrence-use",
            "oyzu-cbom:occurrence-versions",
            "oyzu-cbom:occurrence-ships",
            "oyzu-cbom:occurrence-certificate-check",
            "oyzu-cbom:password-stretching",
        ]
        .into_iter()
        .enumerate()
        {
            for raw in property_values(component, field) {
                let Some(text) = raw.as_str() else {
                    orphaned += 1;
                    continue;
                };
                self.spend(text.len())?;
                if text.len() > 4096 {
                    orphaned += 1;
                    continue;
                }
                let value = match serde_json::from_str::<Unique>(text) {
                    Ok(Unique(value)) => value,
                    Err(error) if error.to_string().starts_with("duplicate JSON member") => {
                        return Err(error.to_string())
                    }
                    Err(_) => {
                        orphaned += 1;
                        continue;
                    }
                };
                let Some(index) = value["occurrence"]
                    .as_u64()
                    .filter(|index| *index < count as u64)
                else {
                    orphaned += 1;
                    continue;
                };
                let place = places.entry(index).or_default();
                let previously_set = place.fields & (1 << slot) != 0;
                place.fields |= 1 << slot;
                match field {
                    "oyzu-cbom:occurrence-use" => {
                        let uses = value["uses"].is_array().then(|| functions(&value["uses"]));
                        place.invalid |= uses.is_none()
                            || uses.is_some_and(|uses| uses & OPEN_USE != 0)
                            || previously_set && uses != place.uses;
                        place.uses = uses;
                    }
                    "oyzu-cbom:occurrence-versions" => {
                        let versions = place_versions(&value["versions"]);
                        place.invalid |= versions.is_none();
                        place.versions = place
                            .versions
                            .merge(versions.unwrap_or(TlsVersions::Open(0)));
                    }
                    "oyzu-cbom:occurrence-ships" => {
                        let ships = ["yes", "dependency", "not-found", "unknown"]
                            .into_iter()
                            .find(|word| value["value"] == *word);
                        place.invalid |= ships.is_none() || previously_set && ships != place.ships;
                        place.ships = ships;
                    }
                    "oyzu-cbom:occurrence-certificate-check" => {
                        let check = ["on", "off", "hostname-off"]
                            .into_iter()
                            .find(|word| value["value"] == *word);
                        place.invalid |= check.is_none() || previously_set && check != place.check;
                        place.check = check;
                    }
                    "oyzu-cbom:password-stretching" => {
                        let password = value["parameters"]["scheme"].is_string();
                        place.invalid |= !value["parameters"].is_object()
                            || previously_set && password != place.password;
                        place.password = password;
                    }
                    _ => {}
                }
            }
        }
        Ok((places, orphaned))
    }

    fn component<'a>(
        &mut self,
        component: &'a Value,
        has_coverage: &mut bool,
        named_gaps: &mut BTreeSet<&'a str>,
    ) -> Result<(), String> {
        self.spend(16)?;
        if !component.is_object() {
            return Err("CBOM component must be an object".to_owned());
        }
        let fallback = component["name"].as_str().unwrap_or("unnamed component");
        let mut parts = properties(component, "oyzu-cbom:not-read").peekable();
        let coverage = only(properties(component, "oyzu-cbom:coverage"));
        if parts.peek().is_some() || coverage.is_some() {
            *has_coverage = true;
            let has_gap = parts.peek().is_some() || coverage != Some("covered");
            if let Some(reference) = component["bom-ref"]
                .as_str()
                .filter(|reference| has_gap && reference.len() <= 1024)
            {
                named_gaps.insert(reference);
            }
            if parts.peek().is_none() && coverage != Some("covered") {
                self.missed(fallback);
            }
            for part in parts {
                self.missed(part);
            }
        }
        if component["type"] == "cryptographic-asset"
            && !matches!(
                component["cryptoProperties"]["assetType"].as_str(),
                Some("certificate" | "related-crypto-material")
            )
        {
            let asset = Asset::saved(component);
            let places = list(&component["evidence"], "occurrences")?;
            let check = only(properties(component, "oyzu-cbom:certificate-check"));
            let asset_place = if asset.combined {
                Place::default()
            } else {
                Place {
                    evidence: only(properties(component, "oyzu-cbom:evidence")),
                    ships: only(properties(component, "oyzu-cbom:ships")),
                    check,
                    uses: Some(asset.functions),
                    ..Place::default()
                }
            };
            if places.is_empty() {
                self.observe(&asset, &asset_place, fallback)?;
            }
            let (facts, orphaned) = self.place_facts(component, places.len())?;
            for (index, place) in places.iter().enumerate() {
                if !place.is_object() {
                    return Err("CBOM occurrence must be an object".to_owned());
                }
                let facts = facts.get(&(index as u64)).copied().unwrap_or_default();
                let observation = Place::saved(place, &asset_place, facts);
                let hit = self.observe_count(&asset, &observation, fallback, 1)?;
                if self.track_hits {
                    self.report
                        .hits
                        .entry(place_key(fallback, place))
                        .or_default()
                        .push_back(hit);
                }
            }
            if orphaned != 0 {
                self.observe_count(
                    &asset,
                    &Place {
                        invalid: true,
                        ..Place::default()
                    },
                    fallback,
                    orphaned,
                )?;
            }
            self.retained(component, &asset, fallback)?;
            if (asset.combined || places.is_empty())
                && matches!(check, Some("off" | "hostname-off"))
                && property_values(component, "oyzu-cbom:occurrence-certificate-check")
                    .next()
                    .is_none()
                && properties(component, "oyzu-cbom:retained-evidence")
                    .next()
                    .is_none()
            {
                self.observe(
                    &asset,
                    &Place {
                        evidence: Some("config"),
                        check,
                        aggregate: true,
                        ..Place::default()
                    },
                    fallback,
                )?;
            }
        }
        for inner in list(component, "components")? {
            self.component(inner, has_coverage, named_gaps)?;
        }
        Ok(())
    }
}

fn document(bytes: &[u8]) -> Result<Value, String> {
    // Bound allocations before deserializing, including in fields we don't use.
    cyclonedx::DocumentLimit::default()
        .charge(bytes)
        .map_err(|error| error.to_string())?;
    let Unique(value) = serde_json::from_slice(bytes).map_err(|error| error.to_string())?;
    if value["bomFormat"] != "CycloneDX" || value["specVersion"].as_str().is_none_or(str::is_empty)
    {
        return Err("expected a CycloneDX JSON CBOM".to_owned());
    }
    Ok(value)
}

struct Unique(Value);

impl<'de> Deserialize<'de> for Unique {
    fn deserialize<D: de::Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        struct ObjectKeys;
        impl<'de> de::Visitor<'de> for ObjectKeys {
            type Value = Unique;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("JSON with unique object keys")
            }

            fn visit_bool<E: de::Error>(self, value: bool) -> Result<Unique, E> {
                Ok(Unique(value.into()))
            }

            fn visit_i64<E: de::Error>(self, value: i64) -> Result<Unique, E> {
                Ok(Unique(value.into()))
            }

            fn visit_u64<E: de::Error>(self, value: u64) -> Result<Unique, E> {
                Ok(Unique(value.into()))
            }

            fn visit_f64<E: de::Error>(self, value: f64) -> Result<Unique, E> {
                Ok(Unique(value.into()))
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<Unique, E> {
                Ok(Unique(value.into()))
            }

            fn visit_string<E: de::Error>(self, value: String) -> Result<Unique, E> {
                Ok(Unique(value.into()))
            }

            fn visit_unit<E: de::Error>(self) -> Result<Unique, E> {
                Ok(Unique(Value::Null))
            }

            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Unique, A::Error> {
                let mut values = Vec::new();
                while let Some(Unique(value)) = seq.next_element()? {
                    values.push(value);
                }
                Ok(Unique(Value::Array(values)))
            }

            fn visit_map<A: de::MapAccess<'de>>(self, mut input: A) -> Result<Unique, A::Error> {
                let mut fields = serde_json::Map::new();
                while let Some(key) = input.next_key::<String>()? {
                    if fields.contains_key(&key) {
                        return Err(de::Error::custom("duplicate JSON member"));
                    }
                    let Unique(value) = input.next_value()?;
                    fields.insert(key, value);
                }
                Ok(Unique(Value::Object(fields)))
            }
        }
        input.deserialize_any(ObjectKeys)
    }
}
