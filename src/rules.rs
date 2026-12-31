//! Opt-in build rules over what the scanner or a saved CycloneDX document says.

use crate::{
    crypto::{self, tls_version, TlsVersions, TLS_VERSIONS},
    cyclonedx, path_text, terminal_name, Budget,
};
use serde::{de, Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::OpenOptions,
    io::Read,
    path::Path,
    str::FromStr,
};

const RULE_BYTES: usize = 256 * 1024;
const MAX_RULES: usize = 128;
// Across all observations, path and embedded property bytes fit the document.
// A structural token pays for fixed per-observation and canonical-name work.
const WORK: usize =
    MAX_RULES.saturating_mul(cyclonedx::DOCUMENT_BYTES + 256 * cyclonedx::DOCUMENT_TOKENS);
const EXAMPLES: usize = 5;
const GROUPS_SHOWN: usize = 64;
const OPEN_USE: u32 = 1 << 31;
const KEY_DERIVATION: u32 = 1 << 30;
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

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Date(u16, u8, u8);

impl Date {
    const DEFAULT: Self = Self(2026, 12, 28);

    pub fn today() -> Result<Self, &'static str> {
        use std::time::{SystemTime, UNIX_EPOCH};
        let mut days = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| "UTC date is before 1970")?
            .as_secs()
            / 86_400;
        for year in 1970..=9999 {
            let year_days = if leap(year) { 366 } else { 365 };
            if days >= year_days {
                days -= year_days;
                continue;
            }
            for month in 1..=12 {
                let count = u64::from(month_days(year, month));
                if days < count {
                    return Ok(Self(year, month, days as u8 + 1));
                }
                days -= count;
            }
        }
        Err("UTC date is after 9999")
    }
}

fn leap(year: u16) -> bool {
    year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400))
}

fn month_days(year: u16, month: u8) -> u8 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => 28 + u8::from(leap(year)),
        _ => 0,
    }
}

impl FromStr for Date {
    type Err = &'static str;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        const EXPECTED: &str = "expected a valid date in YYYY-MM-DD form";
        let bytes = text.as_bytes();
        if bytes.len() != 10
            || bytes[4] != b'-'
            || bytes[7] != b'-'
            || !bytes[..4]
                .iter()
                .chain(&bytes[5..7])
                .chain(&bytes[8..])
                .all(u8::is_ascii_digit)
        {
            return Err(EXPECTED);
        }
        let year: u16 = text[..4].parse().map_err(|_| EXPECTED)?;
        let month: u8 = text[5..7].parse().map_err(|_| EXPECTED)?;
        let day: u8 = text[8..].parse().map_err(|_| EXPECTED)?;
        if year == 0 || day == 0 || day > month_days(year, month) {
            return Err(EXPECTED);
        }
        Ok(Self(year, month, day))
    }
}

impl<'de> Deserialize<'de> for Date {
    fn deserialize<D: serde::Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        String::deserialize(input)?
            .parse()
            .map_err(serde::de::Error::custom)
    }
}

impl std::fmt::Display for Date {
    fn fmt(&self, fmt: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(fmt, "{:04}-{:02}-{:02}", self.0, self.1, self.2)
    }
}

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
    at_least_level: Option<u32>,
    #[serde(default, deserialize_with = "present")]
    mode: Option<String>,
    #[serde(default, deserialize_with = "present")]
    curve: Option<String>,
    #[serde(default, deserialize_with = "present")]
    protocol_version: Option<String>,
    #[serde(default, deserialize_with = "present")]
    tls_classical_groups: Option<bool>,
    #[serde(rename = "use", default, deserialize_with = "present")]
    use_as: Option<String>,
    #[serde(default, deserialize_with = "present")]
    evidence: Option<String>,
    #[serde(default, deserialize_with = "present")]
    ships: Option<String>,
    #[serde(default, deserialize_with = "present")]
    certificate_check: Option<String>,
    #[serde(default, deserialize_with = "present")]
    declared_non_security: Option<bool>,
    #[serde(default, deserialize_with = "present")]
    path: Option<String>,
    #[serde(default, deserialize_with = "present")]
    deprecated_from: Option<Date>,
    #[serde(default, deserialize_with = "present")]
    disallowed_from: Option<Date>,
    #[serde(default, deserialize_with = "present")]
    two_key_disallowed_from: Option<Date>,
}

fn present<'de, D, T>(input: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(input).map(Some)
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Options {
    #[serde(default, deserialize_with = "present")]
    unsure: Option<Unsure>,
    #[serde(default, deserialize_with = "present")]
    baseline: Option<Date>,
    #[serde(default, deserialize_with = "present")]
    library_evidence: Option<LibraryEvidence>,
    #[serde(default, deserialize_with = "present")]
    report_tls_groups: Option<bool>,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum Unsure {
    Allow,
    Fail,
}

#[derive(Deserialize)]
#[serde(rename_all = "lowercase")]
enum LibraryEvidence {
    Unknown,
}

pub struct Rules {
    rules: Vec<Rule>,
    fail_unsure: bool,
    as_of: Option<Date>,
    as_of_source: &'static str,
    library_unknown: bool,
    report_tls_groups: bool,
}

fn built_in(name: &Path) -> Option<Vec<u8>> {
    // Keep policy text separate from algorithm names found in the scanner itself.
    const BROKEN: &[u8; include_bytes!("rules/broken-today.jsonl").len()] =
        include_bytes!("rules/broken-today.jsonl");
    const NIST: &[u8; include_bytes!("rules/nist-ir-8547.jsonl").len()] =
        include_bytes!("rules/nist-ir-8547.jsonl");
    static BROKEN_TURNED: [u8; BROKEN.len()] = crate::turned(BROKEN);
    static NIST_TURNED: [u8; NIST.len()] = crate::turned(NIST);
    match name.to_str()? {
        "broken-today" => Some(crate::mark(&BROKEN_TURNED).to_vec()),
        "nist-ir-8547" => Some(crate::mark(&NIST_TURNED).to_vec()),
        _ => None,
    }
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
        let bytes = match built_in(path) {
            Some(bytes) => bytes,
            None => read(path, RULE_BYTES)?,
        };
        Self::parse(&bytes).map_err(|error| format!("{}:{error}", path_text(path)))
    }

    pub fn show(name: &Path) -> Result<Vec<u8>, String> {
        built_in(name)
            .ok_or_else(|| "unknown built-in set (use broken-today or nist-ir-8547)".to_owned())
    }

    pub fn as_of(mut self, date: Option<Date>) -> Self {
        if date.is_some() {
            self.as_of = date;
            self.as_of_source = "option";
        }
        self
    }

    pub fn as_of_today(mut self, date: Date) -> Self {
        self.as_of = Some(date);
        self.as_of_source = "today";
        self
    }

    fn date(&self) -> Date {
        self.as_of.unwrap_or(Date::DEFAULT)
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
                if settings.unsure.is_none()
                    && settings.baseline.is_none()
                    && settings.library_evidence.is_none()
                    && settings.report_tls_groups.is_none()
                {
                    return Err(error("expected a rule or set options"));
                }
                if options.replace(settings).is_some() {
                    return Err(error("duplicate set options"));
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
        let options = options.unwrap_or_default();
        Ok(Self {
            rules,
            fail_unsure: matches!(options.unsure, Some(Unsure::Fail)),
            as_of: options.baseline,
            as_of_source: if options.baseline.is_some() {
                "baseline"
            } else {
                "default"
            },
            library_unknown: options.library_evidence.is_some(),
            report_tls_groups: options.report_tls_groups.unwrap_or(false),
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
    .contains(&name)
}

fn variant(item: crypto::RuleAlgorithm, suffix: &str) -> bool {
    let base = item.name;
    if suffix.is_empty() {
        return true;
    }
    let Some(suffix) = suffix.strip_prefix('-') else {
        return false;
    };
    let size = |parameter| {
        item.parameter.is_none_or(|known| known == parameter)
            && reported_size(item, parameter).is_some()
    };
    let curve = crypto::rule_curve(suffix)
        && item.parameter.is_none_or(|known| known == suffix)
        && match (item.name, item.family) {
            ("EC", _) | (_, Some("ECDH")) => !suffix.starts_with("Ed"),
            (_, Some("ECDSA" | "SM2")) => !suffix.starts_with(['X', 'E']),
            (_, Some("EdDSA")) => matches!(suffix, "Ed25519" | "Ed448"),
            _ => false,
        };
    size(suffix)
        || curve
        || item.primitive == Some("block-cipher")
            && item
                .family
                .is_some_and(|family| family.eq_ignore_ascii_case(base))
            && MODES.iter().any(|mode| {
                (base == "AES" || matches!(*mode, "cbc" | "cfb" | "ctr" | "cts" | "ecb" | "ofb"))
                    && suffix
                        .get(..mode.len())
                        .is_some_and(|head| head.eq_ignore_ascii_case(mode))
                    && (suffix.len() == mode.len()
                        || suffix[mode.len()..].strip_prefix('-').is_some_and(size))
            })
}

fn algorithm_matches(wanted: &str, item: crypto::RuleAlgorithm) -> bool {
    item.name == wanted
        || item.family == Some(wanted)
        || wanted == "RSA" && rsa(item.name)
        || item.parameter.is_some_and(|parameter| {
            item.name
                .strip_prefix(wanted)
                .and_then(|rest| rest.strip_prefix('-'))
                == Some(parameter)
        })
}

fn digest_variant(base: &str, name: &str) -> bool {
    let Some((prefix, digest)) = name.split_once('-') else {
        return false;
    };
    prefix.eq_ignore_ascii_case(base)
        && crypto::rule_catalog()
            .any(|item| item.primitive == Some("hash") && item.name.eq_ignore_ascii_case(digest))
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
        if self.tls_classical_groups == Some(false) {
            return Err("tls_classical_groups must be true".to_owned());
        }
        known(
            self.use_as.as_deref(),
            "use",
            &[
                "signature",
                "key-exchange",
                "hash",
                "cipher",
                "password",
                "sign",
                "encrypt",
            ],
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
            || [self.min_level, self.at_least_level]
                .into_iter()
                .flatten()
                .any(|level| !(2..=512).contains(&level))
        {
            return Err("min_bits must be 2 to 65536 and security levels 2 to 512".to_owned());
        }
        if self
            .at_least_level
            .zip(self.min_level)
            .is_some_and(|(at_least, under)| at_least >= under)
        {
            return Err("rule cannot match: its security levels contradict each other".to_owned());
        }
        if self.deprecated_from.is_some() && self.deprecated_from >= self.disallowed_from {
            return Err("deprecated_from needs a later disallowed_from date".to_owned());
        }
        if self.two_key_disallowed_from.is_some_and(|earlier| {
            algorithm != Some("3DES")
                || self.use_as.as_deref() != Some("encrypt")
                || self.disallowed_from.is_none_or(|later| earlier >= later)
        }) {
            return Err(
                "two_key_disallowed_from needs 3DES encryption and a later disallowed_from"
                    .to_owned(),
            );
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
            && self.at_least_level.is_none()
            && self.tls_classical_groups.is_none()
            && self.declared_non_security.is_none()
        {
            return Err("rule cannot match: name at least one condition".to_owned());
        }
        Ok(())
    }

    fn could_match(&self, item: crypto::RuleAlgorithm) -> bool {
        let tls = self.protocol_version.is_some()
            || self.certificate_check.is_some()
            || self.tls_classical_groups.is_some();
        let parameters = self.min_bits.is_some()
            || self.min_level.is_some()
            || self.at_least_level.is_some()
            || self.mode.is_some()
            || self.curve.is_some()
            || self.use_as.is_some();
        self.algorithm
            .as_deref()
            .is_none_or(|name| algorithm_matches(name, item))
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
            && match self.use_as.as_deref() {
                Some("sign") => matches!(item.primitive, Some("hash" | "signature" | "other")),
                Some("encrypt") => matches!(
                    item.primitive,
                    Some("ae" | "block-cipher" | "stream-cipher" | "pke" | "other")
                ),
                _ => true,
            }
    }

    fn active(&self, as_of: Date) -> bool {
        self.disallowed_from.is_none_or(|from| as_of >= from)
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
    algorithm: Option<crypto::RuleAlgorithm>,
    name: Option<&'a str>,
    family: Option<&'a str>,
    family_known: bool,
    mode: Option<&'a str>,
    curve: Option<&'a str>,
    bits: Option<u32>,
    level: Option<u64>,
    transition_level: Option<u64>,
    reported_version: Option<u8>,
    functions: u32,
    rsa_signature: bool,
    protocol: Option<bool>,
    combined: bool,
    hybrid: bool,
    hpke_ecdh: Option<bool>,
}

fn functions(list: &Value) -> u32 {
    list.as_array().into_iter().flatten().fold(0, |mask, word| {
        let bit = match word.as_str() {
            Some("keyderive") => KEY_DERIVATION,
            Some(word) => crypto::use_bits(word),
            None => 0,
        };
        mask | if bit == 0 { OPEN_USE } else { bit }
    })
}

fn hybrid(name: &str) -> Option<&'static str> {
    Some(match name {
        "X25519MLKEM768" | "X25519 + ML-KEM-768" => "X25519MLKEM768",
        "SecP256r1MLKEM768" | "secp256r1 + ML-KEM-768" => "SecP256r1MLKEM768",
        "SecP384r1MLKEM1024" | "secp384r1 + ML-KEM-1024" => "SecP384r1MLKEM1024",
        _ => return None,
    })
}

fn hpke_ecdh(choice: &str) -> Option<bool> {
    if hybrid(choice).is_some() || choice == "ML-KEM" {
        return Some(false);
    }
    match catalog_name(choice)?.family {
        Some("ECDH") => Some(true),
        Some("ML-KEM") => Some(false),
        _ => None,
    }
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
        let (inferred, count) = match fields.get("allowed") {
            Some(allowed) => (bits(allowed)?, 3),
            None => (0, 2),
        };
        return (fields.len() == count
            && (excluded | inferred) != 0
            && (named | inferred) & excluded == 0
            && named & inferred == 0)
            .then_some(TlsVersions::Restricted {
                named,
                inferred,
                excluded,
            });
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
        .filter_map(|item| {
            let (prefix, suffix) = name.split_at_checked(item.name.len())?;
            (prefix.eq_ignore_ascii_case(item.name)
                && (suffix.is_empty() || suffix.starts_with('-')))
            .then_some((item, suffix))
        })
        .max_by_key(|(item, _)| item.name.len())
        .filter(|(item, suffix)| {
            variant(*item, suffix)
                || matches!(item.name, "HKDF" | "PBKDF2") && digest_variant(item.name, name)
        })
        .map(|(item, _)| item)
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

fn reported_size(item: crypto::RuleAlgorithm, parameter: &str) -> Option<u32> {
    let bits = known_size(item, parameter)?;
    let supported = match item.name {
        "DES" => matches!(bits, 56 | 64),
        "3DES" => matches!(bits, 112 | 128 | 168 | 192),
        "IDEA" | "SEED" | "SM4" => bits == 128,
        "ChaCha20" | "ChaCha20-Poly1305" | "XChaCha20-Poly1305" | "XSalsa20-Poly1305" => {
            bits == 256
        }
        "ChaCha" | "Salsa20" | "AES-GCM-SIV" => matches!(bits, 128 | 256),
        "AES-XTS" => matches!(bits, 128 | 256 | 512),
        "AES-SIV" => matches!(bits, 128 | 192 | 256 | 384 | 512),
        "Blowfish" => (32..=448).contains(&bits) && bits.is_multiple_of(8),
        "CAST5" => (40..=128).contains(&bits) && bits.is_multiple_of(8),
        "CAST6" => matches!(bits, 128 | 160 | 192 | 224 | 256),
        "RC2" => bits <= 1024,
        "RC4" => bits <= 2048 && bits.is_multiple_of(8),
        "Serpent" | "Twofish" => bits <= 256,
        "ARIA" | "Camellia" => matches!(bits, 128 | 192 | 256),
        _ if item.family == Some("AES") => matches!(bits, 128 | 192 | 256),
        _ => rsa(item.name) || matches!(item.name, "DH" | "DSA"),
    };
    supported.then_some(bits)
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
            reported_size(item, candidate)
        });
    match parameter {
        Some(parameter) => reported_size(item, parameter)
            .filter(|recorded| sized.is_none_or(|named| named == *recorded)),
        None => sized.or_else(|| reported_size(item, item.parameter?)),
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
        let hybrid_name = candidate.and_then(hybrid);
        let named_hpke = candidate
            .and_then(|name| name.strip_prefix("HPKE-"))
            .and_then(hpke_ecdh);
        let item = candidate
            .and_then(catalog_name)
            .or_else(|| named_hpke.and_then(|_| catalog_name("HPKE")));
        let parameter = algorithm["parameterSetIdentifier"].as_str();
        let is_hpke = item.is_some_and(|item| item.name == "HPKE");
        let name = if is_hpke {
            Some("HPKE")
        } else {
            hybrid_name.or(candidate.filter(|_| item.is_some()))
        };
        let hpke_ecdh = if is_hpke {
            match parameter {
                Some(choice) => hpke_ecdh(choice)
                    .filter(|classical| named_hpke.is_none_or(|named| named == *classical)),
                None => named_hpke,
            }
        } else {
            None
        };
        let family = item.and_then(|item| item.family);
        let family_known = hybrid_name.is_some()
            || item.is_some()
                && name != Some("TLS")
                && algorithm["algorithmFamily"]
                    .as_str()
                    .is_none_or(|reported| Some(reported) == family);
        let bits = item.and_then(|item| saved_size(item, name?, parameter));
        let level = algorithm["classicalSecurityLevel"]
            .as_u64()
            .filter(|level| *level != 0);
        let transition_level = level.or_else(|| {
            if family_known && family == Some("FFDH") {
                parameter
                    .and_then(crypto::security_levels::ffdhe_strength)
                    .or_else(|| crypto::security_levels::dh_strength(bits?))
                    .map(u64::from)
            } else {
                None
            }
        });
        let protocol_type = match crypto["assetType"].as_str() {
            Some("protocol") => Some(true),
            Some("algorithm" | "certificate" | "related-crypto-material") => Some(false),
            _ if item.is_some_and(|item| matches!(item.name, "TLS" | "SSH")) => Some(true),
            _ => None,
        };
        Self {
            algorithm: item,
            name,
            family: if family_known { family } else { None },
            family_known,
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
            bits,
            level,
            transition_level,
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
            hybrid: parameter.and_then(hybrid).is_some() || hybrid_name.is_some(),
            hpke_ecdh,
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
    declared_non_security: bool,
    uses: Option<u32>,
    versions: TlsVersions,
    offer: Option<TlsOffer>,
    tls_rule_applies: bool,
    invalid: bool,
    fields: u8,
}

const SHIPS_FIELD: u8 = 1 << 2;
const CHECK_FIELD: u8 = 1 << 3;

impl<'a> Place<'a> {
    fn for_asset(component: &'a Value, asset: &Asset<'_>, check: Option<&'a str>) -> Self {
        if asset.combined {
            return Self::default();
        }
        Self {
            evidence: only(properties(component, "oyzu-cbom:evidence")),
            ships: only(properties(component, "oyzu-cbom:ships")),
            check,
            uses: Some(asset.functions),
            ..Self::default()
        }
    }

    fn live(place: &'a Value) -> Self {
        Self {
            path: place["location"].as_str().filter(|path| !path.is_empty()),
            line: place["line"].as_u64(),
            evidence: place["evidence"].as_str(),
            ships: place["ships"].as_str(),
            check: place["certificate_check"].as_str(),
            declared_non_security: place["usedforsecurity"] == false,
            password: place["password_stretching"]["scheme"].is_string()
                || place["password"] == true,
            uses: place.get("uses").map(|uses| {
                if uses.is_array() {
                    functions(uses)
                } else {
                    OPEN_USE
                }
            }),
            versions: place
                .get("versions")
                .map_or(TlsVersions::Unseen, |versions| {
                    place_versions(versions).unwrap_or(TlsVersions::Conflict)
                }),
            ..Self::default()
        }
    }

    fn saved(place: &'a Value, asset_place: &Self, facts: Self) -> Self {
        let evidence = saved_evidence(place).or(asset_place.evidence);
        Self {
            path: place["location"].as_str().filter(|path| !path.is_empty()),
            line: place["line"].as_u64(),
            evidence,
            ships: if facts.fields & SHIPS_FIELD == 0 {
                asset_place.ships
            } else {
                facts.ships
            },
            check: if facts.fields & CHECK_FIELD == 0 {
                asset_place.check
            } else {
                facts.check
            },
            password: facts.password,
            declared_non_security: facts.declared_non_security,
            uses: facts.uses.or(asset_place.uses),
            versions: facts.versions,
            offer: facts.offer,
            invalid: facts.invalid,
            ..Self::default()
        }
    }
}

fn saved_evidence(place: &Value) -> Option<&str> {
    place["additionalContext"]
        .as_str()?
        .split([' ', ',', ';'])
        .next()
        .filter(|word| EVIDENCE.contains(word))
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
    fn standalone_exchange(&self) -> bool {
        self.at_least_level.is_some() && matches!(self.family.as_deref(), Some("ECDH" | "FFDH"))
    }

    fn public_key_transition(&self) -> bool {
        self.standalone_exchange()
            || self.at_least_level.is_some()
                && (matches!(self.algorithm.as_deref(), Some("RSA" | "EC"))
                    || matches!(self.family.as_deref(), Some("ECDSA" | "EdDSA")))
    }

    fn ask(&self, asset: &Asset<'_>, place: &Place<'_>, library_unknown: bool) -> Answer {
        if self.public_key_transition()
            && !asset.rsa_signature
            && asset
                .algorithm
                .is_some_and(|item| matches!(item.primitive, Some("hash" | "mac" | "kdf")))
        {
            return Answer::Kept;
        }
        if place.invalid {
            return Answer::Unknown;
        }
        let uses = place.uses.unwrap_or(0);
        let hybrid_only = uses & crypto::use_bit("hybrid-component") != 0
            && uses & crypto::use_bit("standalone-key-exchange") == 0;
        let ssh_scope = if self.standalone_exchange()
            && asset.family == self.family.as_deref()
            && uses & crypto::use_bit("standalone-key-exchange") == 0
        {
            if uses & crypto::use_bit("ssh-kex-unresolved") != 0 {
                Answer::Unknown
            } else if uses & crypto::use_bit("ssh-kex-shadowed") != 0 && !hybrid_only {
                Answer::Kept
            } else {
                Answer::Broken
            }
        } else {
            Answer::Broken
        };
        if (asset.hybrid || hybrid_only) && self.standalone_exchange() {
            return Answer::Kept;
        }
        if place.offer.is_some() && asset.name == Some("TLS") && self.family.is_some() {
            return Answer::Kept;
        }
        let offer = place
            .offer
            .filter(|_| self.standalone_exchange() && asset.family == self.family.as_deref());
        let asks_algorithm = self.algorithm.is_some()
            || self.family.is_some()
            || self.min_bits.is_some()
            || self.min_level.is_some()
            || self.at_least_level.is_some()
            || self.tls_classical_groups.is_some()
            || self.mode.is_some()
            || self.curve.is_some()
            || self.use_as.is_some();
        let open_scheme = (self.algorithm.is_some() || self.family.is_some())
            && asset
                .algorithm
                .is_some_and(|item| matches!(item.name, "PBES1" | "PBES2"))
            && crypto::rule_catalog().any(|item| {
                matches!(
                    item.primitive,
                    Some("hash" | "block-cipher" | "stream-cipher" | "ae" | "mac" | "kdf")
                ) && self
                    .algorithm
                    .as_deref()
                    .is_none_or(|name| item.name == name)
                    && self
                        .family
                        .as_deref()
                        .is_none_or(|name| item.family == Some(name))
            });
        let mut scope = if asks_algorithm && asset.name.is_none() || open_scheme {
            Answer::Unknown
        } else {
            self.algorithm
                .as_deref()
                .map_or(Answer::Broken, |wanted| {
                    Answer::known(asset.algorithm.map(|item| {
                        algorithm_matches(wanted, item)
                            || asset.rsa_signature && matches!(wanted, "RSA" | "RSASSA-PKCS1")
                    }))
                })
                .and(self.family.as_deref().map_or(Answer::Broken, |family| {
                    let belongs = match (asset.name, family) {
                        (Some("SSH"), _) if self.standalone_exchange() => {
                            (uses & crypto::use_bit("key-exchange") != 0).then_some(false)
                        }
                        (Some("HPKE"), "ECDH") if self.standalone_exchange() => asset.hpke_ecdh,
                        _ if !self.public_key_transition() => {
                            asset.family.map(|known| known == family)
                        }
                        _ => asset.family_known.then_some(asset.family == Some(family)),
                    };
                    Answer::known(belongs)
                }))
        };
        let is_tls_rule = self.protocol_version.is_some()
            || self.certificate_check.is_some()
            || self.tls_classical_groups.is_some();
        if is_tls_rule {
            scope = scope.and(Answer::known(asset.protocol.and_then(|protocol| {
                if protocol {
                    asset.algorithm.map(|item| item.name == "TLS")
                } else {
                    (self.tls_classical_groups.is_none() || asset.name.is_some()).then_some(false)
                }
            })));
        }
        if scope == Answer::Kept {
            return scope;
        }
        let offer_scope = match offer {
            Some(TlsOffer::Classical) if place.tls_rule_applies => Answer::Kept,
            Some(TlsOffer::Modern) => Answer::Kept,
            Some(TlsOffer::Mixed | TlsOffer::Ambiguous | TlsOffer::Open) => Answer::Unknown,
            None if self.standalone_exchange()
                && asset.family == self.family.as_deref()
                && uses & crypto::use_bit("tls-offer") != 0
                && uses & crypto::use_bit("standalone-key-exchange") == 0 =>
            {
                Answer::Unknown
            }
            Some(TlsOffer::Classical) | None => Answer::Broken,
        };
        let evidence = place.evidence.filter(|word| EVIDENCE.contains(word));
        if library_unknown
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
            if uses == KEY_DERIVATION && matches!(wanted, "sign" | "signature") {
                return Some(false);
            }
            if let Some(opposite) = match wanted {
                "sign" => Some("verify"),
                "encrypt" => Some("decrypt"),
                _ => None,
            } {
                return (uses & OPEN_USE == 0 && uses & crypto::use_bit(opposite) != 0)
                    .then_some(false);
            }
            if uses == 0
                || uses & OPEN_USE != 0
                || wanted == "signature"
                    && asset
                        .algorithm
                        .is_some_and(|item| item.primitive == Some("hash"))
            {
                // A digest's other recorded uses leave its role in signing open.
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
        let groups = self.tls_classical_groups.map(|_| {
            if let Some(offer) = place.offer {
                return match offer {
                    TlsOffer::Classical => Some(true),
                    TlsOffer::Modern => Some(false),
                    TlsOffer::Mixed | TlsOffer::Ambiguous | TlsOffer::Open => None,
                };
            }
            tls_list_fact(uses).filter(|classical| *classical)
        });
        let transition_level = self.at_least_level.map_or(Answer::Broken, |floor| {
            Answer::known(
                asset
                    .transition_level
                    .filter(|level| *level >= u64::from(floor))
                    .map(|_| true),
            )
        });
        let answer = scope
            .and(offer_scope)
            .and(ssh_scope)
            .and(test(self.min_bits, asset.bits, |limit, bits| bits < limit))
            .and(test(
                self.min_level.map(u64::from),
                asset.level,
                |limit, bits| bits < limit,
            ))
            .and(transition_level)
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
                self.declared_non_security,
                Some(place.declared_non_security),
                |wanted, declared| wanted == declared,
            ))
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
            .and(version.map_or(Answer::Broken, Answer::known))
            .and(groups.map_or(Answer::Broken, Answer::known));
        if library_unknown && evidence.is_none() && answer == Answer::Kept {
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
    #[serde(skip_serializing_if = "Option::is_none")]
    deprecated_from: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    disallowed_from: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    two_key_disallowed_from: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    two_key_active: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    deprecated: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    active: Option<bool>,
    broken: usize,
    kept: usize,
    scheduled: usize,
    unknown: usize,
    broken_at: Vec<String>,
    scheduled_at: Vec<String>,
    unknown_at: Vec<String>,
    #[serde(skip)]
    active_unknown: bool,
    #[serde(skip)]
    displayed: usize,
}

#[derive(Serialize)]
pub struct Report<'a> {
    as_of: String,
    as_of_source: &'static str,
    rules: Vec<Row<'a>>,
    unread: usize,
    unread_at: Vec<String>,
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    tls_groups_offered: BTreeSet<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tls_groups_omitted: Option<bool>,
    status: u8,
    #[serde(skip)]
    broken_occurrences: BTreeMap<String, Vec<(usize, u128)>>,
}

impl Report<'_> {
    pub(crate) fn take_breaks(&mut self, reference: &str, occurrence: usize) -> Vec<(&str, &str)> {
        let hits = self
            .broken_occurrences
            .get(reference)
            .and_then(|occurrences| {
                let index = occurrences
                    .binary_search_by_key(&occurrence, |(index, _)| *index)
                    .ok()?;
                Some(occurrences[index].1)
            })
            .unwrap_or_default();
        let mut breaks = Vec::new();
        if hits != 0 {
            for (index, row) in self.rules.iter_mut().enumerate() {
                if hits & (1 << index) != 0 {
                    row.displayed += 1;
                    breaks.push((row.id, row.because.as_str()));
                }
            }
        }
        breaks
    }

    pub(crate) fn undisplayed_breaks(&self) -> impl Iterator<Item = (&str, usize)> {
        self.rules
            .iter()
            .filter(|row| row.broken > row.displayed)
            .map(|row| (row.id, row.broken - row.displayed))
    }

    pub fn status(&self) -> u8 {
        self.status
    }

    pub fn text(&self) -> String {
        use std::fmt::Write;
        let mut out = String::new();
        let source = match self.as_of_source {
            "option" => "the date given with --as-of",
            "baseline" => "the date recorded in the rules",
            "today" => "today's UTC date",
            _ => "the fixed default date",
        };
        let _ = writeln!(out, "Checked as of {}, {source}.", self.as_of);
        if self.status != 3 {
            out.push_str("No rule is broken in what was read. ");
        }
        if self.unread == 1 {
            out.push_str("1 part was not read.\n");
        } else {
            let _ = writeln!(out, "{} parts were not read.", self.unread);
        }
        write_examples(&mut out, &self.unread_at, self.unread);
        if !self.tls_groups_offered.is_empty() {
            out.push_str("TLS groups offered (selection unknown):");
            for group in &self.tls_groups_offered {
                let _ = write!(out, " {group}");
            }
            if self.tls_groups_omitted == Some(true) {
                out.push_str(" (more groups omitted)");
            }
            out.push('\n');
        }
        for row in &self.rules {
            let _ = writeln!(
                out,
                "{}: {} broken, {} kept, {} scheduled, {} couldn't tell. {}",
                row.id, row.broken, row.kept, row.scheduled, row.unknown, row.because
            );
            if let Some(from) = &row.deprecated_from {
                let state = if row.deprecated == Some(true) {
                    "Deprecated"
                } else {
                    "Deprecation scheduled"
                };
                let _ = writeln!(out, "  {state} from {from}.");
            }
            if let Some(from) = &row.two_key_disallowed_from {
                let _ = writeln!(out, "  Two-key TDEA encryption disallowed from {from}.");
            }
            if let Some(from) = &row.disallowed_from {
                let state = if row.active == Some(true) {
                    "Disallowed"
                } else {
                    "Disallowance scheduled"
                };
                if row.two_key_disallowed_from.is_some() {
                    let _ = writeln!(out, "  Three-key TDEA encryption: {state} from {from}.");
                } else {
                    let _ = writeln!(out, "  {state} from {from}.");
                }
            }
            if row.broken != 0 {
                out.push_str("  broken at:\n");
                write_examples(&mut out, &row.broken_at, row.broken);
            }
            if row.scheduled != 0 {
                out.push_str("  scheduled at:\n");
                write_examples(&mut out, &row.scheduled_at, row.scheduled);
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
    record_occurrences: bool,
}

impl<'a> Evaluation<'a> {
    fn new(rules: &'a Rules, record_occurrences: bool) -> Self {
        Self {
            rules,
            report: Report {
                as_of: rules.date().to_string(),
                as_of_source: rules.as_of_source,
                rules: rules
                    .rules
                    .iter()
                    .map(|rule| Row {
                        id: &rule.id,
                        because: clean(&rule.because),
                        deprecated_from: rule.deprecated_from.map(|date| date.to_string()),
                        disallowed_from: rule.disallowed_from.map(|date| date.to_string()),
                        deprecated: rule.deprecated_from.map(|from| rules.date() >= from),
                        active: rule.disallowed_from.map(|_| rule.active(rules.date())),
                        two_key_disallowed_from: rule
                            .two_key_disallowed_from
                            .map(|date| date.to_string()),
                        two_key_active: rule
                            .two_key_disallowed_from
                            .map(|from| rules.date() >= from),
                        ..Row::default()
                    })
                    .collect(),
                unread: 0,
                unread_at: Vec::new(),
                tls_groups_offered: BTreeSet::new(),
                tls_groups_omitted: None,
                status: 0,
                broken_occurrences: BTreeMap::new(),
            },
            budget: Budget::of(WORK),
            record_occurrences,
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
    ) -> Result<u128, String> {
        // Every repetition of a rule can compare a prefix and several short words.
        self.spend(
            self.rules.rules.len() * (256 + place.path.map_or(0, |path| path.len().min(513))),
        )?;
        let mut breaks = 0;
        for (index, (rule, row)) in self
            .rules
            .rules
            .iter()
            .zip(&mut self.report.rules)
            .enumerate()
        {
            let mut answer = rule.ask(asset, place, self.rules.library_unknown);
            let active = if row.active == Some(false) && row.two_key_active == Some(true) {
                match asset.bits {
                    Some(112 | 128) => true,
                    Some(168 | 192) => false,
                    _ => {
                        if answer == Answer::Broken {
                            answer = Answer::Unknown;
                        }
                        true
                    }
                }
            } else {
                row.active != Some(false)
            };
            let (count, places) = match (answer, active) {
                (Answer::Kept, _) => {
                    row.kept = row.kept.saturating_add(observations);
                    continue;
                }
                (Answer::Broken, false) => (&mut row.scheduled, &mut row.scheduled_at),
                (Answer::Broken, _) => {
                    if self.record_occurrences {
                        breaks |= 1 << index;
                    }
                    (&mut row.broken, &mut row.broken_at)
                }
                (Answer::Unknown, _) => {
                    row.active_unknown |= active;
                    (&mut row.unknown, &mut row.unknown_at)
                }
            };
            *count = count.saturating_add(observations);
            if places.len() < EXAMPLES {
                let mut path = clean(place.path.unwrap_or(fallback));
                if let Some(line) = place.line.filter(|line| *line != 0) {
                    use std::fmt::Write;
                    let _ = write!(path, ":{line}");
                }
                if answer == Answer::Unknown
                    && (rule.tls_classical_groups.is_some() || rule.standalone_exchange())
                {
                    match place.offer {
                        Some(TlsOffer::Mixed) => path.push_str(
                            " (the setting offers both classical and hybrid or ML-KEM groups)",
                        ),
                        Some(TlsOffer::Open) => {
                            path.push_str(" (cannot tell which TLS groups belong to this setting)")
                        }
                        Some(TlsOffer::Ambiguous) => {
                            path.push_str(" (more than one setting could share this location)")
                        }
                        _ => {}
                    }
                }
                places.push(path);
            }
        }
        Ok(breaks)
    }

    fn aggregate_check(
        &mut self,
        asset: &Asset<'_>,
        check: &str,
        previous: Vec<(usize, usize)>,
    ) -> Result<(), String> {
        self.spend(self.rules.rules.len() * 256)?;
        let place = Place {
            evidence: Some("config"),
            check: Some(check),
            ..Place::default()
        };
        for ((rule, row), previous) in self
            .rules
            .rules
            .iter()
            .zip(&mut self.report.rules)
            .zip(previous)
        {
            if (row.broken, row.scheduled) == previous
                && rule.certificate_check.is_some()
                && rule.path.is_none()
                && rule.evidence.is_none()
                && rule.ships.is_none()
                && rule.ask(asset, &place, self.rules.library_unknown) == Answer::Broken
            {
                if row.active == Some(false) {
                    row.scheduled = row.scheduled.saturating_add(1);
                } else {
                    row.broken = row.broken.saturating_add(1);
                }
            }
        }
        Ok(())
    }

    fn finish(mut self, strict: bool) -> Report<'a> {
        self.report.status = if self.report.rules.iter().any(|row| row.broken != 0) {
            3
        } else if (strict || self.rules.fail_unsure)
            && (self.report.unread != 0 || self.report.rules.iter().any(|row| row.active_unknown))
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
        self.check_document_for_sarif(&cyclonedx::bill(artifacts), strict)
    }

    pub fn check_document_for_sarif(
        &self,
        document: &Value,
        strict: bool,
    ) -> Result<Report<'_>, String> {
        cyclonedx::validate_export(document)?;
        self.evaluate(document, strict, true)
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
        record_occurrences: bool,
    ) -> Result<Report<'_>, String> {
        let mut evaluation = Evaluation::new(self, record_occurrences);
        let mut has_coverage = false;
        let mut named_gaps = BTreeSet::new();
        let components = list(document, "components")?;
        let metadata = document["metadata"]
            .get("component")
            .map_or(&[][..], std::slice::from_ref);
        let supports_crypto = matches!(document["specVersion"].as_str(), Some("1.6" | "1.7"));
        let own = supports_crypto
            && document["metadata"]["tools"]["components"]
                .as_array()
                .is_some_and(|tools| tools.iter().any(|tool| tool["name"] == crate::TOOL));
        let mut offers = if self
            .rules
            .iter()
            .any(|rule| rule.tls_classical_groups.is_some() || rule.standalone_exchange())
        {
            OfferIndex::read(
                components.iter().chain(metadata),
                document,
                own,
                &evaluation,
            )?
        } else {
            OfferIndex::default()
        };
        evaluation.mark_tls_rules(components.iter().chain(metadata), &mut offers)?;
        for component in components {
            evaluation.component(
                component,
                &offers,
                own && component["type"] == "file",
                &mut has_coverage,
                &mut named_gaps,
            )?;
        }
        if let Some(component) = document["metadata"].get("component") {
            evaluation.component(
                component,
                &offers,
                own && component["type"] == "file",
                &mut has_coverage,
                &mut named_gaps,
            )?;
        }
        let compositions = list(document, "compositions")?;
        let mut inventory = BTreeSet::new();
        let root = &document["metadata"]["component"];
        let subject = root["type"]
            .as_str()
            .filter(|kind| *kind != "cryptographic-asset")
            .and_then(|_| root["bom-ref"].as_str())
            .filter(|id| !id.is_empty());
        crypto_refs(components, &mut inventory);
        crypto_refs(std::slice::from_ref(root), &mut inventory);
        let mut unnamed_gap = false;
        for composition in compositions {
            let assemblies = list(composition, "assemblies")?;
            let refs = list(composition, "dependencies")?;
            let covers_subject =
                subject.is_some_and(|root| assemblies.iter().any(|value| value == root));
            let applies = supports_crypto
                && (own
                    || covers_subject
                    || refs.is_empty()
                        && assemblies.is_empty()
                        && composition.get("vulnerabilities").is_none()
                    || assemblies.iter().chain(refs).any(|value| {
                        value.as_str().is_some_and(|value| {
                            Some(value) == subject || inventory.contains(value)
                        })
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
                    unnamed_gap = true;
                }
            }
        }
        if !(has_coverage || unnamed_gap) {
            evaluation.missed("CBOM has no coverage information");
        }
        Ok(evaluation.finish(strict))
    }
}

fn crypto_refs<'a>(components: &'a [Value], refs: &mut BTreeSet<&'a str>) {
    for component in components {
        if component["type"] == "cryptographic-asset" {
            refs.extend(component["bom-ref"].as_str());
        }
        if let Some(inner) = component["components"].as_array() {
            crypto_refs(inner, refs);
        }
    }
}

fn list<'a>(document: &'a Value, key: &str) -> Result<&'a [Value], String> {
    match document.get(key) {
        None => Ok(&[]),
        Some(Value::Array(values)) => Ok(values),
        _ => Err(format!("CBOM {key} must be an array")),
    }
}

#[derive(Clone, Copy)]
enum TlsOffer {
    Classical,
    Modern,
    Mixed,
    Ambiguous,
    Open,
}

const OFFER_PLACES: usize = 4096;
const ALLOWED_GROUP: &str = "oyzu-cbom:group-allowed";
const MORE_OCCURRENCES: &str = "oyzu-cbom:occurrences";
const CLASSICAL_GROUPS: &[(&str, &str)] = &[
    ("X25519", "X25519"),
    ("X448", "X448"),
    ("P-224", "ECDH-P-224"),
    ("P-256", "ECDH-P-256"),
    ("P-384", "ECDH-P-384"),
    ("P-521", "ECDH-P-521"),
    ("ffdhe2048", "DH-ffdhe2048"),
    ("ffdhe3072", "DH-ffdhe3072"),
    ("ffdhe4096", "DH-ffdhe4096"),
    ("ffdhe6144", "DH-ffdhe6144"),
    ("ffdhe8192", "DH-ffdhe8192"),
];
const MODERN_GROUPS: &[(&str, &str)] = &[
    ("X25519MLKEM768", "X25519MLKEM768"),
    ("SecP256r1MLKEM768", "SecP256r1MLKEM768"),
    ("SecP384r1MLKEM1024", "SecP384r1MLKEM1024"),
    ("MLKEM512", "ML-KEM-512"),
    ("MLKEM768", "ML-KEM-768"),
    ("MLKEM1024", "ML-KEM-1024"),
];
const CLASSICAL_MASK: u32 = (1 << CLASSICAL_GROUPS.len()) - 1;

fn group_bit(name: &str) -> u32 {
    let name = hybrid(name).unwrap_or(name);
    CLASSICAL_GROUPS
        .iter()
        .chain(MODERN_GROUPS)
        .position(|(group, algorithm)| name == *group || name == *algorithm)
        .map_or(0, |index| 1 << index)
}

fn tls_component(component: &Value) -> bool {
    component["type"] == "cryptographic-asset"
        && component["cryptoProperties"]["protocolProperties"]["type"] == "tls"
}

fn config_evidence(component: &Value) -> bool {
    only(properties(component, "oyzu-cbom:evidence")) == Some("config")
}

fn setting_place(occurrence: &Value) -> Option<&str> {
    let context = occurrence["additionalContext"].as_str()?;
    (context.split([' ', ',', ';']).next() == Some("config")).then_some(context)
}

fn configured(occurrence: &Value, aggregate_config: bool) -> bool {
    setting_place(occurrence).is_some()
        || aggregate_config && occurrence["additionalContext"].is_null()
}

type OfferKey<'a> = (&'a str, u64, &'a str, &'a str);

fn offer_path(place: &Value) -> Option<&str> {
    place["location"]
        .as_str()
        .filter(|path| !path.is_empty() && path.len() <= 4096)
}

fn offer_key(place: &Value) -> Option<OfferKey<'_>> {
    Some((
        offer_path(place)?,
        place["line"].as_u64().filter(|line| *line != 0)?,
        place["symbol"]
            .as_str()
            .filter(|name| !name.is_empty() && name.len() <= 512)?,
        setting_place(place).filter(|context| context.len() <= 4096)?,
    ))
}

fn setting_example((path, line, symbol, _): OfferKey<'_>) -> String {
    format!("{path}:{line} ({symbol})")
}

fn non_tls_gap(note: &str) -> bool {
    [
        "uses a .NET signature whose hash could not be read",
        "is a cryptography library, and the algorithms it offers are not listed",
    ]
    .into_iter()
    .any(|reason| {
        note.strip_suffix(reason)
            .is_some_and(|before| before.is_empty() || before.ends_with(": "))
    })
}

fn distinguished_setting(context: &str) -> bool {
    context
        .strip_prefix("config from column ")
        .or_else(|| context.strip_prefix("config from setting "))
        .and_then(|rest| rest.split(|letter: char| !letter.is_ascii_digit()).next())
        .and_then(|column| column.parse::<u64>().ok())
        .is_some_and(|column| column > 0)
}

#[derive(Default)]
struct OfferedSet<'a> {
    reference: Option<&'a str>,
    allowed: u32,
    named: u32,
    open: bool,
}

struct OfferSite {
    set: usize,
    groups: u32,
    classical: Option<bool>,
    complete: bool,
}

fn tls_list_fact(uses: u32) -> Option<bool> {
    match (
        uses & crypto::use_bit("tls-classical-groups") != 0,
        uses & crypto::use_bit("tls-other-groups") != 0,
    ) {
        (true, false) => Some(true),
        (false, true) => Some(false),
        _ => None,
    }
}

#[derive(Default)]
struct OfferIndex<'a> {
    sites: BTreeMap<OfferKey<'a>, OfferSite>,
    paths: BTreeSet<&'a str>,
    sets: Vec<OfferedSet<'a>>,
    allowed: u32,
    unplaced: u32,
    path_open: bool,
    unread_examples: BTreeSet<String>,
    unread_files: BTreeSet<String>,
    cited_by_unread: BTreeSet<&'a str>,
    roots: BTreeMap<&'a str, (bool, bool)>,
    nested_sites: BTreeSet<OfferKey<'a>>,
    covered_sites: BTreeSet<OfferKey<'a>>,
    direct_unread: BTreeSet<&'a str>,
    unscoped_unread: bool,
    unplaced_unread: bool,
    scoped_unread: bool,
    judged: BTreeSet<OfferKey<'a>>,
}

fn visit_components<'a>(
    components: impl IntoIterator<Item = &'a Value>,
    visit: &mut impl FnMut(&'a Value) -> Result<(), String>,
) -> Result<(), String> {
    for component in components {
        visit(component)?;
        visit_components(list(component, "components")?, visit)?;
    }
    Ok(())
}

fn visit_coverage<'a>(
    components: impl IntoIterator<Item = &'a Value>,
    parent: Option<(bool, bool)>,
    visit: &mut impl FnMut(&'a Value, Option<(bool, bool)>) -> Result<(bool, bool), String>,
) -> Result<(), String> {
    for component in components {
        let coverage = visit(component, parent)?;
        visit_coverage(list(component, "components")?, Some(coverage), visit)?;
    }
    Ok(())
}

fn artifact_root(component: &Value) -> Option<&str> {
    if component["type"] != "file" {
        return None;
    }
    let (index, path) = component["bom-ref"]
        .as_str()?
        .strip_prefix("artifact:")?
        .split_once(':')?;
    (component["name"] == path
        && !path.is_empty()
        && !path.contains('/')
        && index.parse::<usize>().is_ok_and(|index| index > 0))
    .then_some(path)
}

impl<'a> OfferIndex<'a> {
    fn read(
        components: impl Iterator<Item = &'a Value> + Clone,
        document: &'a Value,
        own: bool,
        evaluation: &Evaluation<'_>,
    ) -> Result<Self, String> {
        let spend = &|n| evaluation.spend(n);
        let mut index = Self::default();
        visit_components(components.clone(), &mut |component| {
            spend(16)?;
            if !tls_component(component) {
                return Ok(());
            }
            let mut allowed = property_values(component, ALLOWED_GROUP).peekable();
            if allowed.peek().is_none() {
                return Ok(());
            }
            let mut set = OfferedSet {
                reference: component["bom-ref"].as_str(),
                open: properties(component, MORE_OCCURRENCES).next().is_some(),
                ..OfferedSet::default()
            };
            for value in allowed {
                let name = value.as_str();
                spend(16 + name.map_or(0, str::len))?;
                let bit = name.map_or(0, group_bit);
                set.allowed |= bit;
                set.open |= bit == 0;
            }
            index.allowed |= set.allowed;
            if index.sets.len() == OFFER_PLACES {
                index.path_open = true;
                index.unplaced |= set.allowed;
                return Ok(());
            }
            let id = index.sets.len();
            let aggregate_config = config_evidence(component);
            let mut any_place = false;
            let places = list(&component["evidence"], "occurrences")?;
            let (facts, _) = evaluation.place_facts(component, places.len())?;
            for (position, place) in places.iter().enumerate() {
                spend(16)?;
                if !configured(place, aggregate_config) {
                    continue;
                }
                any_place = true;
                if let Some(path) = offer_path(place).filter(|_| index.paths.len() < OFFER_PLACES) {
                    spend(path.len())?;
                    index.paths.insert(path);
                } else {
                    index.path_open = true;
                    set.open = true;
                }
                if let Some(key) = offer_key(place).filter(|_| index.sites.len() < OFFER_PLACES) {
                    spend(key.2.len() + key.3.len())?;
                    let uses = facts
                        .get(&(position as u64))
                        .filter(|facts| !facts.invalid)
                        .and_then(|facts| facts.uses)
                        .unwrap_or(0);
                    let classical = tls_list_fact(uses);
                    let complete = classical == Some(true)
                        || classical == Some(false)
                            && uses & crypto::use_bit("tls-groups-complete") != 0;
                    let site = OfferSite {
                        set: id,
                        groups: 0,
                        classical,
                        complete,
                    };
                    if let Some(previous) = index.sites.insert(key, site) {
                        if previous.set != id {
                            index.sets[previous.set].open = true;
                        }
                        set.open = true;
                    }
                } else {
                    set.open = true;
                }
            }
            if !any_place {
                index.path_open = true;
                set.open = true;
            }
            if set.open {
                index.unplaced |= set.allowed;
            }
            index.sets.push(set);
            Ok(())
        })?;
        if index.sets.is_empty() {
            return Ok(index);
        }
        index.read_gaps(components.clone(), document, own, spend)?;
        visit_components(components, &mut |component| {
            spend(16)?;
            if component["type"] != "cryptographic-asset" || tls_component(component) {
                return Ok(());
            }
            let bit = component["name"].as_str().map_or(0, group_bit);
            if bit & index.allowed == 0 {
                return Ok(());
            }
            if properties(component, MORE_OCCURRENCES).next().is_some() {
                index.unplaced |= bit;
            }
            let aggregate_config = config_evidence(component);
            for place in list(&component["evidence"], "occurrences")? {
                spend(16)?;
                if !configured(place, aggregate_config) {
                    if saved_evidence(place).is_none() && index.may_be_setting(place) {
                        index.unplaced |= bit;
                    }
                    continue;
                }
                if let Some(key) = offer_key(place) {
                    spend(key.0.len() + key.2.len() + key.3.len())?;
                    if let Some(site) = index.sites.get_mut(&key) {
                        let set = &mut index.sets[site.set];
                        set.open |= bit & set.allowed == 0;
                        set.named |= bit;
                        site.groups |= bit;
                        continue;
                    }
                }
                if index.may_be_setting(place) {
                    index.unplaced |= bit;
                }
            }
            Ok(())
        })?;
        Ok(index)
    }

    fn read_gaps(
        &mut self,
        components: impl IntoIterator<Item = &'a Value>,
        document: &'a Value,
        own: bool,
        spend: &impl Fn(usize) -> Result<(), String>,
    ) -> Result<(), String> {
        let mut compositions = BTreeSet::new();
        let subject = &document["metadata"]["component"];
        for composition in list(document, "compositions")? {
            spend(16)?;
            let assemblies = list(composition, "assemblies")?;
            let dependencies = list(composition, "dependencies")?;
            if composition["aggregate"] == "complete" {
                continue;
            }
            for item in assemblies.iter().chain(dependencies) {
                let reference = item
                    .as_str()
                    .ok_or("CBOM dependency reference must be text")?;
                spend(16 + reference.len())?;
                compositions.insert(reference);
            }
            if assemblies.is_empty()
                && dependencies.is_empty()
                && composition.get("vulnerabilities").is_none()
            {
                self.unscoped_unread = true;
            }
        }
        let mut owners = BTreeSet::new();
        let mut locators = None;
        visit_coverage(components, None, &mut |component, parent| {
            spend(16)?;
            let reference = component["bom-ref"]
                .as_str()
                .filter(|reference| !reference.is_empty());
            let composition_gap = reference.is_some_and(|reference| compositions.remove(reference));
            let mut statuses = property_values(component, "oyzu-cbom:coverage");
            let status = statuses.next();
            let single_status = statuses.next().is_none();
            let covered_here = single_status && status.is_some_and(|word| word == "covered");
            let coverage_gap = status.is_some() && !covered_here;
            let mut localized = BTreeMap::new();
            for value in property_values(component, "oyzu-cbom:not-read-detail") {
                let Some(text) = value.as_str().filter(|text| text.len() <= 16 * 1024) else {
                    continue;
                };
                spend(text.len())?;
                let Ok(Unique(detail)) = serde_json::from_str(text) else {
                    continue;
                };
                let Some(note) = detail["note"].as_str() else {
                    continue;
                };
                let example = detail["example"]
                    .as_str()
                    .filter(|example| !example.is_empty() && detail["count"] == 1);
                let example = if let Some(example) = example {
                    if locators.is_none() {
                        let mut addresses = BTreeSet::new();
                        for &key in self.sites.keys() {
                            spend(32 + key.0.len() + key.2.len())?;
                            addresses.insert(setting_example(key));
                        }
                        locators = Some(addresses);
                    }
                    let exact = locators
                        .as_ref()
                        .is_some_and(|sites| sites.contains(example));
                    Some((example.to_owned(), exact))
                } else {
                    None
                };
                localized
                    .entry(note.to_owned())
                    .and_modify(|known| *known = None)
                    .or_insert(example);
            }
            let mut notes = property_values(component, "oyzu-cbom:not-read").peekable();
            // Our writer's aggregate status summarizes its coverage notes.
            let noted = own && notes.peek().is_some();
            let mut gap = (coverage_gap || composition_gap) && !noted;
            let covered = covered_here
                || noted && single_status && status.is_some_and(|word| word == "partial")
                || parent.is_some_and(|(_, covered)| covered);
            for value in notes {
                let note = value.as_str().unwrap_or_default();
                spend(16 + note.len())?;
                if non_tls_gap(note) {
                    continue;
                }
                if let Some(Some((example, exact))) = localized.get(note) {
                    if *exact {
                        self.unread_examples.insert(example.clone());
                    } else {
                        self.unread_files.insert(example.clone());
                    }
                } else {
                    gap = true;
                }
            }
            let affected = gap || parent.is_some_and(|(gap, _)| gap);
            let root = if own { artifact_root(component) } else { None };
            if let Some(root) = root {
                spend(16 + root.len())?;
                let facts = self.roots.entry(root).or_default();
                facts.0 |= affected;
                facts.1 |= covered;
            }
            if (affected || covered || parent.is_some())
                && component["type"] == "cryptographic-asset"
            {
                let tls = tls_component(component);
                if let Some(reference) = reference.filter(|_| affected && tls) {
                    spend(reference.len())?;
                    self.direct_unread.insert(reference);
                }
                for occurrence in list(&component["evidence"], "occurrences")? {
                    spend(16)?;
                    if let Some(key) = offer_key(occurrence) {
                        spend(32 + key.0.len() + key.2.len())?;
                        if affected {
                            self.unread_examples.insert(setting_example(key));
                        } else if tls && self.sites.contains_key(&key) {
                            if parent.is_some() {
                                self.nested_sites.insert(key);
                            }
                            if covered {
                                self.covered_sites.insert(key);
                            }
                        }
                    }
                }
            }
            if gap {
                if std::ptr::eq(component, subject) && component["type"] != "cryptographic-asset" {
                    self.unscoped_unread = true;
                } else if let Some(reference) = reference {
                    spend(reference.len())?;
                    owners.insert(reference);
                } else {
                    self.unplaced_unread = true;
                }
            }
            Ok((affected, covered))
        })?;
        owners.extend(compositions);
        self.scoped_unread = !owners.is_empty();
        let mut resolved = BTreeSet::new();
        for dependency in list(document, "dependencies")? {
            spend(16)?;
            let Some(owner) = dependency["ref"].as_str() else {
                continue;
            };
            spend(owner.len())?;
            if !owners.contains(owner) {
                continue;
            }
            let Some(uses) = dependency["dependsOn"].as_array() else {
                continue;
            };
            for item in uses
                .iter()
                .chain(dependency["provides"].as_array().into_iter().flatten())
            {
                let Some(reference) = item.as_str() else {
                    self.unplaced_unread = true;
                    continue;
                };
                spend(16 + reference.len())?;
                self.cited_by_unread.insert(reference);
            }
            resolved.insert(owner);
        }
        self.unplaced_unread |= owners
            .iter()
            .any(|owner| !resolved.contains(owner) && !self.direct_unread.contains(owner));
        Ok(())
    }

    fn coverage_open(&self, set: &OfferedSet<'_>, key: OfferKey<'_>) -> bool {
        if self.unscoped_unread
            || set
                .reference
                .is_some_and(|reference| self.direct_unread.contains(reference))
            || !self.unread_examples.is_empty()
                && self.unread_examples.contains(&setting_example(key))
            || self.file_gap(key.0)
        {
            return true;
        }
        let covered = self.covered_sites.contains(&key);
        if self.nested_sites.contains(&key) && covered {
            return false;
        }
        let (root, nested) = key
            .0
            .split_once('/')
            .map_or((key.0, false), |(root, _)| (root, true));
        // An archive boundary is written as !/. A directory name can itself end in !.
        let archive = nested.then(|| root.strip_suffix('!')).flatten();
        let candidates = [
            self.roots.get(root),
            archive.and_then(|name| self.roots.get(name)),
        ];
        if candidates.iter().any(Option::is_some) {
            return candidates.into_iter().flatten().any(|facts| facts.0)
                || !covered && !candidates.into_iter().flatten().any(|facts| facts.1);
        }
        !covered
            || self.unplaced_unread
            || self.scoped_unread
                && set
                    .reference
                    .is_none_or(|reference| self.cited_by_unread.contains(reference))
    }

    fn file_gap(&self, path: &str) -> bool {
        if self.unread_files.is_empty() {
            return false;
        }
        if self.unread_files.contains(path) {
            return true;
        }
        let line = format!("{path}:0");
        if self
            .unread_files
            .range(line..)
            .next()
            .is_some_and(|example| {
                example
                    .strip_prefix(path)
                    .and_then(|rest| rest.strip_prefix(':'))
                    .is_some_and(|rest| rest.starts_with(|letter: char| letter.is_ascii_digit()))
            })
        {
            return true;
        }
        let symbol = format!("{path} (");
        self.unread_files
            .range(symbol.clone()..)
            .next()
            .is_some_and(|example| example.starts_with(&symbol))
    }

    fn may_be_setting(&self, occurrence: &Value) -> bool {
        self.path_open || offer_path(occurrence).is_none_or(|path| self.paths.contains(path))
    }

    fn at(
        &self,
        tls_offer: bool,
        bit: u32,
        occurrence: &Value,
        evidence: Option<&str>,
    ) -> Option<TlsOffer> {
        if self.sets.is_empty() {
            return None;
        }
        if !tls_offer && bit & self.allowed == 0 {
            return None;
        }
        if evidence != Some("config") {
            return (evidence.is_none() && self.may_be_setting(occurrence))
                .then_some(TlsOffer::Open);
        }
        if let Some((key, site)) =
            offer_key(occurrence).and_then(|key| self.sites.get_key_value(&key))
        {
            let set = &self.sets[site.set];
            let groups = site.groups;
            if set.open
                || set.named != set.allowed
                || set.allowed & self.unplaced != 0
                || groups == 0
                || !site.complete && self.coverage_open(set, *key)
            {
                return Some(TlsOffer::Open);
            }
            if tls_offer || groups & bit != 0 {
                return Some(
                    match (groups & CLASSICAL_MASK != 0, groups & !CLASSICAL_MASK != 0) {
                        (true, false) if site.classical != Some(false) => TlsOffer::Classical,
                        _ if site.classical == Some(true) => TlsOffer::Open,
                        (false, true) => TlsOffer::Modern,
                        (true, true) if distinguished_setting(key.3) => TlsOffer::Mixed,
                        (true, true) => TlsOffer::Ambiguous,
                        _ => TlsOffer::Open,
                    },
                );
            }
        }
        self.may_be_setting(occurrence).then_some(TlsOffer::Open)
    }
}

impl Evaluation<'_> {
    fn mark_tls_rules<'a>(
        &self,
        components: impl IntoIterator<Item = &'a Value>,
        offers: &mut OfferIndex<'a>,
    ) -> Result<(), String> {
        if offers.sites.is_empty() {
            return Ok(());
        }
        let rows: Vec<_> = self
            .rules
            .rules
            .iter()
            .filter(|rule| rule.tls_classical_groups.is_some() && rule.active(self.rules.date()))
            .collect();
        if rows.is_empty() {
            return Ok(());
        }
        visit_components(components, &mut |component| {
            self.spend(16)?;
            if !tls_component(component)
                || property_values(component, ALLOWED_GROUP).next().is_none()
            {
                return Ok(());
            }
            let asset = Asset::saved(component);
            let check = only(properties(component, "oyzu-cbom:certificate-check"));
            let defaults = Place::for_asset(component, &asset, check);
            let occurrences = list(&component["evidence"], "occurrences")?;
            let (facts, _) = self.place_facts(component, occurrences.len())?;
            for (index, occurrence) in occurrences.iter().enumerate() {
                self.spend(16)?;
                let Some(key) = offer_key(occurrence) else {
                    continue;
                };
                let mut place = Place::saved(
                    occurrence,
                    &defaults,
                    facts.get(&(index as u64)).copied().unwrap_or_default(),
                );
                place.offer = offers.at(true, 0, occurrence, place.evidence);
                if !matches!(place.offer, Some(TlsOffer::Classical)) {
                    continue;
                }
                self.spend(rows.len() * (256 + key.0.len().min(513)))?;
                if rows.iter().any(|row| {
                    row.ask(&asset, &place, self.rules.library_unknown) == Answer::Broken
                }) {
                    offers.judged.insert(key);
                }
            }
            Ok(())
        })
    }

    fn tls_groups(&mut self, component: &Value) -> Result<(), String> {
        let protocol = &component["cryptoProperties"]["protocolProperties"];
        if !self.rules.report_tls_groups || protocol["type"] != "tls" {
            return Ok(());
        }
        for suite in list(protocol, "cipherSuites")? {
            self.spend(16)?;
            for group in list(suite, "tlsGroups")?.iter().filter_map(Value::as_str) {
                self.spend(16 + group.len())?;
                let groups = &mut self.report.tls_groups_offered;
                let group = clean(group);
                if groups.len() < GROUPS_SHOWN {
                    groups.insert(group);
                } else if !groups.contains(&group) {
                    self.report.tls_groups_omitted = Some(true);
                }
            }
        }
        Ok(())
    }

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
                place.invalid = !facts.is_object();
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
        &self,
        component: &Value,
        count: usize,
    ) -> Result<(BTreeMap<u64, Place<'static>>, usize), String> {
        let mut places = BTreeMap::<u64, Place<'static>>::new();
        let mut orphaned = 0;
        for (field, mask) in [
            ("oyzu-cbom:occurrence-use", 1),
            ("oyzu-cbom:occurrence-versions", 1 << 1),
            ("oyzu-cbom:occurrence-ships", SHIPS_FIELD),
            ("oyzu-cbom:occurrence-certificate-check", CHECK_FIELD),
            ("oyzu-cbom:password-stretching", 1 << 4),
            ("oyzu-cbom:occurrence-usedforsecurity", 1 << 5),
        ] {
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
                let previously_set = place.fields & mask != 0;
                place.fields |= mask;
                match field {
                    "oyzu-cbom:occurrence-use" => {
                        let uses = if value["uses"].is_array() {
                            functions(&value["uses"])
                        } else {
                            OPEN_USE
                        };
                        place.uses = Some(match place.uses {
                            Some(previous) if previous != uses => (previous & uses) | OPEN_USE,
                            _ => uses,
                        });
                    }
                    "oyzu-cbom:occurrence-versions" => {
                        let versions =
                            place_versions(&value["versions"]).unwrap_or(TlsVersions::Conflict);
                        place.versions = place.versions.merge(versions);
                    }
                    "oyzu-cbom:occurrence-ships" => {
                        let ships = ["yes", "dependency", "not-found", "unknown"]
                            .into_iter()
                            .find(|word| value["value"] == *word);
                        place.ships = ships.filter(|_| !previously_set || ships == place.ships);
                    }
                    "oyzu-cbom:occurrence-certificate-check" => {
                        let check = ["on", "off", "hostname-off"]
                            .into_iter()
                            .find(|word| value["value"] == *word);
                        place.check = check.filter(|_| !previously_set || check == place.check);
                    }
                    "oyzu-cbom:occurrence-usedforsecurity" => {
                        place.declared_non_security = !previously_set && value["value"] == false;
                        place.invalid |= !place.declared_non_security;
                    }
                    "oyzu-cbom:password-stretching" => {
                        let password = value["parameters"]["scheme"].is_string();
                        place.password = password && (!previously_set || place.password);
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
        offers: &OfferIndex<'a>,
        require_coverage: bool,
        has_coverage: &mut bool,
        named_gaps: &mut BTreeSet<&'a str>,
    ) -> Result<(), String> {
        self.spend(16)?;
        if !component.is_object() {
            return Err("CBOM component must be an object".to_owned());
        }
        let fallback = component["name"].as_str().unwrap_or("unnamed component");
        let mut parts = property_values(component, "oyzu-cbom:not-read").peekable();
        let mut records = property_values(component, "oyzu-cbom:coverage");
        let coverage = records.next();
        let covered =
            coverage.is_some_and(|record| record == "covered") && records.next().is_none();
        *has_coverage |= require_coverage;
        if require_coverage || parts.peek().is_some() || coverage.is_some() {
            let has_gap = parts.peek().is_some() || !covered;
            if let Some(reference) = component["bom-ref"]
                .as_str()
                .filter(|reference| has_gap && reference.len() <= 1024)
            {
                named_gaps.insert(reference);
            }
            if parts.peek().is_none() && !covered {
                self.missed(fallback);
            }
            for part in parts {
                self.missed(
                    part.as_str()
                        .filter(|text| !text.trim().is_empty())
                        .unwrap_or(fallback),
                );
            }
        }
        if component["type"] == "cryptographic-asset"
            && !matches!(
                component["cryptoProperties"]["assetType"].as_str(),
                Some("certificate" | "related-crypto-material")
            )
        {
            self.tls_groups(component)?;
            let asset = Asset::saved(component);
            let (tls_offer, group) = if offers.sets.is_empty() {
                (false, 0)
            } else {
                (
                    tls_component(component)
                        && property_values(component, ALLOWED_GROUP).next().is_some(),
                    component["name"].as_str().map_or(0, group_bit),
                )
            };
            let places = list(&component["evidence"], "occurrences")?;
            let check = only(properties(component, "oyzu-cbom:certificate-check"));
            let aggregate = check
                .filter(|_| asset.combined || places.is_empty())
                .filter(|word| matches!(*word, "off" | "hostname-off"))
                .map(|check| {
                    (
                        check,
                        self.report
                            .rules
                            .iter()
                            .map(|row| (row.broken, row.scheduled))
                            .collect(),
                    )
                });
            let mut asset_place =
                Place::for_asset(component, &asset, check.filter(|_| aggregate.is_none()));
            if places.is_empty() {
                asset_place.offer = offers.at(tls_offer, group, &Value::Null, asset_place.evidence);
                self.observe(&asset, &asset_place, fallback)?;
            }
            let (facts, orphaned) = self.place_facts(component, places.len())?;
            let mut broken = Vec::new();
            for (index, place) in places.iter().enumerate() {
                if !place.is_object() {
                    return Err("CBOM occurrence must be an object".to_owned());
                }
                let facts = facts.get(&(index as u64)).copied().unwrap_or_default();
                let mut observed = Place::saved(place, &asset_place, facts);
                observed.offer = offers.at(tls_offer, group, place, observed.evidence);
                observed.tls_rule_applies =
                    offer_key(place).is_some_and(|key| offers.judged.contains(&key));
                let matched = self.observe_count(&asset, &observed, fallback, 1)?;
                if matched != 0 {
                    broken.push((index, matched));
                }
            }
            if let Some(reference) = component["bom-ref"].as_str().filter(|_| !broken.is_empty()) {
                self.report
                    .broken_occurrences
                    .insert(reference.to_owned(), broken);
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
            if let Some((check, previous)) = aggregate {
                self.aggregate_check(&asset, check, previous)?;
            }
        }
        for inner in list(component, "components")? {
            self.component(inner, offers, false, has_coverage, named_gaps)?;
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

pub(crate) struct Unique(pub(crate) Value);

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
