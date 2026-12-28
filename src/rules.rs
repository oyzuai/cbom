//! Opt-in build rules over what the scanner or a saved CycloneDX document says.

use crate::{crypto, cyclonedx, path_text, terminal_name, Budget};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{collections::BTreeSet, fs::File, io::Read, path::Path};

const RULE_BYTES: usize = 256 * 1024;
const CBOM_BYTES: usize = 16 * 1024 * 1024;
const MAX_RULES: usize = 128;
const MAX_DEPTH: usize = 64;
const MAX_TOKENS: usize = 350_000;
const WORK: usize = 32 * 1024 * 1024;
const EXAMPLES: usize = 5;
const VERSIONS: &[&str] = &[
    "SSL 2.0", "SSL 3.0", "TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3", "DTLS 1.0", "DTLS 1.2",
    "DTLS 1.3",
];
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
    let file = File::open(path).map_err(error)?;
    if !file.metadata().map_err(error)?.is_file() {
        return Err(format!("{}: expected a regular file", path_text(path)));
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
    let Some(suffix) = name.strip_prefix(base) else {
        return false;
    };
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
    variant(wanted, name) || wanted == "RSA" && rsa(name)
}

fn key_bits(parameter: &str) -> Option<u32> {
    parameter
        .strip_prefix("ffdhe")
        .unwrap_or(parameter)
        .parse()
        .ok()
        .filter(|size| *size != 0)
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
            VERSIONS,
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
                item.parameter
                    .and_then(key_bits)
                    .is_none_or(|bits| bits < limit)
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
    versions: u16,
    functions: u8,
    protocol: Option<bool>,
    combined: bool,
}

const SIGN: u8 = 1;
const EXCHANGE: u8 = 2;
const HASH: u8 = 4;
const CIPHER: u8 = 8;
const PASSWORD: u8 = 16;

fn functions(list: &Value) -> u8 {
    list.as_array().into_iter().flatten().fold(0, |mask, word| {
        mask | match word.as_str() {
            Some("sign" | "verify" | "signature") => SIGN,
            Some("keyagree" | "encapsulate" | "decapsulate" | "key-exchange") => EXCHANGE,
            Some("digest" | "hash") => HASH,
            Some("encrypt" | "decrypt" | "cipher") => CIPHER,
            Some("password") => PASSWORD,
            _ => 0,
        }
    })
}

fn version(word: &str) -> u16 {
    VERSIONS
        .iter()
        .position(|known| *known == word)
        .map_or(0, |index| 1 << index)
}

fn recorded_version(kind: &str, value: &str) -> u16 {
    let known = version(value);
    if known != 0 {
        return known;
    }
    let offset = match (kind, value) {
        ("ssl" | "tls", "2.0") => 0,
        ("ssl" | "tls", "3.0") => 1,
        ("tls", "1.0") => 2,
        ("tls", "1.1") => 3,
        ("tls", "1.2") => 4,
        ("tls", "1.3") => 5,
        ("dtls", "1.0") => 6,
        ("dtls", "1.2") => 7,
        ("dtls", "1.3") => 8,
        _ => return 0,
    };
    1 << offset
}

fn properties<'a>(value: &'a Value, field: &'a str) -> impl Iterator<Item = &'a str> {
    value["properties"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(move |prop| {
            (prop["name"] == field)
                .then(|| prop["value"].as_str())
                .flatten()
        })
}

fn only<'a>(mut words: impl Iterator<Item = &'a str>) -> Option<&'a str> {
    let first = words.next()?;
    words.all(|word| word == first).then_some(first)
}

impl<'a> Asset<'a> {
    fn live(finding: &'a Value) -> Self {
        let parameter = finding["parameter"].as_str();
        Self {
            name: finding["name"].as_str(),
            family: finding["family"].as_str(),
            mode: finding["mode"].as_str(),
            curve: parameter.filter(|word| crypto::rule_curve(word)),
            bits: parameter.and_then(key_bits),
            level: crypto::security_levels::of(finding)
                .classical()
                .map(u64::from),
            versions: finding["versions"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
                .fold(0, |bits, word| bits | version(word)),
            functions: functions(&finding["functions"]),
            protocol: Some(finding["kind"] == "protocol"),
            combined: finding["seen"].as_u64().is_some_and(|seen| seen > 1),
        }
    }

    fn saved(component: &'a Value) -> Self {
        let crypto = &component["cryptoProperties"];
        let algorithm = &crypto["algorithmProperties"];
        let protocol = &crypto["protocolProperties"];
        let protocol_name = protocol["type"].as_str().unwrap_or_default();
        let name = match protocol_name {
            "tls" | "ssl" | "dtls" => Some("TLS"),
            _ => component["name"].as_str(),
        };
        let parameter = algorithm["parameterSetIdentifier"].as_str();
        let protocol_type = match crypto["assetType"].as_str() {
            Some("protocol") => Some(true),
            Some("algorithm" | "certificate" | "related-crypto-material") => Some(false),
            _ if matches!(name, Some("TLS" | "SSH")) => Some(true),
            _ => None,
        };
        Self {
            name,
            family: algorithm["algorithmFamily"].as_str(),
            mode: algorithm["mode"]
                .as_str()
                .filter(|mode| MODES.contains(mode)),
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
            bits: parameter.and_then(key_bits),
            level: algorithm["classicalSecurityLevel"].as_u64(),
            versions: properties(component, "oyzu-cbom:version-allowed")
                .fold(0, |bits, word| bits | version(word))
                | protocol["version"]
                    .as_str()
                    .map_or(0, |word| recorded_version(protocol_name, word)),
            functions: functions(&algorithm["cryptoFunctions"]),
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

#[derive(Default)]
struct Place<'a> {
    path: Option<&'a str>,
    line: Option<u64>,
    evidence: Option<&'a str>,
    ships: Option<&'a str>,
    check: Option<&'a str>,
    password: bool,
}

impl<'a> Place<'a> {
    fn live(place: &'a Value) -> Self {
        Self {
            path: place["location"].as_str(),
            line: place["line"].as_u64(),
            evidence: place["evidence"].as_str(),
            ships: place["ships"].as_str(),
            check: place["certificate_check"].as_str(),
            password: place["password_stretching"]["scheme"].is_string(),
        }
    }

    fn saved(place: &'a Value, asset_place: &Self) -> Self {
        let context = place["additionalContext"]
            .as_str()
            .and_then(|context| context.split([' ', ',', ';']).next());
        let evidence = context
            .filter(|word| EVIDENCE.contains(word))
            .or(asset_place.evidence);
        Self {
            path: place["location"].as_str(),
            line: place["line"].as_u64(),
            evidence,
            ships: asset_place.ships,
            check: asset_place.check,
            password: false,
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
        let mut scope = test(self.algorithm.as_deref(), asset.name, algorithm_matches).and(test(
            self.family.as_deref(),
            asset.family,
            equal,
        ));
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
        if built_in
            && !place
                .evidence
                .is_some_and(|word| EVIDENCE.contains(&word) && word != "library-name")
        {
            return Answer::Unknown;
        }
        let local = self.path.is_some() || self.evidence.is_some() || self.ships.is_some();
        let aggregated = asset.combined && local;
        let use_as = self.use_as.as_deref().map(|wanted| {
            let usage = match wanted {
                "signature" => SIGN,
                "key-exchange" => EXCHANGE,
                "hash" => HASH,
                "cipher" => CIPHER,
                "password" => PASSWORD,
                _ => unreachable!("validated use"),
            };
            if usage == PASSWORD && place.password {
                return Some(true);
            }
            if asset.functions == 0 || aggregated {
                return None;
            }
            if usage == SIGN && asset.functions == HASH {
                // A digest alone doesn't show where the resulting bytes go.
                return None;
            }
            if usage == PASSWORD && asset.functions & PASSWORD == 0 {
                return None;
            }
            Some(asset.functions & usage != 0)
        });
        let version = self.protocol_version.as_deref().map(|wanted| {
            (asset.versions != 0 && !aggregated).then(|| asset.versions & version(wanted) != 0)
        });
        let check = place
            .check
            .filter(|word| matches!(*word, "on" | "off" | "hostname-off"));
        scope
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
                    suffix.is_empty() || prefix.ends_with('/') || suffix.starts_with(['/', '!'])
                })
            }))
            .and(test(
                self.evidence.as_deref(),
                place.evidence.filter(|word| EVIDENCE.contains(word)),
                equal,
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
}

impl Report<'_> {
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
}

impl<'a> Evaluation<'a> {
    fn new(rules: &'a Rules) -> Self {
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
            },
            budget: Budget::of(WORK),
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
        // Every repetition of a rule can compare a prefix and several short words.
        self.spend(
            self.rules.rules.len() * (32 + place.path.map_or(0, |path| path.len().min(513))),
        )?;
        for (rule, row) in self.rules.rules.iter().zip(&mut self.report.rules) {
            let (count, places) = match rule.ask(asset, place, self.rules.built_in) {
                Answer::Kept => {
                    row.kept += 1;
                    continue;
                }
                Answer::Broken => (&mut row.broken, &mut row.broken_at),
                Answer::Unknown => (&mut row.unknown, &mut row.unknown_at),
            };
            *count += 1;
            if places.len() < EXAMPLES {
                let mut path = clean(place.path.unwrap_or(fallback));
                if let Some(line) = place.line.filter(|line| *line != 0) {
                    use std::fmt::Write;
                    let _ = write!(path, ":{line}");
                }
                places.push(path);
            }
        }
        Ok(())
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
        let mut evaluation = Evaluation::new(self);
        for artifact in artifacts {
            let record = cyclonedx::record(artifact.answer);
            let parts = record["parts"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str);
            let mut has_parts = false;
            for part in parts {
                evaluation.missed(part);
                has_parts = true;
            }
            if !has_parts && record["state"] != "covered" {
                evaluation.missed(record["reason"].as_str().unwrap_or(artifact.name));
            }
            for finding in cyclonedx::findings(artifact.answer) {
                if !matches!(finding["kind"].as_str(), Some("algorithm" | "protocol")) {
                    continue;
                }
                let asset = Asset::live(finding);
                let places = finding["occurrences"]
                    .as_array()
                    .map_or(&[][..], Vec::as_slice);
                if places.is_empty() {
                    evaluation.observe(&asset, &Place::default(), artifact.name)?;
                }
                for place in places {
                    evaluation.observe(&asset, &Place::live(place), artifact.name)?;
                }
                if finding["seen"]
                    .as_u64()
                    .is_some_and(|seen| seen > places.len() as u64)
                {
                    evaluation.missed("additional finding locations were not recorded");
                }
            }
        }
        Ok(evaluation.finish(strict))
    }

    pub(crate) fn broken_at(&self, finding: &Value, place: &Value) -> Option<&Rule> {
        if !matches!(finding["kind"].as_str(), Some("algorithm" | "protocol")) {
            return None;
        }
        let asset = Asset::live(finding);
        let place = Place::live(place);
        self.rules
            .iter()
            .find(|rule| rule.ask(&asset, &place, self.built_in) == Answer::Broken)
    }

    pub fn check(&self, path: &Path, strict: bool) -> Result<Report<'_>, String> {
        let bytes = read(path, CBOM_BYTES)?;
        self.check_bytes(&bytes, strict)
            .map_err(|error| format!("{}: {error}", path_text(path)))
    }

    pub fn check_bytes(&self, bytes: &[u8], strict: bool) -> Result<Report<'_>, String> {
        let document = document(bytes)?;
        let mut evaluation = Evaluation::new(self);
        let mut has_coverage = false;
        let mut named_gaps = BTreeSet::new();
        let components = list(&document, "components")?;
        for component in components {
            evaluation.component(component, &mut has_coverage, &mut named_gaps)?;
        }
        if let Some(component) = document["metadata"].get("component") {
            evaluation.component(component, &mut has_coverage, &mut named_gaps)?;
        }
        let compositions = list(&document, "compositions")?;
        for composition in compositions {
            has_coverage = true;
            if composition["aggregate"] != "complete" {
                let refs = list(composition, "dependencies")?;
                for reference in refs {
                    let reference = reference
                        .as_str()
                        .ok_or("CBOM dependency reference must be text")?;
                    if reference.len() > 1024 || !named_gaps.contains(reference) {
                        evaluation.missed(reference);
                    }
                }
                if refs.is_empty() {
                    evaluation.missed("CBOM reports incomplete or unknown coverage");
                }
            }
        }
        if !has_coverage {
            evaluation.missed("CBOM has no coverage information");
        }
        Ok(evaluation.finish(strict))
    }
}

fn list<'a>(document: &'a Value, key: &str) -> Result<&'a [Value], String> {
    match document.get(key) {
        None => Ok(&[]),
        Some(Value::Array(values)) => Ok(values),
        _ => Err(format!("CBOM {key} must be an array")),
    }
}

impl Evaluation<'_> {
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
        if properties(component, "oyzu-cbom:occurrences")
            .next()
            .is_some()
        {
            self.missed("additional finding locations were not recorded");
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
                    ..Place::default()
                }
            };
            if places.is_empty() {
                self.observe(&asset, &asset_place, fallback)?;
            }
            let mut password_places = BTreeSet::new();
            for parameters in properties(component, "oyzu-cbom:password-stretching") {
                self.spend(parameters.len())?;
                if parameters.len() > 4096 {
                    continue;
                }
                let index = serde_json::from_str::<Value>(parameters)
                    .ok()
                    .and_then(|value| {
                        value["occurrence"]
                            .as_u64()
                            .filter(|_| value["parameters"]["scheme"].is_string())
                    });
                if let Some(index) = index {
                    password_places.insert(index);
                }
            }
            for (index, place) in places.iter().enumerate() {
                if !place.is_object() {
                    return Err("CBOM occurrence must be an object".to_owned());
                }
                let mut place = Place::saved(place, &asset_place);
                place.password = password_places.contains(&(index as u64));
                self.observe(&asset, &place, fallback)?;
            }
            if asset.combined {
                // The writer records the worst certificate setting for the whole
                // asset. Its place is lost when several occurrences were merged.
                if check.is_some() {
                    self.observe(
                        &asset,
                        &Place {
                            check,
                            evidence: Some("config"),
                            ..Place::default()
                        },
                        fallback,
                    )?;
                }
            }
        }
        for inner in list(component, "components")? {
            self.component(inner, has_coverage, named_gaps)?;
        }
        Ok(())
    }
}

fn document(bytes: &[u8]) -> Result<Value, String> {
    if bytes.len() > CBOM_BYTES {
        return Err("CBOM is too large".to_owned());
    }
    // Bound allocations before deserializing, including in fields we don't use.
    let (mut quoted, mut escaped, mut depth, mut tokens) = (false, false, 0_usize, 0);
    for &byte in bytes {
        if quoted {
            if escaped {
                escaped = false;
            } else if byte == b'\\' {
                escaped = true;
            } else if byte == b'"' {
                quoted = false;
            }
            continue;
        }
        match byte {
            b'"' => quoted = true,
            b'{' | b'[' => {
                depth += 1;
                if depth > MAX_DEPTH {
                    return Err("CBOM exceeds JSON depth limit".to_owned());
                }
                tokens += 1;
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            b',' | b':' => tokens += 1,
            _ => {}
        }
        if tokens > MAX_TOKENS {
            return Err("CBOM asks for too much work".to_owned());
        }
    }
    let value: Value = serde_json::from_slice(bytes).map_err(|error| error.to_string())?;
    if value["bomFormat"] != "CycloneDX" || value["specVersion"].as_str().is_none_or(str::is_empty)
    {
        return Err("expected a CycloneDX JSON CBOM".to_owned());
    }
    Ok(value)
}
