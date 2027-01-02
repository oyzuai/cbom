//! What a setting means, by its name and its value. Many programs call the same
//! thing by the same name, so one table serves them all.
//!
//! Nothing is guessed: a value that a variable or a template gives is reported
//! as chosen by it, and one that isn't understood is reported too. A value is
//! never repeated, since any of them can be a password.

use super::{
    super::{
        algorithms::{curve, size, tls, Algorithm},
        checks::{self, Checks},
        Cryptography, Evidence, File, Finding, Occurrence, TlsVersions, WorkParameters, WorkValue,
        NO_SETTINGS,
    },
    java,
    names::{self, Algorithms, Word},
    word, word_or_group,
};
use crate::shortened;
use std::borrow::Cow;

/// Stands for what a variable or a template puts there. No text has these.
pub(in crate::crypto) const OPEN: char = '\0';
/// The same, when its name is about cryptography.
pub(in crate::crypto) const OPEN_NAMED: char = '\u{1}';

pub(super) const CHOSEN: &str =
    "names cryptography, and a variable or template chooses which when it is used";
pub(super) const UNKNOWN: &str = "names cryptography in a way that is not known";
pub(super) const NOT_READ: &str =
    "is text that names cryptography, and what it sets is not read yet";
pub(super) const OTHER_SETTINGS: &str = "uses a settings format that is not read yet";
pub(super) const LEFT: &str =
    "names cryptography only as a group, and the program that reads it decides what is in it";
pub(super) const RUNS: &str = "runs a command that is only known when it runs";
pub(super) const KEYED: &str =
    "does cryptography, and what it is given or its own default decides which";
pub(super) const BROKEN: &str = "could not be read to its end, since it is not written correctly";
pub(super) const TOO_MUCH: &str = "has more settings than are read of one file";
pub(super) const MAX_BLOCKS: usize = 128;

pub(super) fn setting_value(value: &str) -> &str {
    value.trim().trim_matches(['"', '\'']).trim()
}
pub(super) const OFFERED: &str = "names cryptography that is only used if the other side offers it";
pub(super) const ENCRYPTS: &str = "turns on encryption, and does not say with which algorithm";

/// The longest list of ciphers that anyone writes is far shorter.
pub(super) const MAX_VALUE: usize = 16 << 10;
/// How much of a setting's name is shown.
const MAX_SHOWN: usize = 200;

pub(super) fn is_open(text: &str) -> bool {
    text.contains([OPEN, OPEN_NAMED])
}

pub(super) fn names_any(text: &str) -> bool {
    if text.len() > MAX_VALUE {
        word_or_group(text.as_bytes()).is_some()
    } else {
        text.contains(OPEN_NAMED) || word(text.as_bytes()).is_some()
    }
}

/// Whether a name is about cryptography. The `sha` of a commit or an image is a
/// hash itself, and says nothing about what is used.
pub(in crate::crypto) fn is_crypto(name: &str) -> bool {
    let found = word(name.as_bytes());
    if found.is_some() && name.contains("@sha256") {
        return is_crypto(&name.replace("@sha256", ""));
    }
    match found {
        Some("sha") => name
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|part| !matches!(word(part.as_bytes()), None | Some("sha"))),
        found => found.is_some() || name.contains(OPEN_NAMED),
    }
}

/// One setting, and what is known around it.
pub(super) struct Setting<'a> {
    /// The name alone, and as it is shown: with those it is in.
    pub name: &'a str,
    pub shown: &'a str,
    pub value: &'a str,
    pub line: u32,
    /// It is in a group of settings for TLS.
    pub tls: bool,
    /// It is in a group whose name is about cryptography.
    pub named: bool,
    /// The kind of thing that is set up, such as `aws_ebs_volume`.
    pub kind: &'a str,
    /// Others in the same group, by their plain names.
    pub beside: &'a dyn Fn(&[&str]) -> Option<&'a str>,
}

pub(super) fn alone<'a>(_: &[&str]) -> Option<&'a str> {
    None
}

pub(super) fn ssl_protocol_version(word: &str, openssl: bool) -> Option<&'static str> {
    Some(match word.to_ascii_lowercase().as_str() {
        "sslv2" if !openssl => "SSL 2.0",
        "sslv3" => "SSL 3.0",
        "tlsv1" => "1.0",
        "tlsv1.1" => "1.1",
        "tlsv1.2" => "1.2",
        "tlsv1.3" => "1.3",
        "dtlsv1" if openssl => "DTLS 1.0",
        "dtlsv1.2" if openssl => "DTLS 1.2",
        _ => return None,
    })
}

#[derive(Clone, Copy, Default)]
pub(super) struct SettingPath<'a> {
    parents: [&'a str; 2],
    tls: bool,
    named: bool,
    signature_excluded: bool,
}

impl<'a> SettingPath<'a> {
    pub(super) fn inside(self, name: &'a str) -> Self {
        Self {
            parents: [self.parents[1], name],
            tls: self.tls || is_tls(name),
            named: self.named || is_crypto(name),
            signature_excluded: self.signature_excluded || excluded_signature_group(name),
        }
    }

    pub(super) fn line_scope(mut self, section: &str, original: &str) -> Self {
        self.signature_excluded =
            excluded_signature_group(section) || qualified_signature_group(original);
        self
    }

    pub(super) fn selects_groups(self, name: &str) -> bool {
        super::tls_groups::selector(&low(name), self.tls)
    }

    pub(super) fn shown(self, name: &str) -> String {
        let shown = self
            .parents
            .into_iter()
            .chain([name])
            .filter(|part| !part.is_empty());
        super::super::name(&shown.map(super::tree::cut).collect::<Vec<_>>().join("."))
    }
}

/// The places in files about a project that list packages, which can be called
/// like an algorithm. `*` stands for any one name, and what is below is meant too.
const PACKAGES: &[(&str, &[&str])] = &[
    (
        "pyproject.toml",
        &[
            "build-system.requires",
            "dependency-groups",
            "project.dependencies",
            "project.optional-dependencies",
            "tool.deptry.per_rule_ignores",
            "tool.flit.metadata.dev-requires",
            "tool.flit.metadata.requires",
            "tool.flit.metadata.requires-extra",
            "tool.hatch.envs.*.dependencies",
            "tool.hatch.envs.*.extra-dependencies",
            "tool.hatch.metadata.hooks.*.optional-dependencies",
            "tool.pdm.dev-dependencies",
            "tool.pdm.overrides",
            "tool.pixi.dependencies",
            "tool.pixi.feature.*.dependencies",
            "tool.pixi.feature.*.pypi-dependencies",
            "tool.pixi.pypi-dependencies",
            "tool.poetry.dependencies",
            "tool.poetry.dev-dependencies",
            "tool.poetry.extras",
            "tool.poetry.group.*.dependencies",
            // Not packages, but the warnings that tests and checks pass over.
            "tool.pytest.filterwarnings",
            "tool.pytest.ini_options.filterwarnings",
            "tool.ruff.lint.per-file-ignores",
            "tool.setuptools.dynamic.dependencies",
            "tool.setuptools.dynamic.optional-dependencies",
            "tool.tox.*.deps",
            "tool.tox.*.extras",
            "tool.tox.env.*.deps",
            "tool.tox.env.*.extras",
            "tool.uv.build-constraint-dependencies",
            "tool.uv.constraint-dependencies",
            "tool.uv.dev-dependencies",
            "tool.uv.extra-build-dependencies",
            "tool.uv.override-dependencies",
            "tool.uv.sources",
        ],
    ),
    (
        "setup.cfg",
        &[
            "options.extras_require",
            "options.install_requires",
            "options.setup_requires",
            "options.tests_require",
        ],
    ),
    (
        "tox.ini",
        &[
            "testenv.deps",
            "testenv.extras",
            "testenv:*.deps",
            "testenv:*.extras",
            "tox.requires",
        ],
    ),
    // All but these are groups of packages, with names of one's own.
    ("pipfile", &["*.*"]),
    (
        ".versions.toml",
        &["bundles", "libraries", "metadata", "plugins", "versions"],
    ),
];
const OF_PIPENV: &[&str] = &["source", "requires", "scripts", "pipenv", "pipfile"];

/// Whether a file about a project lists packages at this place in it.
pub(super) fn lists_packages<'n>(file: &str, path: impl Iterator<Item = &'n str> + Clone) -> bool {
    let file = file.to_ascii_lowercase();
    let Some((name, places)) = PACKAGES.iter().find(|(name, _)| match name {
        name if name.starts_with('.') => file.ends_with(name),
        name => file == *name,
    }) else {
        return false;
    };
    if *name == "pipfile"
        && path
            .clone()
            .next()
            .is_some_and(|top| OF_PIPENV.contains(&top))
    {
        return false;
    }
    let same = |part: &str, name: &str| match part.strip_suffix('*') {
        Some(start) => name.starts_with(start),
        None => part == name,
    };
    places.iter().any(|place| {
        let mut path = path.clone();
        place
            .split('.')
            .all(|part| path.next().is_some_and(|name| same(part, name)))
    })
}

fn ignored(name: &str, low: &str) -> bool {
    const NEGATED: &[&str] = &[
        "ignore", "exclude", "skip", "deny", "disallow", "banned", "disabled",
    ];
    is_prose(low)
        || matches!(
            low,
            "features" | "keywords" | "select" | "example" | "examples" | "stopwords"
        )
        || NEGATED.iter().any(|word| low.starts_with(word))
        || name
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|part| NEGATED.iter().any(|word| part.eq_ignore_ascii_case(word)))
}

pub(super) fn excluded_signature_group(name: &str) -> bool {
    const NEGATED: &[&str] = &[
        "ignore",
        "ignored",
        "exclude",
        "excluded",
        "skip",
        "deny",
        "disallow",
        "banned",
        "disabled",
        "forbid",
        "forbidden",
        "example",
        "examples",
    ];
    !name.contains('.')
        && super::signature_names::words(name)
            .any(|part| NEGATED.iter().any(|word| part.eq_ignore_ascii_case(word)))
}

pub(super) fn qualified_signature_group(name: &str) -> bool {
    name.rsplit_once('.')
        .is_some_and(|(group, _)| signature_group_path(group))
}

pub(super) fn signature_group_path(group: &str) -> bool {
    let group = group
        .rsplit_once('.')
        .filter(|(_, role)| role.eq_ignore_ascii_case("signature"))
        .map_or(group, |(group, _)| group);
    // Qualified hosts or packages can use `example` as a label.
    excluded_signature_group(group)
        || group.split_once('.').is_some_and(|(first, rest)| {
            first.eq_ignore_ascii_case("example")
                && super::signature_names::in_signature_context(
                    rest.split('.').next().unwrap_or(rest),
                )
        })
        || group
            .split('.')
            .any(|part| !part.eq_ignore_ascii_case("example") && excluded_signature_group(part))
}

fn name_of_choice<'a>(name: &'a str, low: &str) -> &'a str {
    match low {
        "signature" | "kem" => "algorithm",
        "checksum" => "hash",
        _ => name,
    }
}

fn specific_name(value: &str) -> bool {
    value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_./:+@".contains(&byte))
        && !matches!(
            names::plain(value).as_str(),
            "AES" | "DES" | "RSA" | "EC" | "DH" | "DSA" | "SHA"
        )
}

/// A name that is an algorithm, and an ordinary word or a short form as well.
fn is_short(value: &str) -> bool {
    ["AES", "DES", "RSA", "DSA", "SHA"]
        .iter()
        .any(|name| value.eq_ignore_ascii_case(name))
}

fn looks_like_algorithm_choice(leaf: &str, value: &str) -> bool {
    match leaf {
        "type" | "method" => is_short(value),
        "alg" | "algo" | "enc" | "kex" | "mac" | "sign" => {
            is_short(value)
                || matches!(leaf, "alg" | "algo" | "kex" | "sign")
                    && ["EC", "DH"]
                        .iter()
                        .any(|name| value.eq_ignore_ascii_case(name))
                || specific_name(value) && names_any(value)
        }
        _ => false,
    }
}

/// Whether a value can be algorithms that are joined, as in IPsec's
/// `aes256-sha256-modp2048`, and not the name of a file, a host or a version.
fn is_joined(value: &str) -> bool {
    let mut parts = value
        .split(['-', '_', ',', '!'])
        .filter(|it| !it.is_empty());
    let has_two = parts.clone().count() > 1;
    value.len() <= 128
        && has_two
        && parts.all(|part| {
            let is_plain = part.bytes().all(|byte| byte.is_ascii_alphanumeric());
            is_plain && part.bytes().any(|byte| byte.is_ascii_digit())
        })
}

/// Whether a word names one algorithm, suite, version or group, and nothing else.
fn is_specific(word: &str) -> bool {
    specific_name(word)
        && (names::group(word).is_some()
            || self::word(word.as_bytes()).is_some()
                && (names::version(word, false).is_some()
                    || names::algorithms(word).is_some()
                    || names::suite(word).is_some()))
}

/// Whether any part of a text is such a word, whatever stands between them.
fn names_one(text: &str) -> bool {
    let is_inside = |c: char| c.is_ascii_alphanumeric() || "-_./+@".contains(c);
    // As in `image@sha256:9333a0ba...`.
    let parts = text.split(|c: char| c.is_whitespace() || ",;@\"'()".contains(c));
    let parts = parts.filter(|part| !is_hash(part));
    let mut words = parts.flat_map(|part| part.split(|c: char| !is_inside(c)));
    words.any(|word| {
        is_specific(word)
            || word
                .split(['/', '+', '@'])
                .any(|word| is_specific(word) || word.split(['_', '.']).any(is_specific))
            || word.split("--").any(is_specific)
    })
}

/// Whether a text is nothing but words for ciphers, as in `ECDHE+AESGCM`.
fn is_mixed(text: &str) -> bool {
    let words = text.split(|c: char| !c.is_ascii_alphanumeric());
    let words = words.filter(|word| !word.is_empty());
    words.clone().count() > 1
        && words.into_iter().all(|word| {
            word.bytes().all(|byte| byte.is_ascii_digit())
                || names::cipher_word(word).is_some()
                || names::algorithms(word).is_some()
        })
}

pub(super) fn is_secret(low: &str) -> bool {
    matches!(low, "credentials" | "secrets")
        || ["password", "passwd", "passphrase", "secret", "token", "key"]
            .iter()
            .any(|end| low.ends_with(end))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SettingMode {
    Known,
    Generic,
    CompatibleLine,
}

/// Writes down what one text says.
pub(super) struct Reader<'a, 'f> {
    pub into: &'a mut Cryptography,
    pub file: &'a File<'f>,
    /// How many lines of the file are before the text.
    pub before: u32,
    /// The text is in a single line of the file, which writes line ends as `\n`.
    pub flat: bool,
    /// What the text belongs to: `Ingress/web`.
    pub caller: Option<String>,
    /// The file that the lines are of, if that is another one.
    pub source: Option<String>,
    /// Texts in texts.
    pub depth: u8,
    /// It is a part of a package that others made.
    pub installed: bool,
    /// How much was said so far.
    pub said: usize,
    /// The next key recorded from text whose lines share an outer line.
    pub next_key: usize,
    /// An optional limit and count for the current settings text.
    pub reason_limit: Option<(usize, usize)>,
}

impl Reader<'_, '_> {
    /// Whether it is about a project, and the packages that it needs.
    pub(super) fn is_project(&self) -> bool {
        let name = self.file.name().to_ascii_lowercase();
        PACKAGES.iter().any(|(file, _)| name.ends_with(file))
    }

    /// Other settings are read here, from a file or all of a folder.
    pub(super) fn includes(&mut self, path: &str, line: u32) {
        let path = path.trim().trim_matches(['"', '\'']);
        let name = path.trim_end_matches('/').rsplit('/').next();
        if name.is_none_or(|name| name.is_empty() || name.contains([OPEN, OPEN_NAMED])) {
            return self.missed("", line, NO_SETTINGS);
        }
        let place = format!("{}:{}", self.file.path, self.at(line));
        self.into.needs(path, NO_SETTINGS, place);
    }

    pub(super) fn at(&self, line: u32) -> u32 {
        match self.flat {
            true => self.before.wrapping_add(1),
            false => self.before + line,
        }
    }

    pub(super) fn found(
        &mut self,
        algorithm: Algorithm,
        function: Option<&'static str>,
        symbol: &str,
        line: u32,
        evidence: Evidence,
    ) -> &mut Finding {
        let place = self.place(symbol, line, evidence);
        self.into.found(algorithm, function, place)
    }

    pub(super) fn place(&mut self, symbol: &str, line: u32, evidence: Evidence) -> Occurrence {
        self.said += 1;
        let evidence = match evidence {
            Evidence::OwnCall if self.installed => Evidence::DependencyCall,
            evidence => evidence,
        };
        Occurrence {
            evidence,
            location: self.file.path.to_owned(),
            line: Some(self.at(line)).filter(|line| self.source.is_none() && *line > 0),
            symbol: symbol.replace([OPEN, OPEN_NAMED], "?"),
            caller: self.caller.clone(),
            source: self.source.as_ref().map(|file| match self.at(line) {
                0 => file.clone(),
                line => format!("{file}:{line}"),
            }),
        }
    }

    /// TLS, and what the same place shows of its check of certificates.
    pub(super) fn checked(&mut self, checks: Checks, symbol: &str, line: u32, evidence: Evidence) {
        let place = self.place(symbol, line, evidence);
        self.into.found_checked(checks, place);
    }

    pub(super) fn set(&mut self, algorithms: &[Algorithm], symbol: &str, line: u32) {
        for algorithm in algorithms {
            if matches!(algorithm.name, "PBES1" | "PBES2") {
                let place = self.place(symbol, line, Evidence::Config);
                self.into.found_password_scheme(*algorithm, place);
            } else {
                self.found(*algorithm, None, symbol, line, Evidence::Config);
            }
        }
    }

    pub(super) fn set_iterations(
        &mut self,
        algorithm: Algorithm,
        symbol: &str,
        line: u32,
        iterations: WorkValue,
    ) {
        let place = self.place(symbol, line, Evidence::Config);
        self.into.found_with_work(
            algorithm,
            None,
            place,
            Box::new([("iterations", iterations)]),
        );
    }

    pub(super) fn tls(&mut self, symbol: &str, line: u32) -> &mut Finding {
        self.found(tls(), None, symbol, line, Evidence::Config)
    }

    pub(super) fn group_setting(&mut self, symbol: &str, line: u32) {
        let mut place = self.place(symbol, line, Evidence::Config);
        place.limit_text();
        if self.into.findings.get(&tls()).is_some_and(|finding| {
            finding.places.all.contains_key(&(
                place.clone(),
                crate::crypto::CallParameters::Work(Box::default()),
            ))
        }) {
            self.missed(
                symbol,
                line,
                "has groups from more than one setting at this location",
            );
        }
        self.into.found(tls(), None, place);
    }

    pub(super) fn go_curves(&mut self, name: &str, value: &str, shown: &str, line: u32) -> bool {
        let name = low(name);
        if is_prose(&name) || is_secret(&name) {
            return false;
        }
        let tls = is_tls(shown) || super::tls_groups::selector(&name, false);
        let value = value.trim().trim_matches(['\'', '"']).trim();
        let mut words = value
            .split(|c: char| c.is_ascii_whitespace() || matches!(c, ',' | ':'))
            .filter(|word| !word.is_empty())
            .peekable();
        if words.peek().is_none()
            || !words.all(|word| {
                names::go_curve(word).is_some()
                    && (tls || matches!(word, "CurveP256" | "CurveP384" | "CurveP521"))
            })
        {
            return false;
        }
        super::tls_groups::offers(self, value, shown, line, false);
        true
    }

    pub(super) fn at_setting<T>(
        &mut self,
        context: String,
        read: impl FnOnce(&mut Self) -> T,
    ) -> T {
        let full = match &self.caller {
            Some(caller) => format!("{context} in {caller}"),
            None => context,
        };
        let outer = self.caller.replace(full);
        let told = read(self);
        self.caller = outer;
        told
    }

    pub(super) fn tls_versions(
        &mut self,
        symbol: &str,
        line: u32,
        versions: TlsVersions,
    ) -> &mut Finding {
        let place = self.place(symbol, line, Evidence::Config);
        self.into.found_versions(place, versions)
    }

    pub(super) fn openssl_bound(&mut self, symbol: &str, line: u32, value: &str, minimum: bool) {
        if let Some(version) = ssl_protocol_version(value, true) {
            self.tls_versions(symbol, line, TlsVersions::bound(version, minimum))
                .versions
                .insert(version);
        } else if value.eq_ignore_ascii_case("None") {
            self.tls(symbol, line);
        } else {
            self.missed(symbol, line, if is_open(value) { CHOSEN } else { UNKNOWN });
            self.tls_versions(symbol, line, TlsVersions::Conflict);
        }
    }

    pub(super) fn named_group(
        &mut self,
        group: &'static str,
        symbol: &str,
        line: u32,
        evidence: Evidence,
    ) {
        self.found(tls(), None, symbol, line, evidence)
            .set_groups
            .insert(group);
        if let Some(algorithm) = super::tls_groups::agreement(group) {
            self.found(algorithm, Some("tls-offer"), symbol, line, evidence);
        }
    }

    /// `name` is that of a setting or a command, never a value.
    pub(super) fn missed(&mut self, name: &str, line: u32, reason: impl Into<Cow<'static, str>>) {
        self.missed_in(name, line, reason.into(), false);
    }

    pub(super) fn missed_at(
        &mut self,
        name: &str,
        line: u32,
        reason: impl Into<Cow<'static, str>>,
    ) {
        self.missed_in(name, line, reason.into(), true);
    }

    fn missed_in(&mut self, name: &str, line: u32, reason: Cow<'static, str>, distinct: bool) {
        if !self.reserve_reason() {
            return;
        }
        let place = self.reason_place(name, line);
        if distinct || self.reason_limit.is_some() {
            self.into.missed_at(&place, reason);
        } else {
            self.into.missed(&place, reason);
        }
    }

    pub(super) fn reserve_reason(&mut self) -> bool {
        self.said += 1;
        if let Some((limit, count)) = &mut self.reason_limit {
            *count += 1;
            return *count <= *limit;
        }
        true
    }

    pub(super) fn reason_place(&self, name: &str, line: u32) -> String {
        let line = self.at(line);
        let name = shortened(name, MAX_SHOWN).replace([OPEN, OPEN_NAMED], "?");
        match &*name {
            "" if line == 0 => self.file.path.to_owned(),
            name if line == 0 => format!("{} ({name})", self.file.path),
            "" => format!("{}:{line}", self.file.path),
            name => format!("{}:{line} ({name})", self.file.path),
        }
    }

    /// What a setting asks for. Whatever it is, it was read after this.
    pub(super) fn setting(&mut self, setting: &Setting) {
        self.scoped_setting(setting, false);
    }

    pub(super) fn scoped_setting(&mut self, setting: &Setting, signature_excluded: bool) {
        self.interpret(setting, SettingMode::Known, signature_excluded);
    }

    pub(super) fn compatible_line(
        &mut self,
        path: SettingPath<'_>,
        original: &str,
        value: &str,
        line: u32,
        command: bool,
        literal: bool,
    ) {
        let (original, name) =
            original
                .rsplit_once('.')
                .map_or((original, original), |(prefix, leaf)| {
                    (
                        if prefix.bytes().all(|b| b.is_ascii_digit()) {
                            leaf
                        } else {
                            original
                        },
                        leaf,
                    )
                });
        let shown = super::super::name(original);
        let leaf = low(name);
        let signature_excluded = path.signature_excluded;
        let is_secret = is_secret(&leaf);
        // In a list of ciphers the others are told first.
        let is_listed = leaf.contains("cipher")
            && kept(value.trim()).is_none()
            && value.split(':').next().is_some_and(names_any);
        if !is_listed && self.password_hash(value, &shown, line) {
            return;
        }
        if is_secret {
            self.secret_choice(&shown, value, line);
            return;
        }
        let filled = if !literal && value.contains('$') {
            Cow::Owned(super::lines::variables(value))
        } else {
            Cow::Borrowed(value)
        };
        let said = self.said;
        self.interpret(
            &Setting {
                name: name_of_choice(name, &leaf),
                shown: &shown,
                value: &filled,
                line,
                tls: path.tls || command,
                named: path.named,
                kind: "",
                beside: &alone,
            },
            SettingMode::CompatibleLine,
            signature_excluded,
        );
        self.unknown_password(said, value, &shown, line);
    }

    /// Where nothing was told of a setting since `said`, it can still have what is
    /// kept of a password in a form that isn't known.
    pub(super) fn unknown_password(&mut self, said: usize, value: &str, shown: &str, line: u32) {
        if self.said == said && may_be_kept(value, false) {
            self.missed(shown, line, UNKNOWN);
        }
    }

    /// A password hash uses the same dollar signs as a variable, so this comes
    /// before those are looked for.
    pub(super) fn password_hash(&mut self, value: &str, shown: &str, line: u32) -> bool {
        let value = value.trim();
        if value.len() > MAX_VALUE {
            return false;
        }
        // Docker Compose takes two dollar signs for one.
        self.kept_password(value, shown, line)
            || value.contains("$$") && self.kept_password(&value.replace("$$", "$"), shown, line)
    }

    /// A file of an unknown program has no program-specific defaults, and its
    /// values do not become commands, addresses or paths to other files.
    pub(super) fn generic(&mut self, path: SettingPath<'_>, name: &str, value: &str, line: u32) {
        let leaf = low(name);
        let signature_excluded = path.signature_excluded || excluded_signature_group(name);
        // `skip_tls_verify` skips a check, and not a word in a list.
        if ignored(name, &leaf) && !checks::is_setting(&leaf) {
            if signature_excluded
                && value.len() <= MAX_VALUE
                && self.file.budget.spend(16 * value.len()).is_some()
            {
                let shown = path.shown(name);
                if super::signature_names::lookup_compact(value.trim(), &shown).is_some()
                    || super::signature_names::lookup(value.trim(), &shown).is_some()
                    || scheme_words(value)
                        .any(|word| super::signature_names::lookup(word, &shown).is_some())
                {
                    self.missed(&shown, line, UNKNOWN);
                }
            }
            return;
        }
        if is_secret(&leaf) {
            self.secret_choice(&path.shown(name), value, line);
            return;
        }
        let value = value.trim();
        if self.version_switch(path, name, &leaf, value, line) {
            return;
        }
        if is_name(&leaf) && leaf != "checksum" {
            // `tls_group`, and not where a file is.
            if is_crypto(name)
                && value.len() <= MAX_VALUE
                && !is_place(&leaf, value)
                && !self.go_curves(name, value, &path.shown(name), line)
            {
                self.unnamed(path, name, &leaf, value, line);
            }
            return;
        }
        let choice = matches!(
            leaf.as_str(),
            "hash" | "digest" | "signature" | "kem" | "checksum"
        );
        let purpose = choice
            || is_crypto(name)
            || chooses(name)
            || signature_list(name)
            || matches!(leaf.as_str(), "algorithms" | "schemes")
                && signature_list(&path.shown(name))
            || checks::is_setting(&leaf)
            || super::tls_groups::selector(&leaf, path.tls)
            || path.tls
                && matches!(
                    leaf.as_str(),
                    "minversion"
                        | "maxversion"
                        | "protocol"
                        | "protocols"
                        | "version"
                        | "versions"
                        | "enabled"
                )
            || path.named && CHOICES.contains(&leaf.as_str());
        let signature = super::signature_names::mentions(value, || path.shown(name));
        if !purpose
            && !signature
            && (!specific_name(value)
                || names::algorithms(value).is_none() && names::suite(value).is_none())
        {
            if !self.go_curves(name, value, &path.shown(name), line) {
                self.unnamed(path, name, &leaf, value, line);
            }
            return;
        }
        let shown = path.shown(name);
        self.interpret(
            &Setting {
                name: name_of_choice(name, &leaf),
                shown: &shown,
                value,
                line,
                tls: path.tls,
                named: path.named,
                kind: "",
                beside: &alone,
            },
            SettingMode::Generic,
            signature_excluded,
        );
    }

    /// `TLSv1.1 = 1` and `ssl.v3.enabled = true`, where the names above it say
    /// which version it is about.
    fn version_switch(
        &mut self,
        path: SettingPath<'_>,
        name: &str,
        leaf: &str,
        value: &str,
        line: u32,
    ) -> bool {
        let is_part = !leaf.is_empty() && leaf.bytes().all(|byte| byte.is_ascii_digit());
        if !path.tls || !is_part && !matches!(leaf, "enable" | "enabled" | "allow" | "allowed") {
            return false;
        }
        let names = path.parents.map(low).concat() + leaf;
        let Some(version) = version_in(&names).or_else(|| version_in(&format!("tls{names}")))
        else {
            return false;
        };
        let shown = path.shown(name);
        let is_on = value == "1" || switch(value) == Some(true);
        let is_off = value == "0" || switch(value) == Some(false);
        if is_on && !has_any(&names, REFUSES) {
            self.tls(&shown, line).versions.insert(version);
        } else if !is_off || has_any(&names, REFUSES) {
            self.missed(&shown, line, UNKNOWN);
        }
        true
    }

    /// A text under a name that says nothing. A list of algorithms counts as each
    /// of them would alone. What names one in any other way is told, unless it is
    /// a word that has other meanings too.
    fn unnamed(&mut self, path: SettingPath<'_>, name: &str, leaf: &str, value: &str, line: u32) {
        let work = value.len().saturating_mul(48);
        if value.len() > MAX_VALUE || self.file.budget.spend(work).is_none() {
            if names_any(value) {
                self.missed(name, line, TOO_MUCH);
            }
            return;
        }
        if is_hash(value) {
            return;
        }
        let parts = value.split(|c: char| c.is_whitespace() || ",:;".contains(c));
        let parts = parts.filter(|part| !part.is_empty());
        let is_known = |part: &str| {
            is_specific(part) && (names::algorithms(part).is_some() || names::suite(part).is_some())
        };
        if parts.clone().count() > 1 && parts.clone().all(is_known) {
            for part in parts {
                if self.file.budget.spend(64 + 4 * name.len()).is_none() {
                    return self.missed(name, line, TOO_MUCH);
                }
                self.generic(path, name, part, line);
            }
            return;
        }
        if is_place("", value) {
            return;
        }
        let is_command = matches!(leaf, "run" | "command");
        // As Java writes them: `RSA/ECB/OAEPWithSHA-256AndMGF1Padding`.
        let is_java = value.to_ascii_lowercase().ends_with("padding")
            && value.split('/').count() == 3
            && value.split('/').next().is_some_and(names_any);
        if names_one(value)
            || is_java
            || looks_like_algorithm_choice(leaf, value)
            || names_any(value) && (is_command || is_joined(value) || is_mixed(value))
        {
            let reason = if is_open(value) { CHOSEN } else { UNKNOWN };
            self.missed(name, line, reason);
        }
    }

    fn secret_choice(&mut self, shown: &str, value: &str, line: u32) {
        let value = value.trim();
        let algorithms = specific_name(value).then(|| names::algorithms(value));
        if let Some(algorithms) = algorithms.flatten() {
            self.set(&algorithms, shown, line);
        } else if may_be_kept(value, true) {
            self.missed(shown, line, UNKNOWN);
        }
    }

    fn interpret(&mut self, setting: &Setting, mode: SettingMode, signature_excluded: bool) {
        let generic = mode == SettingMode::Generic;
        let value = setting.value.trim();
        let value = if mode == SettingMode::Known {
            setting_value(value)
        } else {
            value
        };
        let low = low(setting.name);
        if matches!(value, "" | "null" | "~" | "{}" | "[]")
            || is_prose(&low)
            || value.len() <= MAX_VALUE && is_hash(value)
        {
            return;
        }
        let one = One {
            low: &low,
            path: &path(setting.shown),
            value,
            tls: setting.tls || has_any(&tls_part(&low), &["tls", "ssl", "httpsprotocols"]),
            is_any: mode != SettingMode::Known,
            of: setting,
        };
        let checks = checks::is_setting(&low);
        if value.len() > MAX_VALUE {
            if let Some(checks) = checks::by_presence(&low) {
                return self.checked(checks, setting.shown, setting.line, Evidence::Config);
            }
        } else if checks {
            if is_open(value) {
                return self.missed(setting.shown, setting.line, checks::MAYBE);
            }
            let checks = checks::setting(&low, value);
            if checks != Checks::Unseen {
                return self.checked(checks, setting.shown, setting.line, Evidence::Config);
            }
        }
        // Names are looked up in tables, which takes more than reading them.
        if !self.value_fits(value) {
            if generic
                || checks
                || one.is_crypto()
                || one.tls_list().is_some()
                || one.is_version()
                || one.is_ssl_mode()
                || value.len() <= MAX_VALUE
                    && (one.is_protocol() && protocol_choice(value).is_some() || one.is_tls_end())
                || chooses(setting.name)
                || signature_list(setting.name)
                || signature_list(setting.shown)
                || super::signature_names::mentions(value, || setting.shown.to_owned())
                || names_any(setting.name)
                || has_tls_address(value)
                || value
                    .split_whitespace()
                    .filter_map(java::option)
                    .any(|(name, value)| is_ssl_mode(name) || has_tls_address(value))
                || word_or_group(value.as_bytes()).is_some()
            {
                self.missed(setting.shown, setting.line, TOO_MUCH);
            }
            return;
        }
        // Azure writes "HTTP settings" as one word, and a vault that is there for
        // the encryption of disks does none itself.
        let is_http = low.contains("httpsettings") || low.contains("httpstatus");
        if is_http || low.starts_with("enabledfor") {
            return;
        }
        let value = if generic {
            Cow::Borrowed(value)
        } else {
            let value = self.options(setting, value);
            self.address(setting, &value);
            if java::setting(self, setting, one.path, &value) {
                return;
            }
            value
        };
        let value = &*value;
        // Names of protocols for HTTP, which come with TLS.
        if low.contains("alpn") {
            return;
        }
        // It signs its cookies, and a newer one encrypts them too.
        if setting.name == "@type" && value.ends_with("http.oauth2.v3.OAuth2") {
            return self.missed(setting.shown, setting.line, KEYED);
        }
        // Envoy says by the kind of a message what is in it.
        if setting.name == "@type" && ENVOY.iter().any(|end| value.ends_with(end)) {
            self.tls(setting.shown, setting.line);
            return;
        }
        let one = One { value, ..one };
        let signature_excluded = signature_excluded || excluded_signature_group(setting.name);
        // A compact name must fill the scalar, before options or words are split out.
        let compact =
            |shown| super::signature_names::lookup_compact(setting.value.trim(), shown).map(Ok);
        if signature_list(setting.name) || signature_list(setting.shown) {
            if let Some(found) = compact(setting.shown).or_else(|| compact(setting.name)) {
                return self.new_signature(
                    found,
                    setting.shown,
                    setting.line,
                    setting.value,
                    signature_excluded,
                );
            }
            return self.schemes(&one, signature_excluded);
        }
        if (one.is_cipher_list() || one.is_group_list() || one.is_version())
            && (self.by_own_name(&one) || self.by_name(&one))
        {
            return;
        }
        let leaf = setting.name.rsplit('.').next().unwrap_or(setting.name);
        if !is_name(&low) && (signature_excluded || !ignored(leaf, &self::low(leaf))) {
            let lookup = |word| super::signature_names::lookup(word, setting.shown);
            let found = compact(setting.shown).or_else(|| lookup(value));
            if !matches!(found, Some(Ok(_))) {
                let mut words = scheme_words(value).peekable();
                let first_is_newer = words.next().is_some_and(|word| lookup(word).is_some());
                if words.peek().is_some()
                    && (first_is_newer
                        || super::signature_names::in_signature_context(setting.shown)
                            && words.any(|word| lookup(word).is_some()))
                {
                    return self.schemes(&one, signature_excluded);
                }
            }
            if let Some(found) = found {
                let shown = super::super::name(setting.shown);
                return self.new_signature(found, &shown, setting.line, value, signature_excluded);
            }
        }
        if self.by_own_name(&one) || self.by_name(&one) {
            return;
        }
        if self.go_curves(setting.name, value, setting.shown, setting.line) {
            return;
        }
        // Any program that takes such a name means the algorithm.
        if let Some((suite, algorithms)) = names::suite(value) {
            self.set(&algorithms, setting.shown, setting.line);
            self.tls(setting.shown, setting.line).suites.insert(suite);
            return;
        }
        if !generic && self.kept_password(value, setting.shown, setting.line) {
            return;
        }
        if !is_name(&low) && word(value.as_bytes()).is_some() {
            if let Some(algorithms) = names::algorithms(value) {
                return self.keyed(&one, algorithms);
            }
        }
        if mode == SettingMode::CompatibleLine && looks_like_algorithm_choice(&low, value) {
            return self.missed(setting.shown, setting.line, reason(value));
        }
        if mode != SettingMode::CompatibleLine || !is_name(&low) || one.tls && is_certificate(&low)
        {
            self.rest(&one);
        }
    }

    fn kept_password(&mut self, value: &str, shown: &str, line: u32) -> bool {
        if value.starts_with("$y$") {
            self.missed(shown, line, UNKNOWN);
            return true;
        }
        // Also `name:$2y$...`, as Apache writes them.
        let (before, after) = value.split_once(':').unwrap_or_default();
        let (before, hash) = match kept(value) {
            Some(_) => ("", value),
            None => (before, after),
        };
        let Some((name, work)) = kept(hash) else {
            return false;
        };
        let cost = value.len().saturating_mul(48);
        if value.len() > MAX_VALUE || self.file.budget.spend(cost).is_none() {
            self.missed(shown, line, TOO_MUCH);
            return true;
        }
        // Neither who has the password nor what is kept of it names cryptography.
        let rest = hash.get(1..).and_then(|hash| hash.split_once(['$', '}']));
        let rest = rest.map_or("", |(_, rest)| rest);
        if names_any(before) || names_one(before) || names_one(rest) {
            self.missed(shown, line, UNKNOWN);
        }
        let algorithms = names::algorithms(name).unwrap_or_default();
        if work.is_empty() {
            self.set(&algorithms, shown, line);
            return true;
        }
        for algorithm in algorithms {
            let place = self.place(shown, line, Evidence::Config);
            self.into
                .found_with_work(algorithm, None, place, work.clone());
        }
        true
    }

    pub(super) fn value_fits(&self, value: &str) -> bool {
        value.len() <= MAX_VALUE
            && self
                .file
                .budget
                .spend(value.len().saturating_mul(16))
                .is_some()
    }

    /// Reads what options for Java set in a value, as in `JAVA_OPTS`, and gives
    /// the rest of it.
    fn options<'v>(&mut self, setting: &Setting, value: &'v str) -> Cow<'v, str> {
        if !value
            .split_whitespace()
            .any(|word| java::option(word).is_some())
        {
            return Cow::Borrowed(value);
        }
        let mut rest = Vec::new();
        for word in value.split_whitespace() {
            match java::option(word) {
                Some((name, value)) => java::property(self, name, value, setting.line),
                None => rest.push(word),
            }
        }
        Cow::Owned(rest.join(" "))
    }

    /// The address of a server, which can say that TLS is used and how:
    /// `postgres://db/shop?sslmode=require`, `rediss://cache`.
    fn address(&mut self, setting: &Setting, value: &str) {
        let Setting { shown, line, .. } = *setting;
        if !value.contains("://") {
            return;
        }
        let mut addresses = addresses(value);
        if addresses
            .by_ref()
            .take(MAX_ADDRESSES)
            .any(is_secure_address)
        {
            self.tls(shown, line);
        } else if addresses.any(is_secure_address) {
            self.missed(shown, line, TOO_MUCH);
        }
        for (index, name, value) in tls_parameters(value) {
            if index >= MAX_ADDRESSES {
                return self.missed(shown, line, TOO_MUCH);
            }
            self.setting(&Setting {
                name,
                value,
                tls: true,
                beside: &alone,
                ..*setting
            });
        }
    }

    /// What a setting turns on or off by its own name: `sslv3 = 1`, `allow_rc4 = yes`.
    fn by_own_name(&mut self, one: &One) -> bool {
        let Setting { shown, line, .. } = *one.of;
        let version = version_in(one.low);
        let on = match one.value {
            "0" | "1" if version.is_none() && is_amount(one.of.name) => None,
            "0" => Some(false),
            "1" => Some(true),
            value => switch(value),
        };
        match (has_any(one.low, REFUSES), on, version) {
            (false, Some(true), Some(version)) => {
                self.tls(shown, line).versions.insert(version);
                true
            }
            // It isn't refused, and whether it is used depends on the program.
            (true, Some(false), _)
                if one.is_any && (version.is_some() || names_one(one.of.name)) =>
            {
                self.missed(shown, line, UNKNOWN);
                true
            }
            _ => false,
        }
    }

    /// `false` when the name doesn't say what the value is.
    fn by_name(&mut self, one: &One) -> bool {
        let (low, value) = (one.low, one.value);
        let ends = |ends: &[&str]| ends.iter().any(|end| low.ends_with(end));
        // Whose key it is, and what may be done with one.
        let is_whose = low == "keytype" && matches!(value, "Account" | "Service")
            || low == "policytype" && matches!(value, "Predefined" | "Custom")
            || low == "certificatetype" && value == "ManagedCertificate"
            || low == "type" && matches!(value, "ServiceManaged" | "UserManaged")
            // The program that does what `encryptionOperation` says.
            || low == "type" && value.starts_with("AzureDiskEncryption")
            || ends(&["encryptionsets", "nonsslport"]);
        const MAY: &[&str] = &[
            "decrypt",
            "encrypt",
            "sign",
            "unwrapKey",
            "verify",
            "wrapKey",
        ];
        if is_whose || matches!(low, "keys" | "keyops") && MAY.contains(&value) {
            return true;
        }
        if low == "terminatetls" {
            if let Some(on) = switch(value) {
                return self.switched(one, on);
            }
        }
        if low == "sslstate" && matches!(value, "SniEnabled" | "IpBasedEnabled") {
            self.tls(one.of.shown, one.of.line);
            return true;
        }
        if ends(&["dhgroup", "pfsgroup"]) || low.starts_with("ipsec") || low.starts_with("ike") {
            // What a VPN takes, as Azure and Windows write it.
            if let Some(algorithms) = vpn(value) {
                self.set(&algorithms, one.of.shown, one.of.line);
                return true;
            }
            if ends(&["group"]) && !matches!(&*value.to_ascii_lowercase(), "none" | "default") {
                self.missed(one.of.shown, one.of.line, reason(value));
                return true;
            }
        }
        if let Some(list) = one.tls_list() {
            match list {
                TlsList::Ciphers => self.ciphers(one),
                TlsList::Groups => self.groups(one),
                TlsList::Policy => self.policy(one),
            }
        } else if one.is_version() {
            return self.versions(one);
        } else if let Some(version) = one.named_tls_literal() {
            self.tls(one.of.shown, one.of.line).versions.insert(version);
        } else if one.is_protocol() {
            return self.protocol(one);
        } else if one.is_tls_end() {
            self.tls(one.of.shown, one.of.line);
        } else if matches!(low, "defaultbits" | "rsabits" | "rsakeysize") {
            self.key_size(one);
        } else if ends(&["curve", "ellipticcurve", "curvename"]) {
            // The setting beside it that says what the curve is for has it too.
            if (one.of.beside)(KEY_KINDS).is_none_or(is_open) {
                self.curve(one);
            }
        } else if ends(ALGORITHM) || matches!(low, "alg" | "enc" | "algo" | "hash" | "digest") {
            return self.algorithm(one);
        } else if low.contains("encrypt") || low.contains("sseenabled") {
            return self.encryption(one);
        } else {
            return match switch(value) {
                Some(on) => self.switched(one, on),
                None if value == "1" && is_switch(low) => self.switched(one, true),
                None => false,
            };
        }
        true
    }

    fn ciphers(&mut self, one: &One) {
        let Setting { shown, line, .. } = *one.of;
        // Whether the server's order counts.
        if switch(one.value).is_some() {
            return;
        }
        // One cipher, and not a list for TLS.
        if !one.low.ends_with('s') && names::suite(one.value).is_none() {
            if let Some(algorithms) = names::algorithms(one.value) {
                return self.set(&algorithms, shown, line);
            }
        }
        match CipherList::of(one.value) {
            list if list.is_known => self.cipher_list(&list, shown, line, Evidence::Config),
            _ => {
                // Of another protocol: `aes128-ctr`, `AES-256-GCM:AES-128-GCM`.
                let words = one
                    .value
                    .split([':', ',', ' '])
                    .filter(|word| !word.is_empty());
                for word in words {
                    match names::ssh_any(word) {
                        Some(algorithms) => self.set(&algorithms, shown, line),
                        None => self.missed(shown, line, reason(word)),
                    }
                }
            }
        }
    }

    pub(super) fn cipher_list(
        &mut self,
        list: &CipherList,
        shown: &str,
        line: u32,
        evidence: Evidence,
    ) {
        self.cipher_inventory(list, shown, line, evidence)
            .suites
            .extend(list.on.iter().filter_map(|(suite, _)| *suite));
    }

    pub(super) fn cipher_inventory(
        &mut self,
        list: &CipherList,
        shown: &str,
        line: u32,
        evidence: Evidence,
    ) -> &mut Finding {
        for (_, algorithms) in &list.on {
            for algorithm in algorithms {
                self.found(*algorithm, None, shown, line, evidence);
            }
        }
        for &reason in &list.missed {
            self.missed(shown, line, reason);
        }
        self.found(tls(), None, shown, line, evidence)
    }

    fn groups(&mut self, one: &One) {
        self.groups_of(one.value, one.of.shown, one.of.line);
    }

    pub(super) fn groups_of(&mut self, value: &str, shown: &str, line: u32) {
        super::tls_groups::offers(self, value, shown, line, false);
    }

    /// `RSA+SHA256:ed25519:ecdsa_secp256r1_sha256`
    fn schemes(&mut self, one: &One, signature_excluded: bool) {
        let Setting {
            name, shown, line, ..
        } = *one.of;
        let lookup = |word| super::signature_names::lookup(word, shown);
        for word in scheme_words(one.value) {
            let found = lookup(word).or_else(|| {
                (name != shown)
                    .then(|| super::signature_names::lookup(word, name))
                    .flatten()
            });
            if let Some(found) = found {
                self.new_signature(found, shown, line, word, signature_excluded);
                continue;
            }
            match names::ssh(word).or_else(|| names::algorithms(word)) {
                Some(algorithms) => self.set(&algorithms, shown, line),
                None => self.missed(shown, line, reason(word)),
            }
        }
    }

    fn new_signature(
        &mut self,
        found: Result<Algorithm, ()>,
        shown: &str,
        line: u32,
        word: &str,
        excluded: bool,
    ) {
        match found {
            Ok(algorithm) if !excluded => self.set(&[algorithm], shown, line),
            Ok(_) => self.missed(shown, line, UNKNOWN),
            Err(()) => self.missed(shown, line, reason(word)),
        }
    }

    fn policy(&mut self, one: &One) {
        let Setting { shown, line, .. } = *one.of;
        if is_place(one.low, one.value) {
            return;
        }
        if is_open(one.value) {
            return self.missed(shown, line, CHOSEN);
        }
        super::cloud::report(self, one.of, one.value, one.low);
    }

    fn versions(&mut self, one: &One) -> bool {
        let Setting { shown, line, .. } = *one.of;
        let minimum = match one.low {
            "minprotocol"
            | "minprotocolversion"
            | "minimumprotocolversion"
            | "tlsminversion"
            | "sslminversion" => Some(true),
            "maxprotocol"
            | "maxprotocolversion"
            | "maximumprotocolversion"
            | "tlsmaxversion"
            | "sslmaxversion" => Some(false),
            _ => None,
        };
        // `TLS 1.2` is one, too.
        if let Some(version) = names::version(one.value, true) {
            let facts = minimum.map_or(TlsVersions::Unseen, |min| TlsVersions::bound(version, min));
            self.tls_versions(shown, line, facts)
                .versions
                .insert(version);
            return true;
        }
        if minimum.is_some() {
            self.tls_versions(shown, line, TlsVersions::Open(0));
            self.missed(shown, line, reason(one.value));
            return true;
        }
        let mut is_left = false;
        let mut on = Vec::new();
        for word in one.value.split([',', ' ', '|', ':', ';']) {
            let word = word.trim_matches(['"', '\'', '[', ']']);
            // Apache and OpenSSL take some away again.
            if let Some(gone) = word.strip_prefix(['-', '!']) {
                let gone = names::version(gone, true);
                on.retain(|on| Some(*on) != gone);
                continue;
            }
            if word.is_empty() {
                continue;
            }
            let word = word.trim_start_matches('+');
            if let Some(version) = names::version(word, true) {
                on.push(version);
            } else if matches!(
                &*word.to_ascii_lowercase(),
                "all" | "any" | "auto" | "default" | "tls" | "ssl" | "sslv23" | "tls_auto"
            ) {
                is_left = true;
            } else if one.low.ends_with("protocol") && !is_open(word) {
                if !on.is_empty() {
                    self.tls(shown, line).versions.extend(on);
                }
                return self.protocol(one);
            } else {
                self.missed(shown, line, reason(word));
            }
        }
        if is_left || !on.is_empty() {
            self.tls(shown, line).versions.extend(on);
        }
        if is_left {
            self.missed(shown, line, LEFT);
        }
        true
    }

    fn protocol(&mut self, one: &One) -> bool {
        let Setting { shown, line, .. } = *one.of;
        match protocol_choice(one.value) {
            Some(ProtocolChoice::Version(version)) => {
                self.tls(shown, line).versions.insert(version);
            }
            Some(ProtocolChoice::Tls) => {
                self.tls(shown, line);
            }
            Some(ProtocolChoice::Offered) => self.missed(shown, line, OFFERED),
            None => return false,
        }
        true
    }

    fn key_size(&mut self, one: &One) {
        let Setting { shown, line, .. } = *one.of;
        // What is beside it says that the key is one for RSA, and has the size.
        if (one.of.beside)(KEY_KINDS).is_some_and(|kind| !is_open(kind)) {
            return;
        }
        match one.value.parse().ok().and_then(size) {
            Some(bits) => {
                let rsa = names::algorithms("RSA").unwrap_or_default();
                let sized: Algorithms = rsa.iter().map(|rsa| rsa.with(Some(bits))).collect();
                self.set(&sized, shown, line);
            }
            None => self.missed(shown, line, reason(one.value)),
        }
    }

    fn curve(&mut self, one: &One) {
        let Setting { shown, line, .. } = *one.of;
        match names::algorithms(one.value) {
            Some(algorithms) => self.set(&algorithms, shown, line),
            None if is_open(one.value) || one.is_crypto() => {
                self.missed(shown, line, reason(one.value));
            }
            None => {}
        }
    }

    fn algorithm(&mut self, one: &One) -> bool {
        let Setting { shown, line, .. } = *one.of;
        if let Some(cloud) = cloud(one.value) {
            self.set(&cloud, shown, line);
            return true;
        }
        // `RSA-HSM` is a key that stays in the device.
        let name = one.value.strip_suffix("-HSM").unwrap_or(one.value);
        if let Some(algorithms) = names::algorithms(name) {
            self.keyed(one, algorithms);
            return true;
        }
        if is_open(one.value) {
            // This is more often a hash itself than the name of one.
            let is_hash = matches!(one.low, "hash" | "digest") && !one.of.named;
            if !is_hash || one.value.contains(OPEN_NAMED) {
                self.missed(shown, line, CHOSEN);
            }
            return true;
        }
        let words = one.value.split([',', ';', '|', ' ']);
        let words: Vec<_> = words.filter(|word| !word.is_empty()).collect();
        let known: Vec<_> = words.iter().map(|word| names::algorithms(word)).collect();
        if known.iter().all(Option::is_none) {
            return false;
        }
        for (word, algorithms) in words.iter().zip(known) {
            match algorithms {
                Some(algorithms) => self.set(&algorithms, shown, line),
                None => self.missed(shown, line, reason(word)),
            }
        }
        true
    }

    /// A key's size or curve is often a setting of its own beside its kind.
    fn keyed(&mut self, one: &One, mut algorithms: Algorithms) {
        let Setting { shown, line, .. } = *one.of;
        if let [algorithm] = &mut algorithms[..] {
            if algorithm.parameter.is_none() {
                let (is_curve, names) = match algorithm.name {
                    "RSA" | "DSA" => (false, SIZES),
                    "EC" | "ECDSA" | "ECDH" => (true, CURVES),
                    "AES" => (false, SIZES),
                    _ => (false, &[][..]),
                };
                let beside = (one.of.beside)(names).map(|value| value.trim_matches(['"', '\'']));
                if let Some(value) = beside.filter(|value| !matches!(*value, "" | "null")) {
                    let parameter = match value {
                        "256" | "384" | "521" if is_curve => curve(&format!("p{value}")),
                        _ if is_curve => names::algorithms(value).and_then(|of| of[0].parameter),
                        _ => value.parse().ok().and_then(size),
                    };
                    if parameter.is_none() {
                        self.missed(shown, line, reason(value));
                    }
                    *algorithm = algorithm.with(parameter);
                }
            }
        }
        self.set(&algorithms, shown, line);
    }

    fn encryption(&mut self, one: &One) -> bool {
        let Setting { shown, line, .. } = *one.of;
        if let Some(cloud) = cloud(one.value).or_else(|| names::algorithms(one.value)) {
            self.set(&cloud, shown, line);
            return true;
        }
        let low = one.value.to_ascii_lowercase();
        if low == "disableencryption" {
            return true;
        }
        if low.starts_with("enableencryption") || low.starts_with("encryptionatrest") {
            self.missed(shown, line, ENCRYPTS);
            return true;
        }
        if one.value.contains(';') && self.algorithm(one) {
            return true;
        }
        let is_code = |ends: &[&str]| ends.iter().any(|end| one.low.ends_with(end));
        match switch(one.value) {
            Some(false) => {}
            Some(true) if one.of.tls || one.low.contains("transit") => {
                self.tls(shown, line);
            }
            // It says that a file is behind a password, or asks for a check.
            Some(true) if is_aes(one.of.kind) => {
                let aes = names::algorithms("AES-256").unwrap_or_default();
                self.set(&aes, shown, line);
            }
            Some(true) => self.missed(shown, line, ENCRYPTS),
            None if is_code(&["key", "keyid", "keyarn", "keyname", "password", "secret"]) => {}
            None if is_open(one.value) && is_code(&["encrypted", "encryption", "enabled"]) => {
                self.missed(shown, line, CHOSEN);
            }
            None => return false,
        }
        true
    }

    fn switched(&mut self, one: &One, on: bool) -> bool {
        let Setting { shown, line, .. } = *one.of;
        if !on {
            return true;
        }
        let refuses = has_any(one.low, &["disable", "skip", "without", "notls", "nossl"]);
        // In a group for TLS most say how, and only these that it is there.
        let says = [
            "enabled", "enable", "on", "enforce", "enforced", "force", "require", "required",
        ];
        let is_own = has_any(&tls_part(one.low), &["tls", "ssl", "https"]);
        if is_own || one.of.tls && says.contains(&one.low) {
            if !refuses || one.of.tls {
                self.tls(shown, line);
            }
            return true;
        }
        // Something about encryption is on.
        if one.low == "enabled" && has_any(&low(shown), &["encrypt"]) {
            return self.encryption(one);
        }
        false
    }

    fn rest(&mut self, one: &One) {
        let Setting { shown, line, .. } = *one.of;
        let (low, value) = (one.low, one.value);
        if is_name(low) {
            // A name is one, unless it is also that of an algorithm.
            let known = word(value.as_bytes()).is_some() && names::algorithms(value).is_some();
            if known {
                self.missed(shown, line, UNKNOWN);
            } else if one.tls && is_certificate(low) {
                self.tls(shown, line);
            }
            return;
        }
        if is_number(value) {
            let is_told = match one.is_any {
                true => {
                    value.contains(|c: char| !"0.".contains(c))
                        && is_plain_number(value)
                        && !(value.contains('.') && is_dependency(shown))
                }
                false => value == "1" && is_switch(low),
            };
            if is_told && one.is_crypto() && !is_amount(one.of.name) {
                self.missed(shown, line, UNKNOWN);
            }
            return;
        }
        if is_open(value) {
            let is_switch = low == "enabled" && shown.to_ascii_lowercase().contains("encrypt");
            if is_switch || one.is_crypto() || value.contains(OPEN_NAMED) {
                self.missed(shown, line, CHOSEN);
            }
            return;
        }
        let is_named = is_crypto(value) && !is_place(low, value) && !is_label(value);
        if is_named || one.is_crypto() && !is_place(low, value) {
            self.missed(shown, line, UNKNOWN);
        }
    }
}

pub(super) fn signature_list(name: &str) -> bool {
    let mut parts = name.rsplit(['.', '/', ':']);
    let leaf = parts.next().unwrap_or(name);
    let leaf = leaf.split_once('[').map_or(leaf, |(name, _)| name);
    let has_suffix = |name| {
        let normalized = low(name);
        normalized.ends_with("signaturealgorithms") || normalized.ends_with("sigalgs")
    };
    if has_suffix(name) || leaf != name && has_suffix(leaf) {
        return true;
    }
    let (before, last) =
        super::signature_names::words(leaf).fold(("", ""), |(_, last), next| (last, next));
    last.eq_ignore_ascii_case("signatureschemes")
        || (before.eq_ignore_ascii_case("signature")
            || before.is_empty()
                && parts
                    .next()
                    .is_some_and(|part| part.eq_ignore_ascii_case("signature")))
            && ["algorithms", "schemes"]
                .iter()
                .any(|known| last.eq_ignore_ascii_case(known))
}

fn scheme_words(value: &str) -> impl Iterator<Item = &str> {
    value
        .split(|c: char| c.is_ascii_whitespace() || matches!(c, ':' | ',' | ';' | '|'))
        .map(|word| word.trim_start_matches('?'))
        .filter(|word| !word.is_empty())
}

struct One<'a, 's> {
    /// The setting's name in small letters and digits alone.
    low: &'a str,
    path: &'a str,
    value: &'a str,
    tls: bool,
    /// The program that reads it isn't known.
    is_any: bool,
    of: &'a Setting<'s>,
}

enum TlsList {
    Ciphers,
    Groups,
    Policy,
}

impl One<'_, '_> {
    fn is_cipher_list(&self) -> bool {
        [
            "ciphers",
            "ciphersuites",
            "ciphersuite",
            "cipherstring",
            "cipherlist",
        ]
        .iter()
        .any(|end| self.low.ends_with(end))
            || matches!(
                self.low,
                "cipher" | "sslcipher" | "tlscipher" | "ssltls13ciphers"
            )
    }

    fn is_group_list(&self) -> bool {
        super::tls_groups::selector(self.low, self.tls) || self.path.ends_with("tlsnamedgroups")
    }

    /// In a group about cryptography, only what chooses something is about it too.
    fn is_crypto(&self) -> bool {
        self.of.named && CHOICES.iter().any(|end| self.low.ends_with(end))
            || is_crypto(self.of.name)
    }

    fn tls_list(&self) -> Option<TlsList> {
        let low = self.low;
        let ends = |ends: &[&str]| ends.iter().any(|end| low.ends_with(end));
        Some(if self.is_cipher_list() {
            TlsList::Ciphers
        } else if self.is_group_list() {
            TlsList::Groups
        } else if ends(&[
            "sslpolicy",
            "tlspolicy",
            "sslnegotiationpolicy",
            "securitypolicy",
        ]) || self.tls && low == "policyname"
            || low == "profile"
                && matches!(
                    self.of.kind,
                    "google_compute_ssl_policy" | "google_compute_region_ssl_policy"
                )
            || low == "minimumprotocolversion"
                && (self.value.contains('_') && self.value.starts_with("TLSv")
                    || self.of.kind.contains("CloudFront")
                    || self.of.kind == "aws_cloudfront_distribution")
            || low == "predefinedtlspolicyname"
            || low == "ciphersuitesettype"
                && self
                    .of
                    .kind
                    .eq_ignore_ascii_case("Microsoft.Cdn/profiles/customDomains")
                && self.of.shown == "properties.tlsSettings.cipherSuiteSetType"
        {
            TlsList::Policy
        } else {
            return None;
        })
    }

    fn is_ssl_mode(&self) -> bool {
        is_ssl_mode(self.low)
    }

    fn is_protocol(&self) -> bool {
        self.low.ends_with("protocol") || self.low == "scheme" || self.is_ssl_mode()
    }

    /// It says how a connection with TLS ends here, so there is one.
    fn is_tls_end(&self) -> bool {
        match self.low {
            "mode" => self.of.tls && has_any(&self.value.to_ascii_lowercase(), MODES),
            "termination" => {
                self.of.tls
                    && ["edge", "reencrypt", "passthrough"]
                        .iter()
                        .any(|mode| self.value.eq_ignore_ascii_case(mode))
            }
            "clientauthtype" => self.tls,
            _ => false,
        }
    }

    fn named_tls_literal(&self) -> Option<&'static str> {
        // Use the original scalar, before Java options are taken out of it.
        let value = self.of.value.trim();
        if value.len() > "VersionTLS13".len()
            || !self.low.ends_with("tls")
            || !super::signature_names::words(self.of.name)
                .last()
                .is_some_and(|word| word.eq_ignore_ascii_case("tls"))
        {
            return None;
        }
        let version = match value.to_ascii_lowercase().as_str() {
            "tlsv1" | "tlsv1.0" | "tls 1.0" | "tls1.0" | "versiontls10" | "tls_1_0" | "tlsv1_0" => {
                "1.0"
            }
            "tlsv1.1" | "tls 1.1" | "tls1.1" | "versiontls11" | "tls_1_1" | "tlsv1_1" => "1.1",
            "tlsv1.2" | "tls 1.2" | "tls1.2" | "versiontls12" | "tls_1_2" | "tlsv1_2" => "1.2",
            "tlsv1.3" | "tls 1.3" | "tls1.3" | "versiontls13" | "tls_1_3" | "tlsv1_3" => "1.3",
            _ => return None,
        };
        let refuses = has_any(self.low, REFUSES)
            || has_any(self.path, REFUSES)
            || ignored(self.of.name, self.low)
            || super::signature_names::words(self.of.shown).any(|word| {
                ["not", "disallow", "disallowed", "banned"]
                    .iter()
                    .any(|negative| word.eq_ignore_ascii_case(negative))
            });
        (!refuses).then_some(version)
    }

    fn is_version(&self) -> bool {
        let ends = [
            "protocols",
            "protocol",
            "version",
            "versions",
            "tls",
            "min",
            "max",
        ];
        let limits = has_any(self.low, &["min", "max"]);
        let exact = [
            "minimumprotocolversion",
            "minprotocolversion",
            "maxprotocolversion",
            "minprotocol",
            "maxprotocol",
        ];
        exact.contains(&self.low)
            || self.tls
                && (limits || !self.low.ends_with("tls"))
                && ends.iter().any(|end| self.low.ends_with(end))
    }
}

enum ProtocolChoice {
    Version(&'static str),
    Tls,
    Offered,
}

fn protocol_choice(value: &str) -> Option<ProtocolChoice> {
    if let Some(version) = names::version(value, false) {
        return Some(ProtocolChoice::Version(version));
    }
    let value = value.to_ascii_uppercase();
    Some(match &*value {
        "HTTPS" | "TLS" | "SSL" | "SASL_SSL" | "GRPCS" | "WSS" | "MTLS" | "FTPS" | "LDAPS"
        | "TLS_PASSTHROUGH" | "REQUIRE" | "REQUIRED" | "VERIFY-CA" | "VERIFY-FULL"
        | "VERIFY_CA" | "VERIFY_IDENTITY" => ProtocolChoice::Tls,
        "PREFER" | "ALLOW" | "PREFERRED" => ProtocolChoice::Offered,
        _ if value.contains("REDIRECT-TO-HTTPS") || value.contains("HTTPS-ONLY") => {
            ProtocolChoice::Tls
        }
        _ => return None,
    })
}

/// More than all suites that there are.
const MAX_WORDS: usize = 500;

/// OpenSSL's language for lists of ciphers, as far as it can be told without
/// the version of OpenSSL that reads it.
pub(super) struct CipherList {
    pub on: Vec<(Option<&'static str>, Algorithms)>,
    pub missed: Vec<&'static str>,
    /// At least one word was of this language.
    pub is_known: bool,
}

impl CipherList {
    pub(super) fn of(text: &str) -> Self {
        let mut list = Self {
            on: Vec::new(),
            missed: Vec::new(),
            is_known: false,
        };
        let mut banned = Vec::new();
        for (count, word) in text.split([':', ',', ' ', '\n', '\t', '|']).enumerate() {
            if count > MAX_WORDS {
                list.missed.push(TOO_MUCH);
                break;
            }
            let word = word.trim_matches(['"', '\'', '[', ']']);
            // How strong all of it has to be is a limit, and not a part.
            let word = match word.split_once('@') {
                Some((word, rule)) if rule == "STRENGTH" || rule.starts_with("SECLEVEL=") => {
                    list.is_known = true;
                    word
                }
                _ => word,
            };
            if word.is_empty() {
                continue;
            }
            // These only change the order.
            if word.starts_with('+') {
                list.is_known = true;
                continue;
            }
            if let Some(gone) = word.strip_prefix(['!', '-']) {
                list.is_known = true;
                match part(gone) {
                    Some(gone) if word.starts_with('!') => banned.push(gone),
                    Some(gone) => list.on.retain(|on| !is_gone(on, &gone)),
                    None => list.missed.push(reason(gone)),
                }
                continue;
            }
            match part(word) {
                Some(part) => {
                    list.is_known = true;
                    if part.is_group {
                        list.missed.push(LEFT);
                    }
                    if part.suite.is_some() || !part.algorithms.is_empty() {
                        list.on.push((part.suite, part.algorithms));
                    }
                }
                None => list.missed.push(reason(word)),
            }
        }
        list.on
            .retain(|on| !banned.iter().any(|gone| is_gone(on, gone)));
        list.missed.sort_unstable();
        list.missed.dedup();
        list
    }
}

struct Part {
    suite: Option<&'static str>,
    algorithms: Algorithms,
    /// What else goes with it depends on the program.
    is_group: bool,
}

/// A suite, or some words with `+` between.
fn part(text: &str) -> Option<Part> {
    if let Some((suite, algorithms)) = names::suite(text) {
        return Some(Part {
            suite: Some(suite),
            algorithms,
            is_group: false,
        });
    }
    let mut part = Part {
        suite: None,
        algorithms: Vec::new(),
        is_group: false,
    };
    for word in text.split('+') {
        match names::cipher_word(word)? {
            Word::Some(algorithms) => {
                part.is_group = true;
                part.algorithms.extend(algorithms);
            }
            Word::Group => part.is_group = true,
            Word::Nothing => {}
        }
    }
    Some(part)
}

/// Whether a list still has this after something was taken out of it.
fn is_gone(on: &(Option<&'static str>, Algorithms), gone: &Part) -> bool {
    if gone.suite.is_some() {
        return gone.suite == on.0;
    }
    // `HIGH` takes away what only the program knows, which is reported anyway.
    let is_in = |gone: &Algorithm| {
        on.1.iter().any(|on| {
            let same = gone.name == on.name || gone.name == "AES" && on.family == Some("AES");
            let same = same || gone.name == "HMAC-SHA-1" && on.name == "SHA-1";
            same && (gone.parameter.is_none() || gone.parameter == on.parameter)
        })
    };
    // All words with `+` between have to fit.
    !gone.algorithms.is_empty() && gone.algorithms.iter().all(is_in)
}

fn reason(value: &str) -> &'static str {
    match is_open(value) {
        true => CHOSEN,
        false => UNKNOWN,
    }
}

/// What Amazon's services call their own ways to encrypt. Its documentation says
/// that they all are AES with 256 bits in Galois mode.
fn vpn(value: &str) -> Option<Algorithms> {
    let low = value.to_ascii_lowercase();
    let with = |name: &str, more: Option<&'static str>| -> Option<Algorithms> {
        let found = names::algorithms(name)?;
        Some(found.iter().map(|one| one.with(more)).collect())
    };
    let name = match &*low {
        "gcmaes128" => "AES-128-GCM",
        "gcmaes192" => "AES-192-GCM",
        "gcmaes256" => "AES-256-GCM",
        "ecp256" | "dhgroup19" => return with("ECDH", curve("P-256")),
        "ecp384" | "dhgroup20" => return with("ECDH", curve("P-384")),
        group => {
            // By its number, or by its size.
            let number = group
                .strip_prefix("dhgroup")
                .or(group.strip_prefix("pfs"))?;
            let bits = match number {
                "1" => "768",
                "2" => "1024",
                "14" | "24" | "2048" => "2048",
                "15" => "3072",
                "16" => "4096",
                _ => return None,
            };
            return with("DH", bits.parse().ok().and_then(size));
        }
    };
    names::algorithms(name)
}

fn is_aes(kind: &str) -> bool {
    let same = super::tree::pulumi::terraform(kind);
    ENCRYPTED_WITH_AES.contains(&same.as_deref().unwrap_or(kind))
}

fn cloud(value: &str) -> Option<Algorithms> {
    let name = match value {
        "aws:kms" | "aws:kms:dsse" => "AES-256-GCM",
        // Azure writes SHA-2 so.
        "SHA2256" => "SHA-256",
        "SHA2384" => "SHA-384",
        "SHA2512" => "SHA-512",
        _ => return None,
    };
    names::algorithms(name)
}

/// Where Amazon's documentation says that turning on encryption means AES-256.
const ENCRYPTED_WITH_AES: &[&str] = &[
    "aws_ami",
    "aws_db_instance",
    "aws_docdb_cluster",
    "aws_ebs_encryption_by_default",
    "aws_ebs_snapshot_copy",
    "aws_ebs_volume",
    "aws_efs_file_system",
    "aws_instance",
    "aws_launch_configuration",
    "aws_launch_template",
    "aws_rds_cluster",
    "aws_redshift_cluster",
    "AWS::AutoScaling::LaunchConfiguration",
    "AWS::DocDB::DBCluster",
    "AWS::EC2::Instance",
    "AWS::EC2::LaunchTemplate",
    "AWS::EC2::Volume",
    "AWS::EFS::FileSystem",
    "AWS::RDS::DBCluster",
    "AWS::RDS::DBInstance",
    "AWS::Redshift::Cluster",
];

/// How many addresses, or parts of one, are looked at.
const MAX_ADDRESSES: usize = 100;
/// How addresses begin that are for TLS alone. That of a page says nothing of who
/// goes there, so it isn't one of these.
const SECURE: &[&str] = &[
    "amqps", "imaps", "ldaps", "mqtts", "pop3s", "rediss", "sasl_ssl", "smtps", "ssl", "tls",
];

fn has_tls_address(value: &str) -> bool {
    value.contains("://")
        && (addresses(value).any(is_secure_address) || tls_parameters(value).next().is_some())
}

fn addresses(value: &str) -> impl Iterator<Item = &str> {
    value
        .trim_start()
        .strip_prefix("failover:(")
        .unwrap_or(value)
        .split(',')
}

fn is_secure_address(value: &str) -> bool {
    let value = value.trim_start().as_bytes();
    SECURE.iter().any(|scheme| {
        value
            .split_at_checked(scheme.len())
            .is_some_and(|(prefix, rest)| {
                prefix.eq_ignore_ascii_case(scheme.as_bytes()) && rest.starts_with(b"://")
            })
    })
}

/// What addresses of databases say of TLS.
const PARAMETERS: &[&str] = &[
    "enabledtlsprotocols",
    "encrypt",
    "requiressl",
    "ssl",
    "sslenabled",
    "sslmode",
    "tls",
    "tlsciphersuites",
    "tlsversions",
    "usessl",
];

fn tls_parameters(value: &str) -> impl Iterator<Item = (usize, &str, &str)> {
    let value = if value.starts_with("http") { "" } else { value };
    value
        .split(['?', '&', ';'])
        .skip(1)
        .enumerate()
        .filter_map(|(index, part)| {
            let (name, value) = part.split_once('=')?;
            if name.len() > MAX_VALUE {
                return None;
            }
            let low = low(name);
            (checks::is_setting(&low) || PARAMETERS.contains(&&*low))
                .then_some((index, name, value))
        })
}

const ALGORITHM: &[&str] = &[
    "algorithm",
    "algorithms",
    "keytype",
    "kty",
    "keyspec",
    "masterkeyspec",
    "defaultmd",
    "signerdigest",
    "digests",
    "certidalg",
    "hashtype",
    "hashfunction",
    "hashalgo",
    "jwtalg",
    "signingalg",
    "signingmethod",
    "signedresponsealg",
    "digesttype",
    "saslmechanism",
    "saslmechanisms",
    "passwordencryption",
    "passwordhash",
    "cipheralgo",
    "encryptiontype",
    "sigalg",
    "keyalg",
    "encryptionmode",
];
/// Who ends a TLS connection, in gateways.
const MODES: &[&str] = &["simple", "mutual", "terminate", "passthrough", "strict"];
/// Whether an algorithm, a list of them or a version is what a setting has.
pub(super) fn chooses(name: &str) -> bool {
    let low = low(name);
    let ends = [
        "ciphers",
        "cipher",
        "ciphersuites",
        "sslpolicy",
        "protocolversion",
        "curve",
    ];
    ALGORITHM.iter().chain(&ends).any(|end| low.ends_with(end))
}

/// What a setting is called that chooses something for the group it is in.
const CHOICES: &[&str] = &[
    "algorithm",
    "algorithms",
    "alg",
    "algo",
    "bits",
    "cipher",
    "hash",
    "kind",
    "level",
    "method",
    "mode",
    "policy",
    "protocol",
    "provider",
    "scheme",
    "size",
    "standard",
    "strength",
    "type",
    "value",
    "values",
];
const ENVOY: &[&str] = &[
    ".DownstreamTlsContext",
    ".UpstreamTlsContext",
    ".QuicDownstreamTransport",
    ".QuicUpstreamTransport",
];
const KEY_KINDS: &[&str] = &["algorithm", "keyalgorithm", "keytype", "type", "kty"];
const SIZES: &[&str] = &[
    "rsabits",
    "size",
    "keysize",
    "bits",
    "keybits",
    "keylength",
    "rsakeysize",
    "defaultbits",
];
const CURVES: &[&str] = &[
    "ecdsacurve",
    "curve",
    "ellipticcurve",
    "curvename",
    "crv",
    "size",
    "keysize",
    "bits",
];
/// All of these, and the two that make a setting together.
pub(super) const BESIDE: [&[&str]; 4] = [KEY_KINDS, SIZES, CURVES, &["name", "key"]];

/// The last part of a name in small letters and digits: annotations have the
/// name of who reads them before a slash.
pub(super) fn low(name: &str) -> String {
    let last = name.rsplit('/').next().unwrap_or(name);
    let last = last.chars().filter(char::is_ascii_alphanumeric);
    last.collect::<String>().to_ascii_lowercase()
}

/// Check the normalized suffix without copying a potentially long name.
fn is_ssl_mode(name: &str) -> bool {
    let mut suffix = name
        .bytes()
        .rev()
        .take_while(|&byte| byte != b'/')
        .filter(u8::is_ascii_alphanumeric);
    b"sslmode".iter().rev().all(|wanted| {
        suffix
            .next()
            .is_some_and(|byte| byte.eq_ignore_ascii_case(wanted))
    })
}

/// A name with those it is in, in the same way.
fn path(name: &str) -> String {
    let all = name.chars().filter(char::is_ascii_alphanumeric);
    all.collect::<String>().to_ascii_lowercase()
}

/// A name without words that only have `ssl` in them where two words meet, as in
/// `accesslog` and `ClassLoader`.
fn tls_part(low: &str) -> Cow<'_, str> {
    const OTHERS: &[&str] = &[
        "accessl",
        "addressl",
        "businessl",
        "classl",
        "compressl",
        "lossl",
        "passl",
        "processl",
    ];
    let mut rest = Cow::Borrowed(low);
    for other in OTHERS {
        // What comes after `accesslog` can still be `ssl`.
        if rest.contains(other) {
            rest = Cow::Owned(rest.replace(other, "-"));
        }
    }
    rest
}

fn has_any(text: &str, parts: &[&str]) -> bool {
    parts.iter().any(|part| text.contains(part))
}

/// On or off, in the many ways to say it.
pub(super) fn switch(value: &str) -> Option<bool> {
    Some(match &*value.to_ascii_lowercase() {
        "true" | "on" | "yes" | "enabled" | "enable" => true,
        "false" | "off" | "no" | "disabled" | "disable" | "none" | "never" => false,
        _ => return None,
    })
}

/// Words that turn what a setting is about into its opposite.
const REFUSES: &[&str] = &[
    "disable", "skip", "without", "notls", "nossl", "deny", "reject", "forbid", "block", "exclude",
    "ignore", "prevent", "remove",
];

/// A version of TLS in a setting's name: `allowsslv3`, `tls10enabled`.
fn version_in(low: &str) -> Option<&'static str> {
    let found = ["tls", "ssl"]
        .iter()
        .flat_map(|name| low.match_indices(name));
    found.into_iter().find_map(|(at, name)| {
        let number = low[at + name.len()..].trim_start_matches('v');
        let end = number.find(|c: char| !c.is_ascii_digit());
        let number = &number[..end.unwrap_or(number.len())];
        names::version(&format!("{name}v{number}"), false)
    })
}

/// Whether a number in a setting for TLS is how much of something there is.
fn is_amount(name: &str) -> bool {
    const PARTS: &[&str] = &[
        "buffer", "cache", "count", "delay", "depth", "expir", "interval", "length", "lifetime",
        "limit", "period", "retr", "seconds", "size", "thread", "timeout", "worker",
    ];
    // Parts of other words too, such as `insecure` and `supported`.
    const WORDS: &[&str] = &[
        "age", "days", "hours", "max", "min", "num", "port", "sec", "time", "ttl",
    ];
    let spaced: String = name
        .char_indices()
        .flat_map(|(at, c)| {
            let is_new =
                at > 0 && c.is_ascii_uppercase() && name.as_bytes()[at - 1].is_ascii_lowercase();
            is_new.then_some(' ').into_iter().chain([match c {
                c if c.is_ascii_alphanumeric() => c.to_ascii_lowercase(),
                _ => ' ',
            }])
        })
        .collect();
    let words = spaced.split(' ').map(|word| {
        let mut word = word;
        for name in ["openssl", "gnutls", "https", "tls", "ssl"] {
            word = word.strip_prefix(name).unwrap_or(word);
        }
        word
    });
    let words: Vec<_> = words.filter(|word| !word.is_empty()).collect();
    // The size of a key is about an algorithm.
    !is_crypto(&words.join("_"))
        && words
            .iter()
            .any(|word| has_any(word, PARTS) || WORDS.contains(word))
}

/// Whether a name is that of something to turn on, where `1` is no amount.
fn is_switch(low: &str) -> bool {
    let starts = ["use", "enable", "require", "force"];
    let ends = ["tls", "ssl", "https", "enabled", "enable", "required"];
    starts.iter().any(|start| low.starts_with(start)) || ends.iter().any(|end| low.ends_with(end))
}

/// A setting whose text is not looked through, by its name.
pub(super) fn is_told(name: &str) -> bool {
    let low = low(name);
    is_prose(&low) || low.ends_with("key")
}

/// `my-operator-tls` and `kubernetes.io/tls`, which are what a thing is called.
fn is_label(value: &str) -> bool {
    let is_part = |byte: u8| byte.is_ascii_alphanumeric() || b"-_./=".contains(&byte);
    let mut parts = value.split(|c: char| !c.is_ascii_alphanumeric());
    value.bytes().all(is_part)
        && value.contains(['-', '_', '.', '/'])
        && parts.all(|part| matches!(word(part.as_bytes()), None | Some("tls" | "ssl")))
}

/// Text for people.
fn is_prose(low: &str) -> bool {
    // Tests of charts say so what they do.
    if matches!(low, "it" | "suite") {
        return true;
    }
    const ENDS: &[&str] = &[
        "description",
        "title",
        "summary",
        "comment",
        "message",
        "notes",
    ];
    ENDS.iter().any(|end| low.ends_with(end))
}

/// Names of things, and where they are. A file they lead to is read by itself.
fn is_name(low: &str) -> bool {
    const ENDS: &[&str] = &[
        "name",
        "names",
        "namespace",
        "secret",
        "secretref",
        "certificate",
        "certificates",
        "cert",
        "certs",
        "crt",
        "pem",
        "ca",
        "cabundle",
        "cacert",
        "key",
        "keyring",
        "file",
        "files",
        "path",
        "paths",
        "dir",
        "directory",
        "folder",
        "password",
        "passwd",
        "passphrase",
        "token",
        "arn",
        "arns",
        "id",
        "ids",
        "uuid",
        "host",
        "hosts",
        "hostname",
        "url",
        "urls",
        "uri",
        "domain",
        "domains",
        "email",
        "image",
        "tag",
        "tags",
        "repository",
        "registry",
        "app",
        "component",
        "instance",
        "chart",
        "issuer",
        "keystore",
        "truststore",
        "kind",
        "apiversion",
        "group",
        "resource",
        "resources",
        "verbs",
        "keyalias",
        "usage",
        "alias",
        "sans",
        "subject",
        "organization",
        "source",
        "module",
        "label",
        "labels",
        "usages",
        "secretkeyref",
        "include",
        "location",
        "options",
        "supportmethod",
        "checksum",
        "time",
        "duration",
        "port",
        "ports",
        "prefix",
        "suffix",
        "extensions",
        "envs",
        "owner",
        "annotations",
        "serial",
        "encoding",
        "expr",
        "fingerprint",
        "thumbprint",
        "arch",
        "filetype",
        "alpn",
        "alpnprotocols",
        "dependson",
        "foreach",
        "extends",
        "uses",
        "terminationpolicy",
    ];
    ENDS.iter().any(|end| low.ends_with(end))
}

/// What a hash gives, as it is written next to what it was made from.
fn is_hash(value: &str) -> bool {
    let is_hex = |text: &str| {
        matches!(text.len(), 32 | 40 | 56 | 64 | 96 | 128)
            && text.bytes().all(|byte| byte.is_ascii_hexdigit())
    };
    is_hex(value)
        || value[..value.floor_char_boundary(7)]
            .find([':', '-'])
            .is_some_and(|at| {
                let (name, rest) = (&value[..at], &value[at + 1..]);
                // As long as what that one gives, in Base64.
                let length = match &*name.to_ascii_lowercase() {
                    "md5" => 22,
                    "sha1" => 27,
                    "sha256" => 43,
                    "sha384" => 64,
                    "sha512" => 86,
                    _ => return false,
                };
                let is_base64 = |byte: u8| byte.is_ascii_alphanumeric() || b"+/_-".contains(&byte);
                let text = rest.trim_end_matches('=');
                is_hex(rest) || text.len() == length && text.bytes().all(is_base64)
            })
}

/// Whether a text looks like what is kept of a password, in whatever form:
/// `$NAME$...`, `NAME$...`, `{NAME}...` or `NAME:...`. The last also looks like
/// other things, so it takes a `$` behind it or a name that says it is a secret.
pub(super) fn may_be_kept(value: &str, is_secret: bool) -> bool {
    const LONGEST: usize = 40;
    // Those of `crypt` that don't say what they are.
    const SHORT: &[&str] = &["y", "gy", "3", "8", "9", "H", "P", "S"];
    if value.len() > MAX_VALUE {
        return names_any(value);
    }
    let is_inside = |byte: &u8| byte.is_ascii_alphanumeric() || b"-_@.+/".contains(byte);
    // The hash of a file, or a key made from one.
    if is_hash(value) {
        return false;
    }
    if has_kept(value) {
        return true;
    }
    let mut before = b' ';
    for (at, byte) in value.bytes().enumerate() {
        let starts = before.is_ascii_whitespace() || b":,;'\"".contains(&before);
        before = byte;
        if !starts {
            continue;
        }
        let opened = matches!(byte, b'$' | b'{');
        let text = &value.as_bytes()[at + usize::from(opened)..];
        let length = text
            .iter()
            .take(LONGEST)
            .take_while(|b| is_inside(b))
            .count();
        let (word, rest) = text.split_at(length);
        // As PostgreSQL writes them.
        let hash = word.strip_prefix(b"md5").filter(|hash| hash.len() == 32);
        if hash.is_some_and(|hash| hash.iter().all(u8::is_ascii_hexdigit)) {
            return true;
        }
        let Some((end, rest)) = rest.split_first().filter(|(_, rest)| rest.len() > 20) else {
            continue;
        };
        let word = std::str::from_utf8(word).unwrap_or_default();
        let is_kept = match (byte, end) {
            (b'$', b'$') => SHORT.contains(&word) || names_any(word),
            (b'{', b'}') => names_any(word),
            (b'$' | b'{', _) => false,
            (_, b'$') => names_any(word),
            (_, b':') => names_any(word) && (is_secret || rest.contains(&b'$')),
            _ => false,
        };
        if is_kept {
            return true;
        }
    }
    false
}

/// Whether what is kept of a password is anywhere in a text, in a form that is known.
pub(super) fn has_kept(text: &str) -> bool {
    text.match_indices(['{', '$'])
        .any(|(at, _)| begins_kept(&text[at..]))
}

/// Whether a text begins with what is kept of a password. Only its start is looked at.
pub(super) fn begins_kept(text: &str) -> bool {
    let name = text.as_bytes().get(1..).unwrap_or_default();
    if !name.iter().take(48).any(|byte| matches!(byte, b'}' | b'$')) {
        return false;
    }
    let end = (0..=text.len().min(256))
        .rev()
        .find(|end| text.is_char_boundary(*end));
    let start = &text[..end.unwrap_or(0)];
    let start = start.split(|c: char| c.is_whitespace() || matches!(c, '\'' | '"'));
    start.take(1).any(|start| kept(start).is_some())
}

/// How a password is kept, by the start of what is kept of it. The programs that
/// check it go by the same.
fn kept(value: &str) -> Option<(&'static str, WorkParameters)> {
    if let Some((kind, rest)) = value
        .strip_prefix('{')
        .and_then(|rest| rest.split_once('}'))
    {
        let is_any = |names: &[&str]| names.iter().any(|name| kind.eq_ignore_ascii_case(name));
        let name = match kind {
            // The last of each as Spring writes them.
            _ if is_any(&["SHA", "SSHA", "SHA-1"]) => "SHA-1",
            _ if is_any(&["SHA256", "SSHA256", "SHA-256"]) => "SHA-256",
            _ if is_any(&["SHA512", "SSHA512", "SHA-512"]) => "SHA-512",
            _ if is_any(&["MD5", "SMD5"]) => "MD5",
            // What comes after it says which one.
            _ if is_any(&["CRYPT", "SHA256-CRYPT", "SHA512-CRYPT", "BLF-CRYPT"])
                && rest.starts_with('$') =>
            {
                return kept(rest);
            }
            "bcrypt" => "bcrypt",
            _ if kind.starts_with("pbkdf2") => "PBKDF2",
            _ if kind.starts_with("scrypt") => "scrypt",
            _ if kind.starts_with("argon2") => "Argon2",
            _ => return None,
        };
        return (rest.len() > 20).then(|| {
            let work = if rest.starts_with('$')
                && matches!(name, "bcrypt" | "Argon2" | "scrypt" | "PBKDF2")
            {
                kept(rest)
                    .filter(|(found, _)| *found == name)
                    .map_or_else(Box::default, |(_, work)| work)
            } else {
                Box::default()
            };
            (name, work)
        });
    }
    let (kind, rest) = value.strip_prefix('$')?.split_once('$')?;
    let name = match kind {
        "2" | "2a" | "2b" | "2x" | "2y" => "bcrypt",
        "1" | "apr1" => "MD5",
        "5" => "SHA-256",
        "6" => "SHA-512",
        "7" => "scrypt",
        "argon2i" | "argon2d" | "argon2id" => "Argon2",
        _ => return None,
    };
    (rest.len() > 20).then(|| (name, stored_work(kind, rest)))
}

/// Only parse the fields before the opaque payload.
fn stored_work(kind: &str, rest: &str) -> WorkParameters {
    fn decimal(text: &str, limit: usize) -> Option<u64> {
        (!text.is_empty() && text.len() <= limit && text.bytes().all(|byte| byte.is_ascii_digit()))
            .then(|| text.parse().ok())
            .flatten()
    }

    let scheme = match kind {
        "2" => "bcrypt-2",
        "2a" => "bcrypt-2a",
        "2b" => "bcrypt-2b",
        "2x" => "bcrypt-2x",
        "2y" => "bcrypt-2y",
        "argon2i" => "argon2i",
        "argon2d" => "argon2d",
        "argon2id" => "argon2id",
        "5" => "sha256crypt",
        "6" => "sha512crypt",
        _ => return Box::default(),
    };
    let mut work = vec![("scheme", WorkValue::Scheme(scheme))];
    let (head, tail) = rest.split_once('$').unwrap_or_default();
    if scheme.starts_with("bcrypt") {
        // The two cost digits end before bcrypt's combined opaque field.
        if head.len() == 2 {
            work.extend(decimal(head, 2).map(|value| ("cost", WorkValue::Number(value))));
        }
    } else if scheme.starts_with("argon2") {
        let params = match head.strip_prefix("v=") {
            Some(version) => {
                work.extend(decimal(version, 3).map(|value| ("version", WorkValue::Number(value))));
                tail.split_once('$').map_or("", |(params, _)| params)
            }
            None => head,
        };
        let mut parts = params.split(',');
        if let (Some(memory), Some(passes), Some(lanes), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        {
            for (field, prefix, name) in [
                (memory, "m=", "memory-kib"),
                (passes, "t=", "passes"),
                (lanes, "p=", "lanes"),
            ] {
                if let Some(number) = field
                    .strip_prefix(prefix)
                    .and_then(|value| decimal(value, 10))
                {
                    work.push((name, WorkValue::Number(number)));
                }
            }
        }
    } else if let Some(rounds) = head.strip_prefix("rounds=") {
        work.extend(decimal(rounds, 9).map(|value| ("iterations", WorkValue::Number(value))));
    } else {
        work.push(("iterations", WorkValue::Default));
    }
    work.into_boxed_slice()
}

/// Whoever has one of these set for TLS speaks it.
pub(super) fn is_certificate(low: &str) -> bool {
    matches!(low, "key" | "secret" | "secretname")
        || has_any(
            low,
            &[
                "cert",
                "crt",
                "pem",
                "keystore",
                "cabundle",
                "privatekey",
                "keyfile",
            ],
        )
        || has_any(low, &["tlskey", "sslkey", "tlssecret", "sslsecret"])
}

/// A path, an address, or a file by its ending.
pub(super) fn is_place(low: &str, value: &str) -> bool {
    const ENDS: &[&str] = &[
        ".pem", ".crt", ".key", ".cer", ".der", ".p12", ".pfx", ".jks", ".csr", ".conf", ".cnf",
        ".cfg", ".yaml", ".yml", ".json", ".sh", ".gz", ".tgz", ".zip", ".so", ".pub", ".asc",
        ".sig", ".txt", ".log", ".sql", ".tpl", ".svc", ".md", ".local", ".com", ".io", ".org",
    ];
    let start = value.trim_start_matches([OPEN, OPEN_NAMED]);
    let is_path = value.starts_with("~/") || value.starts_with("./") || value.starts_with("../");
    let is_path = is_path || start.starts_with('/') && !value.contains(' ');
    is_path
        || value.contains("://")
        || !value.contains(' ') && ENDS.iter().any(|end| value.ends_with(end))
        || low.ends_with("command")
}

/// Whether a setting is in a group of `dependencies`, where a number is a version.
fn is_dependency(shown: &str) -> bool {
    let groups = shown.rsplit_once('.').map_or("", |(groups, _)| groups);
    low(groups).ends_with("dependencies")
}

/// A number without a unit.
fn is_plain_number(value: &str) -> bool {
    value
        .bytes()
        .all(|byte| byte.is_ascii_digit() || byte == b'.')
}

/// A number, a size or a time.
fn is_number(value: &str) -> bool {
    let rest = value.trim_start_matches(|c: char| c.is_ascii_digit() || matches!(c, '.' | ','));
    rest.len() < value.len() && rest.len() <= 3 && rest.chars().all(|c| c.is_ascii_alphabetic())
}

/// Whether a name for a group of settings is about TLS, in `tls`, `viewerTLS`
/// or `ssl_context`.
pub(super) fn is_tls(name: &str) -> bool {
    let mut low = low(name);
    // The programs, and not what they are used for.
    for library in [
        "openssl",
        "libssl",
        "gnutls",
        "boringssl",
        "libressl",
        "wolfssl",
    ] {
        low = low.replace(library, "");
    }
    has_any(&tls_part(&low), &["tls", "ssl", "https"]) || low == "viewercertificate"
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum SshChoice {
    Selected,
    Shadowed,
    Unresolved,
}

/// The words of a list for SSH. `+` adds to the program's own, `^` puts first.
pub(super) fn ssh_list(
    reader: &mut Reader,
    name: &str,
    value: &str,
    line: u32,
    how: Evidence,
    choice: SshChoice,
) -> bool {
    let exchange = name.eq_ignore_ascii_case("KexAlgorithms");
    let mut records_exchange = false;
    if value.starts_with('-') {
        // It leaves the rest of the program's own list.
        reader.missed(name, line, LEFT);
        return false;
    }
    let mut complete = !value.starts_with(['+', '^']);
    if !complete {
        reader.missed(name, line, LEFT);
    }
    for word in value.trim_start_matches(['+', '^']).split([',', ' ']) {
        match word {
            "" => {}
            _ if word.starts_with('!') => {
                complete = false;
                if exchange {
                    reader.missed(name, line, LEFT);
                }
            }
            _ if word.contains('*') => {
                complete = false;
                reader.missed(name, line, LEFT);
            }
            _ => match names::ssh_any(word) {
                Some(algorithms)
                    if !exchange
                        || algorithms
                            .iter()
                            .any(|algorithm| algorithm.primitive == Some("key-agree")) =>
                {
                    for algorithm in algorithms {
                        let kex =
                            (algorithm.primitive == Some("key-agree")).then_some(match choice {
                                SshChoice::Shadowed if exchange => "ssh-kex-shadowed",
                                SshChoice::Unresolved if exchange => "ssh-kex-unresolved",
                                _ if names::ssh_hybrid(word) => "hybrid-component",
                                _ => "standalone-key-exchange",
                            });
                        records_exchange |= kex.is_some();
                        reader.found(algorithm, kex, name, line, how);
                    }
                }
                _ => {
                    complete = false;
                    reader.missed(name, line, reason(word));
                }
            },
        }
    }
    records_exchange && complete && exchange
}
