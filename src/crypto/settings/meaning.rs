//! What a setting means, by its name and its value. Many programs call the same
//! thing by the same name, so one table serves them all.
//!
//! Nothing is guessed: a value that a variable or a template gives is reported
//! as chosen by it, and one that isn't understood is reported too. A value is
//! never repeated, since any of them can be a password.

use super::{
    super::{
        algorithms::{curve, ffdhe, size, ssh, tls, Algorithm},
        checks::{self, Checks},
        Cryptography, Evidence, File, Finding, Occurrence, WorkParameters, WorkValue, NO_SETTINGS,
    },
    java,
    names::{self, Algorithms, Word},
    word,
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
pub(super) const OFFERED: &str = "names cryptography that is only used if the other side offers it";
pub(super) const ENCRYPTS: &str = "turns on encryption, and does not say with which algorithm";

/// The longest list of ciphers that anyone writes is far shorter.
const MAX_VALUE: usize = 16 << 10;
/// How much of a setting's name is shown.
const MAX_SHOWN: usize = 200;

pub(super) fn is_open(text: &str) -> bool {
    text.contains([OPEN, OPEN_NAMED])
}

pub(super) fn names_any(text: &str) -> bool {
    text.contains(OPEN_NAMED) || word(text.as_bytes()).is_some()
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

#[derive(Clone, Copy, Default)]
pub(super) struct SettingPath<'a> {
    parents: [&'a str; 2],
    tls: bool,
    named: bool,
}

impl<'a> SettingPath<'a> {
    pub(super) fn inside(self, name: &'a str) -> Self {
        Self {
            parents: [self.parents[1], name],
            tls: self.tls || is_tls(name),
            named: self.named || is_crypto(name),
        }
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

/// Whether the settings of a Python project list packages under this name, which
/// can be called like an algorithm.
pub(super) fn lists_packages(name: &str) -> bool {
    matches!(
        low(name).replace(['-', '_'], "").as_str(),
        "dependencies"
            | "devdependencies"
            | "optionaldependencies"
            | "constraintdependencies"
            | "overridedependencies"
            | "builddependencies"
            | "dependencygroups"
            | "extras"
            | "requires"
            | "installrequires"
            | "setuprequires"
            | "testsrequire"
            | "extrasrequire"
            | "deps"
    )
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
}

impl Reader<'_, '_> {
    /// Whether it is about a Python project, and the packages that it needs.
    pub(super) fn is_project(&self) -> bool {
        const FILES: [&str; 3] = ["pyproject.toml", "setup.cfg", "tox.ini"];
        let name = self.file.name();
        FILES.iter().any(|file| name.eq_ignore_ascii_case(file))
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

    fn place(&mut self, symbol: &str, line: u32, evidence: Evidence) -> Occurrence {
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
            self.found(*algorithm, None, symbol, line, Evidence::Config);
        }
    }

    pub(super) fn tls(&mut self, symbol: &str, line: u32) -> &mut Finding {
        self.found(tls(), None, symbol, line, Evidence::Config)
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
        if let Some(dh) = ffdhe(group) {
            self.found(dh, None, symbol, line, evidence);
        }
    }

    /// `name` is that of a setting or a command, never a value.
    pub(super) fn missed(&mut self, name: &str, line: u32, reason: &str) {
        self.said += 1;
        let line = self.at(line);
        let name = shortened(name, MAX_SHOWN).replace([OPEN, OPEN_NAMED], "?");
        let place = match &*name {
            "" if line == 0 => self.file.path.to_owned(),
            name if line == 0 => format!("{} ({name})", self.file.path),
            "" => format!("{}:{line}", self.file.path),
            name => format!("{}:{line} ({name})", self.file.path),
        };
        self.into.missed(&place, reason);
    }

    /// What a setting asks for. Whatever it is, it was read after this.
    pub(super) fn setting(&mut self, setting: &Setting) {
        self.interpret(setting, SettingMode::Known);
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
        if is_secret(&leaf) {
            self.secret_choice(&shown, value, line);
            return;
        }
        if self.password_hash(value, &shown, line) {
            return;
        }
        let value = if !literal && value.contains('$') {
            Cow::Owned(super::lines::variables(value))
        } else {
            Cow::Borrowed(value)
        };
        self.interpret(
            &Setting {
                name: name_of_choice(name, &leaf),
                shown: &shown,
                value: &value,
                line,
                tls: path.tls || command,
                named: path.named,
                kind: "",
                beside: &alone,
            },
            SettingMode::CompatibleLine,
        );
    }

    /// A password hash uses the same dollar signs as a variable, so this comes
    /// before those are looked for.
    pub(super) fn password_hash(&mut self, value: &str, shown: &str, line: u32) -> bool {
        value.len() <= MAX_VALUE && self.kept_password(value.trim(), shown, line)
    }

    /// A file of an unknown program has no program-specific defaults, and its
    /// values do not become commands, addresses or paths to other files.
    pub(super) fn generic(
        &mut self,
        path: SettingPath<'_>,
        name: &str,
        value: &str,
        line: u32,
        list: bool,
    ) {
        let leaf = low(name);
        // `skip_tls_verify` skips a check, and not a word in a list.
        if ignored(name, &leaf) && !checks::is_setting(&leaf) {
            return;
        }
        if is_secret(&leaf) {
            if !list {
                self.secret_choice(&path.shown(name), value, line);
            }
            return;
        }
        if is_name(&leaf) && leaf != "checksum" {
            return;
        }
        let value = value.trim();
        let choice = matches!(
            leaf.as_str(),
            "hash" | "digest" | "signature" | "kem" | "checksum"
        );
        let purpose = choice
            || is_crypto(name)
            || chooses(name)
            || checks::is_setting(&leaf)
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
                        | "groups"
                        | "curves"
                )
            || path.named && CHOICES.contains(&leaf.as_str());
        if !purpose
            && (list
                || !specific_name(value)
                || names::algorithms(value).is_none() && names::suite(value).is_none())
        {
            if !list {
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
        );
    }

    /// A text of more than one name, under a name that says nothing. A list of
    /// algorithms counts as each of them would alone.
    fn unnamed(&mut self, path: SettingPath<'_>, name: &str, leaf: &str, value: &str, line: u32) {
        if !names_any(value) || is_hash(value) {
            return;
        }
        let work = value.len().saturating_mul(16);
        if value.len() > MAX_VALUE || self.file.budget.spend(work).is_none() {
            return self.missed(name, line, TOO_MUCH);
        }
        let is_known = |part: &str| {
            specific_name(part)
                && word(part.as_bytes()).is_some()
                && (names::algorithms(part).is_some() || names::suite(part).is_some())
        };
        let parts = value.split(|c: char| c.is_whitespace() || ",:;".contains(c));
        let parts = parts.filter(|part| !part.is_empty());
        if parts.clone().count() > 1 && parts.clone().all(is_known) {
            for part in parts {
                if self.file.budget.spend(64 + 4 * name.len()).is_none() {
                    return self.missed(name, line, TOO_MUCH);
                }
                self.generic(path, name, part, line, false);
            }
            return;
        }
        let mut words = value.split(|c: char| !c.is_ascii_alphanumeric() && !"-_./+@".contains(c));
        if matches!(leaf, "run" | "command") || is_joined(value) || words.any(is_known) {
            let reason = if is_open(value) { CHOSEN } else { UNKNOWN };
            self.missed(name, line, reason);
        }
    }

    fn secret_choice(&mut self, shown: &str, value: &str, line: u32) {
        let value = value.trim();
        if !specific_name(value) {
            return;
        }
        if let Some(algorithms) = names::algorithms(value) {
            self.set(&algorithms, shown, line);
        }
    }

    fn interpret(&mut self, setting: &Setting, mode: SettingMode) {
        let generic = mode == SettingMode::Generic;
        let value = setting.value.trim();
        let value = if mode == SettingMode::Known {
            value.trim_matches(['"', '\'']).trim()
        } else {
            value
        };
        let low = low(setting.name);
        if matches!(value, "" | "null" | "~" | "{}" | "[]") || is_prose(&low) || is_hash(value) {
            return;
        }
        if checks::is_setting(&low) {
            if is_open(value) {
                return self.missed(setting.shown, setting.line, checks::MAYBE);
            }
            let checks = checks::setting(&low, value);
            if checks != Checks::Unseen {
                return self.checked(checks, setting.shown, setting.line, Evidence::Config);
            }
        }
        // Names are looked up in tables, which takes more than reading them.
        let work = value.len().saturating_mul(16);
        if value.len() > MAX_VALUE || self.file.budget.spend(work).is_none() {
            if generic || names_any(setting.name) || names_any(value) {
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
            if java::setting(self, setting, &path(setting.shown), &value) {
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
        let one = One {
            low: &low,
            value,
            tls: setting.tls || has_any(&tls_part(&low), &["tls", "ssl", "httpsprotocols"]),
            of: setting,
        };
        if self.by_name(&one) {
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
        let after = value.split_once(':').map_or("", |(_, after)| after);
        let Some((name, work)) = kept(value).or_else(|| kept(after)) else {
            return false;
        };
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
        // Kafka has several.
        let is_secure = |one: &str| {
            let scheme = one.trim_start().split_once("://");
            let scheme = scheme.map(|(scheme, _)| scheme.to_ascii_lowercase());
            scheme.is_some_and(|scheme| SECURE.contains(&&*scheme))
        };
        if value.split(',').take(MAX_ADDRESSES).any(is_secure) {
            self.tls(shown, line);
        }
        if value.starts_with("http") {
            return;
        }
        let parts = value.split(['?', '&', ';']).skip(1).take(MAX_ADDRESSES);
        for (name, value) in parts.filter_map(|part| part.split_once('=')) {
            let low = low(name);
            if checks::is_setting(&low) || PARAMETERS.contains(&&*low) {
                self.setting(&Setting {
                    name,
                    value,
                    tls: true,
                    beside: &alone,
                    ..*setting
                });
            }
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
        if ends(&[
            "ciphers",
            "ciphersuites",
            "ciphersuite",
            "cipherstring",
            "cipherlist",
        ]) || matches!(
            low,
            "cipher" | "sslcipher" | "tlscipher" | "ssltls13ciphers"
        ) {
            self.ciphers(one);
        } else if ends(&[
            "ecdhcurve",
            "ecdhcurves",
            "curvepreferences",
            "tlsgroups",
            "sslgroups",
        ]) || one.tls && (low.ends_with("curves") || low == "groups")
        {
            self.groups(one);
        } else if ends(&["signaturealgorithms", "sigalgs"]) {
            self.schemes(one);
        } else if ends(&[
            "sslpolicy",
            "tlspolicy",
            "sslnegotiationpolicy",
            "securitypolicy",
        ]) || one.tls && low == "policyname"
        {
            self.policy(one);
        } else if one.is_version() {
            return self.versions(one);
        } else if low.ends_with("protocol") || low == "scheme" || low.ends_with("sslmode") {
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
                None => value == "1" && is_switch(low) && self.switched(one, true),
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
        let mut suites = Vec::new();
        for (suite, algorithms) in &list.on {
            suites.extend(*suite);
            for algorithm in algorithms {
                self.found(*algorithm, None, shown, line, evidence);
            }
        }
        let tls = self.found(tls(), None, shown, line, evidence);
        tls.suites.extend(suites);
        for reason in &list.missed {
            self.missed(shown, line, reason);
        }
    }

    fn groups(&mut self, one: &One) {
        self.groups_of(one.value, one.of.shown, one.of.line);
    }

    pub(super) fn groups_of(&mut self, value: &str, shown: &str, line: u32) {
        self.tls(shown, line);
        for word in value.split([':', ',', ' ', '/']) {
            // Newer ones mark what may be missing, and what to send first.
            let word = word.trim_start_matches(['?', '*']);
            if word.is_empty() || word.starts_with('-') {
                continue;
            }
            match names::group(word) {
                Some(group) => self.named_group(group, shown, line, Evidence::Config),
                None if matches!(&*word.to_ascii_lowercase(), "auto" | "default") => {
                    self.missed(shown, line, LEFT);
                }
                None => self.missed(shown, line, reason(word)),
            }
        }
    }

    /// `RSA+SHA256:ed25519:ecdsa_secp256r1_sha256`
    fn schemes(&mut self, one: &One) {
        let Setting { shown, line, .. } = *one.of;
        for word in one.value.split([':', ',', ' ']) {
            let word = word.trim_start_matches('?');
            if word.is_empty() {
                continue;
            }
            match names::ssh(word).or_else(|| names::algorithms(word)) {
                Some(algorithms) => self.set(&algorithms, shown, line),
                None => self.missed(shown, line, reason(word)),
            }
        }
    }

    fn policy(&mut self, one: &One) {
        let Setting { shown, line, .. } = *one.of;
        let versions = names::policy(one.value);
        if is_place(one.low, one.value) {
            return;
        }
        if is_open(one.value) {
            return self.missed(shown, line, CHOSEN);
        }
        let tls = self.tls(shown, line);
        tls.versions.extend(versions.into_iter().flatten());
        self.missed(
            shown,
            line,
            "names cryptography as a policy of a cloud, and what is in it is not listed",
        );
    }

    fn versions(&mut self, one: &One) -> bool {
        let Setting { shown, line, .. } = *one.of;
        // `TLS 1.2` is one, too.
        if let Some(version) = names::version(one.value, true) {
            self.tls(shown, line).versions.insert(version);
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
        if let Some(version) = names::version(one.value, false) {
            self.tls(shown, line).versions.insert(version);
            return true;
        }
        let value = one.value.to_ascii_uppercase();
        match &*value {
            "HTTPS" | "TLS" | "SSL" | "SASL_SSL" | "GRPCS" | "WSS" | "MTLS" | "FTPS" | "LDAPS"
            | "TLS_PASSTHROUGH" => {
                self.tls(shown, line);
            }
            "REQUIRE" | "REQUIRED" | "VERIFY-CA" | "VERIFY-FULL" | "VERIFY_CA"
            | "VERIFY_IDENTITY" => {
                self.tls(shown, line);
            }
            "PREFER" | "ALLOW" | "PREFERRED" => self.missed(shown, line, OFFERED),
            _ if value.contains("REDIRECT-TO-HTTPS") || value.contains("HTTPS-ONLY") => {
                self.tls(shown, line);
            }
            _ => return false,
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
            if value == "1" && is_switch(low) && one.is_crypto() {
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

struct One<'a, 's> {
    /// The setting's name in small letters and digits alone.
    low: &'a str,
    value: &'a str,
    tls: bool,
    of: &'a Setting<'s>,
}

impl One<'_, '_> {
    /// In a group about cryptography, only what chooses something is about it too.
    fn is_crypto(&self) -> bool {
        self.of.named && CHOICES.iter().any(|end| self.low.ends_with(end))
            || is_crypto(self.of.name)
    }

    /// It says how a connection with TLS ends here, so there is one.
    fn is_tls_end(&self) -> bool {
        let value = self.value.to_ascii_lowercase();
        match self.low {
            "mode" => self.of.tls && has_any(&value, MODES),
            "termination" => self.of.tls && matches!(&*value, "edge" | "reencrypt" | "passthrough"),
            "clientauthtype" => self.tls,
            _ => false,
        }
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
        || value.split_once([':', '-']).is_some_and(|(name, rest)| {
            let is_kind = matches!(
                &*name.to_ascii_lowercase(),
                "md5" | "sha1" | "sha256" | "sha384" | "sha512"
            );
            is_kind && (is_hex(rest) || rest.len() >= 24 && !rest.contains([' ', '-', '_', ':']))
        })
}

/// How a password is kept, by the start of what is kept of it. The programs that
/// check it go by the same.
fn kept(value: &str) -> Option<(&'static str, WorkParameters)> {
    if let Some((kind, rest)) = value
        .strip_prefix('{')
        .and_then(|rest| rest.split_once('}'))
    {
        let name = match kind {
            "SHA" | "SSHA" => "SHA-1",
            "SHA256" | "SSHA256" => "SHA-256",
            "SHA512" | "SSHA512" => "SHA-512",
            "MD5" | "SMD5" => "MD5",
            // As Spring writes them.
            "SHA-1" => "SHA-1",
            "SHA-256" | "sha256" => "SHA-256",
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

/// The words of a list for SSH. `+` adds to the program's own, `^` puts first.
pub(super) fn ssh_list(reader: &mut Reader, name: &str, value: &str, line: u32, how: Evidence) {
    reader.found(ssh(), None, name, line, how);
    if value.starts_with('-') {
        // It leaves the rest of the program's own list.
        return reader.missed(name, line, LEFT);
    }
    if value.starts_with(['+', '^']) {
        reader.missed(name, line, LEFT);
    }
    for word in value.trim_start_matches(['+', '^']).split([',', ' ']) {
        match word {
            "" => {}
            _ if word.starts_with('!') => {}
            _ if word.contains('*') => reader.missed(name, line, LEFT),
            _ => match names::ssh_any(word) {
                Some(algorithms) => {
                    for algorithm in algorithms {
                        reader.found(algorithm, None, name, line, how);
                    }
                }
                None => reader.missed(name, line, reason(word)),
            },
        }
    }
}
