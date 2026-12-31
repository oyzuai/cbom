//! Package claims and library attribution for CycloneDX.

mod locks;
mod manifests;
mod pq;
mod toml;
mod workspace;

use super::{
    shown, Algorithm, Cryptography, Evidence, File, Finding, Occurrence, Places, MAX_NAME,
};
use crate::{mark, Budget, SPENT};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

const MAX_DECLARATIONS: usize = 1024;
const MAX_WORKSPACE_MEMBERS: usize = 1024;
const MAX_LOCK_PACKAGES: usize = 8192;

#[derive(
    Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, serde::Serialize, serde::Deserialize,
)]
pub(super) enum Kind {
    Npm,
    Maven,
    Python,
    Go,
    Cargo,
    Nuget,
    Composer,
    Gem,
    Pub,
    Native,
    Hex,
}

#[derive(
    Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, serde::Serialize, serde::Deserialize,
)]
pub(super) enum Origin {
    Observed,
    Declared,
    Development,
    Alias,
    Package,
    Manifest,
    GoBuild,
    Auditable,
    Assembly,
    Banner,
    Locked(u32),
    /// A declaration retained because a pin could not be reconciled with it.
    Unresolved,
}

impl Origin {
    fn declared(self) -> bool {
        matches!(
            self,
            Self::Declared | Self::Development | Self::Alias | Self::Locked(_) | Self::Unresolved
        )
    }
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd, serde::Serialize, serde::Deserialize)]
struct Claim {
    kind: Kind,
    package: String,
    module: String,
    version: String,
    #[serde(with = "crate::wire::path")]
    path: String,
    origin: Origin,
}

impl Claim {
    fn component(&self, no_use_seen: bool) -> Value {
        let (group, name) = match self.kind {
            Kind::Maven => self.package.split_once('/').unwrap_or(("", &self.package)),
            _ => ("", self.package.as_str()),
        };
        let mut properties = vec![];
        let exact = concrete(&self.version, self.kind)
            && !(self.kind == Kind::Cargo
                && self.origin.declared()
                && !matches!(self.origin, Origin::Locked(_)));
        if self.origin == Origin::Assembly {
            properties.push(json!({"name": "oyzu-cbom:assembly-version", "value": self.version}));
        } else if self.origin.declared() && !self.version.is_empty() {
            properties.push(json!({"name": "oyzu-cbom:declared-as", "value": self.version}));
        }
        if !self.version.is_empty() && (exact || !self.origin.declared()) {
            properties.push(json!({"name": "oyzu-cbom:version-from", "value": self.path}));
        }
        if self.origin.declared() && no_use_seen {
            properties.push(json!({"name": "oyzu-cbom:usage", "value": "declared-no-use-seen"}));
        }
        let mut component = json!({"type": "library", "name": name, "properties": properties});
        if !group.is_empty() {
            component["group"] = json!(group);
        }
        if exact && self.origin != Origin::Assembly {
            component["version"] = json!(self.version);
        }
        if let Some(purl) = self.purl() {
            component["purl"] = json!(purl);
        }
        component
    }

    fn purl(&self) -> Option<String> {
        // Assembly versions and native banners do not identify registry releases.
        if !matches!(
            self.origin,
            Origin::Package | Origin::GoBuild | Origin::Auditable | Origin::Locked(_)
        ) {
            return None;
        }
        let version = self.version.as_str();
        if !concrete(version, self.kind) {
            return None;
        }
        let (kind, package) = match self.kind {
            Kind::Npm => ("npm", self.package.clone()),
            Kind::Maven => ("maven", self.package.clone()),
            Kind::Python => (
                "pypi",
                self.package.to_ascii_lowercase().replace(['_', '.'], "-"),
            ),
            Kind::Go => ("golang", self.package.clone()),
            Kind::Cargo => ("cargo", self.package.clone()),
            Kind::Nuget => ("nuget", self.package.clone()),
            Kind::Composer => ("composer", self.package.to_ascii_lowercase()),
            Kind::Gem => ("gem", self.package.clone()),
            Kind::Pub => ("pub", self.package.clone()),
            Kind::Hex => ("hex", self.package.clone()),
            Kind::Native => return None,
        };
        let name = package.split('/').map(encode).collect::<Vec<_>>().join("/");
        Some(format!("pkg:{kind}/{name}@{}", encode(version)))
    }

    fn called(&self, place: &Occurrence) -> bool {
        if self.origin == Origin::Development || self.version.starts_with("npm:") {
            return false;
        }
        let symbol = place.symbol.as_str();
        match self.kind {
            Kind::Npm => npm_symbol(place) == Some(self.package.as_str()),
            Kind::Maven => {
                maven_class(&self.package, symbol)
                    || place.location.rsplit_once("!/").is_some_and(|(_, path)| {
                        maven_class(&self.package, &path.replace('/', "."))
                    })
            }
            Kind::Python => super::python::distribution(&self.package)
                .is_some_and(|module| below(symbol, module, ".")),
            Kind::Go => {
                let is_module =
                    |name: &str| below(name, &self.package, "/") || below(name, &self.package, ".");
                is_module(symbol) || place.caller.as_deref().is_some_and(is_module)
            }
            Kind::Cargo => {
                let module = self.crate_module();
                let names_crate = |name: &str| {
                    below(name.trim_start_matches('<'), &module, "::") || self.is_folder_of(name)
                };
                names_crate(symbol) || place.caller.as_deref().is_some_and(names_crate)
            }
            Kind::Nuget => {
                self.package
                    .eq_ignore_ascii_case("BouncyCastle.Cryptography")
                    && below(symbol, "Org.BouncyCastle", ".")
            }
            Kind::Composer if self.package == "phpseclib/phpseclib" => {
                let symbol = symbol.strip_prefix("new ").unwrap_or(symbol);
                below(symbol, "phpseclib3", "\\") || below(symbol, "phpseclib", "\\")
            }
            Kind::Hex
                if matches!(
                    place.location.rsplit_once('.').map(|(_, ext)| ext),
                    Some("ex" | "exs" | "erl" | "hrl" | "beam")
                ) =>
            {
                matches!(
                    (
                        self.package.as_str(),
                        symbol.split_once(':').map(|(module, _)| module)
                    ),
                    (
                        "bcrypt_elixir",
                        Some("Elixir.Bcrypt" | "Elixir.Bcrypt.Base")
                    ) | ("bcrypt", Some("bcrypt" | "bcrypt_nif"))
                )
            }
            Kind::Gem if self.package == "openssl" => below(symbol, "OpenSSL", "::"),
            Kind::Gem if self.package == "rbnacl" => below(symbol, "RbNaCl", "::"),
            Kind::Pub => symbol
                .strip_prefix("package:")
                .is_some_and(|path| below(path, &self.package, "/")),
            _ => false,
        }
    }

    /// Whether a source path starts with the folder that Cargo keeps this crate in:
    /// `aes-0.8.4/src/..`. That of the crate `aes-gcm` starts with `aes-` too.
    fn is_folder_of(&self, path: &str) -> bool {
        let Some((folder, rest)) = path.split_once('/') else {
            return false;
        };
        let version = folder
            .strip_prefix(self.package.as_str())
            .and_then(|rest| rest.strip_prefix('-'));
        rest.starts_with("src/")
            && version.is_some_and(|version| match self.version.as_str() {
                "" => version.starts_with(|first: char| first.is_ascii_digit()),
                own => version == own,
            })
    }

    fn crate_module(&self) -> std::borrow::Cow<'_, str> {
        if self.module.is_empty() {
            cargo_module(&self.package)
        } else {
            self.module.replace('-', "_").into()
        }
    }

    fn owns(&self, scope: &str, place: &Occurrence) -> bool {
        if self.origin.declared() {
            return false;
        }
        match self.kind {
            Kind::Npm
                if matches!(
                    place.evidence,
                    Evidence::DependencyCall | Evidence::LibraryName | Evidence::Linked
                ) || scope.ends_with("!/package") =>
            {
                // A nested node_modules can hold a different package.
                place
                    .location
                    .strip_prefix(scope)
                    .is_some_and(|rest| !rest.contains("/node_modules/"))
            }
            Kind::Python => super::python::distribution(&self.package).is_some_and(|module| {
                place
                    .location
                    .strip_prefix(scope)
                    .and_then(|rest| rest.strip_prefix('/'))
                    .is_some_and(|path| {
                        let path = path
                            .strip_prefix("lib/")
                            .or_else(|| path.strip_prefix("src/"))
                            .unwrap_or(path);
                        below(path, module, "/") || below(path, module, ".")
                    })
            }),
            Kind::Nuget | Kind::Native => scope == place.location,
            Kind::Composer => scope.contains("/vendor/"),
            Kind::Gem => place.location.contains("!/data.tar"),
            Kind::Cargo => self.origin == Origin::Package && place.location.ends_with(".rs"),
            _ => false,
        }
    }
}

fn below(text: &str, start: &str, delimiter: &str) -> bool {
    text.strip_prefix(start)
        .is_some_and(|rest| rest.is_empty() || rest.starts_with(delimiter))
}

fn concrete(version: &str, kind: Kind) -> bool {
    let version = version.strip_prefix('v').unwrap_or(version);
    let starts_with_number = version.as_bytes().first().is_some_and(u8::is_ascii_digit);
    let version_chars = version
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b".-+_!".contains(&b));
    let wildcard = version
        .split('.')
        .any(|part| part.eq_ignore_ascii_case("x"));
    starts_with_number
        && version_chars
        && !wildcard
        && (kind != Kind::Npm
            || version.split(['-', '+']).next().is_some_and(|core| {
                let parts: Vec<_> = core.split('.').collect();
                parts.len() == 3
                    && parts
                        .iter()
                        .all(|part| !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()))
            }))
}

fn encode(text: &str) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    for b in text.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'.' | b'-' | b'_' | b'~' => {
                out.push(char::from(b))
            }
            _ => write!(out, "%{b:02X}").expect("writing a string"),
        }
    }
    out
}

fn maven_namespace(package: &str) -> Option<&'static str> {
    let (group, name) = package.split_once('/')?;
    Some(match (group, name) {
        ("org.bouncycastle", name) if name.starts_with("bcprov-") => "org.bouncycastle",
        ("org.bouncycastle", name) if name.starts_with("bcpkix-") => "org.bouncycastle",
        ("org.bouncycastle", name) if name.starts_with("bcpg-") => "org.bouncycastle",
        ("org.bouncycastle", name) if name.starts_with("bctls-") => "org.bouncycastle",
        ("org.conscrypt", name) if name.starts_with("conscrypt-") => "org.conscrypt",
        ("com.google.crypto.tink", "tink" | "tink-android") => "com.google.crypto.tink",
        ("org.mindrot", "jbcrypt") => "org.mindrot.jbcrypt",
        ("de.mkammerer", "argon2-jvm" | "argon2-jvm-nolibs") => "de.mkammerer.argon2",
        ("com.password4j", "password4j") => "com.password4j",
        ("org.jasypt", "jasypt" | "jasypt-spring31" | "jasypt-hibernate4") => "org.jasypt",
        ("org.jose4j", "jose4j") | ("org.bitbucket.b_c", "jose4j") => "org.jose4j",
        ("io.jsonwebtoken", "jjwt" | "jjwt-api" | "jjwt-impl") => "io.jsonwebtoken",
        ("com.nimbusds", "nimbus-jose-jwt") => "com.nimbusds.jose",
        ("com.auth0", "java-jwt") => "com.auth0.jwt",
        ("at.favre.lib", "bcrypt") => "at.favre.lib.crypto.bcrypt",
        _ => return None,
    })
}

fn maven_class(package: &str, class: &str) -> bool {
    let Some(namespace) = maven_namespace(package) else {
        return false;
    };
    let Some(rest) = class
        .strip_prefix(namespace)
        .and_then(|rest| rest.strip_prefix('.'))
    else {
        return false;
    };
    let (group, artifact) = package.split_once('/').unwrap_or_default();
    let family = rest.split('.').next().unwrap_or_default();
    match (group, artifact) {
        // These package families come from the published JAR entries.
        ("org.bouncycastle", name) if name.starts_with("bcprov-") => {
            matches!(
                family,
                "crypto" | "jcajce" | "jce" | "math" | "pqc" | "x509"
            )
        }
        ("org.bouncycastle", name) if name.starts_with("bcpkix-") => matches!(
            family,
            "cert"
                | "cmc"
                | "cms"
                | "dvcs"
                | "eac"
                | "est"
                | "its"
                | "mime"
                | "mozilla"
                | "openssl"
                | "operator"
                | "pkcs"
                | "pkix"
                | "tsp"
                | "voms"
        ),
        ("org.bouncycastle", name) if name.starts_with("bcpg-") => {
            matches!(family, "bcpg" | "gpg" | "openpgp")
        }
        ("org.bouncycastle", name) if name.starts_with("bctls-") => {
            matches!(family, "jsse" | "tls")
        }
        ("io.jsonwebtoken", "jjwt-impl") => family == "impl",
        ("io.jsonwebtoken", _) => !matches!(
            family,
            "impl" | "jackson" | "gson" | "orgjson" | "integration"
        ),
        ("org.jasypt", "jasypt") => {
            !family.starts_with("spring") && !family.starts_with("hibernate")
        }
        ("org.jasypt", "jasypt-spring31") => family == "spring31",
        ("org.jasypt", "jasypt-hibernate4") => family == "hibernate4",
        ("com.google.crypto.tink", _) => family != "integration",
        _ => true,
    }
}

fn cargo_module(package: &str) -> std::borrow::Cow<'_, str> {
    match package {
        "md-5" => "md5".into(),
        "rust-argon2" => "argon2".into(),
        name if name.contains('-') => name.replace('-', "_").into(),
        name => name.into(),
    }
}

fn known(kind: Kind, package: &str) -> bool {
    match kind {
        Kind::Npm => super::node::is_library(package),
        Kind::Maven => maven_namespace(package).is_some(),
        Kind::Python => super::python::distribution(package).is_some(),
        Kind::Go => matches!(
            package,
            "golang.org/x/crypto" | "github.com/cloudflare/circl" | "filippo.io/edwards25519"
        ),
        Kind::Cargo => super::rust::is_crypto_crate(&cargo_module(package)),
        Kind::Nuget => [
            "BouncyCastle.Cryptography",
            "Portable.BouncyCastle",
            "BouncyCastle",
            "Sodium.Core",
            "System.Security.Cryptography",
            "System.Security.Cryptography.Algorithms",
            "System.Security.Cryptography.Cng",
            "System.Security.Cryptography.OpenSsl",
        ]
        .iter()
        .any(|known| package.eq_ignore_ascii_case(known)),
        Kind::Composer | Kind::Gem => super::scripts::is_crypto_package(package),
        Kind::Pub => super::dart::is_crypto_package(package),
        // These are only taken from the marks of `native`. Written out here, this
        // program would find them in itself.
        Kind::Native => true,
        Kind::Hex => matches!(package, "jose" | "bcrypt_elixir" | "bcrypt"),
    }
}

#[derive(Default, serde::Serialize, serde::Deserialize)]
pub(super) struct Inventory {
    #[serde(with = "crate::wire::path_keys")]
    by_scope: BTreeMap<String, BTreeSet<Claim>>,
    #[serde(with = "crate::wire::paths")]
    workspaces: BTreeSet<String>,
    declarations: usize,
    #[serde(with = "crate::wire::path_keys")]
    cargo_locks: BTreeMap<String, BTreeMap<String, BTreeSet<LockedPackage>>>,
    lock_packages: usize,
    imports: BTreeMap<Kind, BTreeSet<String>>,
    read_sources: BTreeSet<Kind>,
    partial_sources: BTreeSet<Kind>,
    /// By file, then by line and what the use is called there.
    #[serde(rename = "java_types", with = "crate::wire::path_keys")]
    resolved_types: BTreeMap<String, Calls>,
    #[serde(with = "crate::wire::path_keys")]
    ssl_links: BTreeMap<String, String>,
}

/// The library types that each of these can be.
#[derive(Default, serde::Serialize, serde::Deserialize)]
struct Calls(
    #[serde(with = "crate::wire::pairs")] BTreeMap<(Option<u32>, String), BTreeSet<String>>,
);

#[derive(Eq, Ord, PartialEq, PartialOrd, serde::Serialize, serde::Deserialize)]
struct LockedPackage {
    version: String,
    #[serde(with = "crate::wire::path")]
    from: String,
}

pub(super) fn cargo_lock(into: &mut Cryptography, file: &File, text: &str) -> bool {
    toml::locked(text, |name, version, source, line| {
        if !known(Kind::Cargo, name)
            || !matches!(
                source,
                "registry+https://github.com/rust-lang/crates.io-index"
                    | "registry+sparse+https://index.crates.io/"
            )
            || !concrete(version, Kind::Cargo)
        {
            return;
        }
        if into.libraries.lock_packages >= MAX_LOCK_PACKAGES {
            if into.libraries.lock_packages == MAX_LOCK_PACKAGES {
                into.missed(file.path, "has more locked packages than could be read");
                into.libraries.lock_packages += 1;
            }
            return;
        }
        let scope = parent(file.path);
        let cost = name.len() + version.len() + scope.len() + file.path.len() + 256;
        if file.budget.spend(cost).is_none() || !into.keep(cost) {
            into.missed(file.path, SPENT);
            return;
        }
        if into.is_source {
            add(
                into,
                file,
                Kind::Cargo,
                name,
                version,
                scope,
                Origin::Locked(line),
            );
        }
        into.libraries.lock_packages += 1;
        into.libraries
            .cargo_locks
            .entry(shown(scope))
            .or_default()
            .entry(shown(name))
            .or_default()
            .insert(LockedPackage {
                version: shown(version),
                from: shown(file.path),
            });
    })
}

enum Attribution<'a> {
    Package(&'a Claim),
    NoMetadata,
    Uncertain,
}

pub(super) fn own_source(path: &str) -> bool {
    !path.contains("!/")
        && !path.split('/').skip(1).any(|part| {
            matches!(
                part,
                "node_modules" | "vendor" | "site-packages" | "dist-packages" | ".venv" | "target"
            )
        })
}

fn language(path: &str) -> Option<Kind> {
    if !own_source(path)
        || matches!(
            path.rsplit('/').next(),
            Some("build.gradle.kts" | "settings.gradle.kts")
        )
    {
        return None;
    }
    Some(match path.rsplit_once('.')?.1 {
        "js" | "mjs" | "cjs" | "jsx" | "ts" | "tsx" | "mts" | "cts" => Kind::Npm,
        "py" | "pyw" => Kind::Python,
        "java" | "kt" | "kts" => Kind::Maven,
        "rs" => Kind::Cargo,
        _ => return None,
    })
}

pub(super) fn import(into: &mut Cryptography, file: &File, kind: Kind, name: &str) {
    if !own_source(file.path) || name.is_empty() || name.len() > MAX_NAME {
        return;
    }
    let name = match kind {
        Kind::Npm => npm_package(name),
        Kind::Python => name.split('.').next().unwrap_or_default(),
        _ => name,
    };
    if file.budget.spend(name.len() + 1).is_none() {
        into.missed(file.path, SPENT);
        return;
    }
    if into
        .libraries
        .imports
        .get(&kind)
        .is_some_and(|imports| imports.contains(name))
    {
        return;
    }
    if into.keep(name.len() + 64) {
        into.libraries
            .imports
            .entry(kind)
            .or_default()
            .insert(shown(name));
    } else {
        into.missed(file.path, SPENT);
    }
}

pub(super) fn java_type(into: &mut Cryptography, budget: &Budget, place: &Occurrence, class: &str) {
    resolved_type(into, budget, place, &place.symbol, &class.replace('/', "."));
}

/// Keep the qualified owner separately from the short call symbol in reports.
pub(super) fn resolved_type(
    into: &mut Cryptography,
    budget: &Budget,
    place: &Occurrence,
    symbol: &str,
    class: &str,
) {
    if !class.contains('.') {
        return;
    }
    let size = place.location.len() + symbol.len() + class.len() + 128;
    if budget.spend(size).is_none() || !into.keep(size) {
        into.missed(&place.location, SPENT);
        return;
    }
    into.libraries
        .resolved_types
        .entry(shown(&place.location))
        .or_default()
        .0
        .entry((place.line, shown(symbol)))
        .or_default()
        .insert(shown(class));
}

pub(super) fn add(
    into: &mut Cryptography,
    file: &File,
    kind: Kind,
    package: &str,
    version: &str,
    scope: &str,
    origin: Origin,
) {
    add_named(into, file, kind, (package, ""), version, scope, origin);
}

fn add_named(
    into: &mut Cryptography,
    file: &File,
    kind: Kind,
    (package, module): (&str, &str),
    version: &str,
    scope: &str,
    origin: Origin,
) {
    if package.is_empty()
        || !package
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/.@_-".contains(&b))
        || package
            .split('/')
            .any(|part| part.is_empty() || matches!(part, "." | ".."))
        || !known(kind, package)
    {
        return;
    }
    if origin.declared() {
        let direct_lock = into.is_source && matches!(origin, Origin::Locked(_));
        if (!own_source(file.path) || (!file.path.contains('/') && !direct_lock))
            && !version.starts_with("npm:")
        {
            return;
        }
        if into.libraries.declarations >= MAX_DECLARATIONS {
            if into.libraries.declarations == MAX_DECLARATIONS {
                into.missed(
                    file.path,
                    "has more dependency declarations than could be read",
                );
                into.libraries.declarations += 1;
            }
            return;
        }
        into.libraries.declarations += 1;
    }
    if package.len() > MAX_NAME
        || module.len() > MAX_NAME
        || scope.len() > MAX_NAME
        || version.len() > MAX_NAME
        || file
            .budget
            .spend(scope.len() + package.len() + module.len() + version.len() + 1)
            .is_none()
        || !into.keep(
            scope.len() + package.len() + module.len() + version.len() + file.path.len() + 256,
        )
    {
        into.missed(file.path, "has more library metadata than could be kept");
        return;
    }
    let suffix = match origin {
        Origin::GoBuild => " (Go build information)",
        Origin::Auditable => " (.dep-v0)",
        Origin::Assembly => " (assembly metadata)",
        Origin::Banner => " (version text)",
        _ => "",
    };
    let version = if version.contains("://") { "" } else { version };
    let claim = Claim {
        kind,
        package: shown(package),
        module: shown(module),
        version: shown(version),
        path: shown(&format!("{}{suffix}", file.path)),
        origin,
    };
    into.libraries
        .by_scope
        .entry(shown(scope))
        .or_default()
        .insert(claim);
}

type Locations<'a> = BTreeSet<(&'a str, Option<u32>)>;

#[derive(Default)]
struct Matches<'a> {
    used: BTreeMap<&'a Claim, BTreeSet<String>>,
    inferred: BTreeMap<Claim, BTreeSet<String>>,
    calls: BTreeMap<&'a Claim, Locations<'a>>,
}

impl Inventory {
    /// Takes what a layer has. `None` if the artifact would be past a limit, which
    /// is then reported by the walk that reads one file after the other.
    pub(super) fn absorb(&mut self, other: Self) -> Option<()> {
        let Self {
            by_scope,
            workspaces,
            declarations,
            cargo_locks,
            lock_packages,
            imports,
            read_sources,
            partial_sources,
            resolved_types,
            ssl_links,
        } = other;
        self.declarations += declarations;
        self.lock_packages += lock_packages;
        if self.declarations > MAX_DECLARATIONS
            || self.lock_packages > MAX_LOCK_PACKAGES
            || self.workspaces.len() + workspaces.len() > MAX_WORKSPACE_MEMBERS
        {
            return None;
        }
        self.workspaces.extend(workspaces);
        for (scope, claims) in by_scope {
            self.by_scope.entry(scope).or_default().extend(claims);
        }
        for (scope, packages) in cargo_locks {
            let known = self.cargo_locks.entry(scope).or_default();
            for (name, versions) in packages {
                known.entry(name).or_default().extend(versions);
            }
        }
        for (kind, names) in imports {
            self.imports.entry(kind).or_default().extend(names);
        }
        self.read_sources.extend(read_sources);
        self.partial_sources.extend(partial_sources);
        for (path, calls) in resolved_types {
            let known = &mut self.resolved_types.entry(path).or_default().0;
            for (call, types) in calls.0 {
                known.entry(call).or_default().extend(types);
            }
        }
        self.ssl_links.extend(ssl_links);
        Some(())
    }

    fn cargo_version(&self, claim: &Claim) -> Option<&LockedPackage> {
        if claim.kind != Kind::Cargo
            || !claim.origin.declared()
            || matches!(claim.origin, Origin::Locked(_) | Origin::Unresolved)
        {
            return None;
        }
        let scope = parent(&claim.path);
        let root = scope.split('/').next().unwrap_or_default();
        let lock = self
            .cargo_locks
            .get(scope)
            .or_else(|| self.cargo_locks.get(root))?;
        let versions = lock.get(&claim.package)?;
        let package = versions.first().filter(|_| versions.len() == 1)?;
        // A lockfile may be stale. Only use a resolved version consistent
        // with the manifest's simple release requirement.
        toml::matches_release(&claim.version, &package.version).then_some(package)
    }

    pub(super) fn read_source(&mut self, path: &str) {
        self.read_sources.extend(language(path));
    }

    pub(super) fn partial_source(&mut self, path: &str) {
        self.partial_sources.extend(language(path));
    }

    fn imported(&self, claim: &Claim, work: &Budget) -> Option<bool> {
        let imports = self.imports.get(&claim.kind);
        if claim.kind == Kind::Maven {
            for name in imports.into_iter().flatten() {
                work.spend(name.len() + 1)?;
                if maven_class(&claim.package, name)
                    || maven_namespace(&claim.package) == Some(name.as_str())
                {
                    return Some(true);
                }
            }
            return Some(false);
        }
        let name = match claim.kind {
            Kind::Cargo => claim.crate_module(),
            Kind::Python => super::python::distribution(&claim.package)
                .unwrap_or("")
                .into(),
            _ => claim.package.as_str().into(),
        };
        Some(imports.is_some_and(|imports| imports.contains(name.as_ref())))
    }

    fn attribute<'a>(
        &'a self,
        findings: &'a BTreeMap<Algorithm, Finding>,
        projects: &BTreeSet<&str>,
        work: &Budget,
        places_of: fn(&Finding) -> &Places,
        matches: &mut Matches<'a>,
    ) -> Option<String> {
        for (algorithm, finding) in findings {
            let places = places_of(finding);
            if places.all.is_empty() {
                continue;
            }
            let kind = if algorithm.primitive.is_some() {
                "algorithm"
            } else {
                "protocol"
            };
            let reference = crate::cyclonedx::reference_of(
                &json!({"kind": kind, "name": algorithm.full_name()}),
                // Only keys are told apart by their artifact.
                0,
            );
            for (place, _) in places.all.keys().filter(|(place, _)| {
                !matches!(place.evidence, Evidence::Config | Evidence::Certificate)
            }) {
                let Some(claims) = self.at(place, work, projects) else {
                    return Some(shown(&place.location));
                };
                match claims {
                    Attribution::Package(claim) => {
                        if matches!(claim.origin, Origin::Locked(_)) {
                            let seen = matches.calls.entry(claim).or_default();
                            if seen.len() < 128 && work.spend(place.location.len() + 32).is_some() {
                                seen.insert((&place.location, place.line));
                            } else {
                                return Some(shown(&place.location));
                            }
                        }
                        matches
                            .used
                            .entry(claim)
                            .or_default()
                            .insert(reference.clone());
                    }
                    Attribution::NoMetadata => {
                        if let Some(claim) = observed(place) {
                            matches
                                .inferred
                                .entry(claim)
                                .or_default()
                                .insert(reference.clone());
                        }
                    }
                    Attribution::Uncertain => {}
                }
            }
        }
        None
    }

    pub(super) fn report(
        &mut self,
        findings: &BTreeMap<Algorithm, Finding>,
    ) -> (Vec<Value>, Option<String>) {
        for claims in self.by_scope.values_mut() {
            locks::reconcile(claims);
        }
        let mut matches = Matches::default();
        let work = Budget::of(32 << 20);
        let mut unread = None;
        let mut projects = BTreeSet::new();
        'scopes: for (scope, claims) in &self.by_scope {
            if !claims.iter().any(|claim| claim.origin.declared()) {
                continue;
            }
            if !scope.contains('/') || self.workspaces.contains(scope) {
                projects.insert(scope.as_str());
                continue;
            }
            for pattern in &self.workspaces {
                if work.spend(pattern.len() + scope.len() + 1).is_none() {
                    unread = claims.first().map(|claim| claim.path.clone());
                    break 'scopes;
                }
                if workspace::matches(pattern, scope) {
                    projects.insert(scope.as_str());
                    break;
                }
            }
        }
        if let Some(path) = self.attribute(
            findings,
            &projects,
            &work,
            |finding| &finding.places,
            &mut matches,
        ) {
            unread = Some(path);
        }
        let mut unused = BTreeSet::new();
        let used_packages: BTreeSet<_> = matches
            .used
            .keys()
            .filter(|claim| !claim.origin.declared())
            .map(|&claim| (claim.kind, claim.package.as_str()))
            .collect();
        for claim in projects
            .iter()
            .copied()
            .filter_map(|scope| self.by_scope.get(scope))
            .flatten()
            .filter(|claim| claim.origin.declared() && claim.origin != Origin::Alias)
        {
            if matches.used.contains_key(claim)
                || used_packages.contains(&(claim.kind, claim.package.as_str()))
            {
                continue;
            }
            let Some(imported) = self.imported(claim, &work) else {
                unread.get_or_insert_with(|| claim.path.clone());
                break;
            };
            if imported && !matches!(claim.origin, Origin::Locked(_) | Origin::Unresolved) {
                continue;
            }
            if !imported
                && !claim.version.starts_with("npm:")
                && self.read_sources.contains(&claim.kind)
                && !self.partial_sources.contains(&claim.kind)
            {
                unused.insert(claim);
            }
            matches.used.entry(claim).or_default();
        }
        let native_places: [fn(&Finding) -> &Places; 2] =
            [|finding| &finding.aot_places, |finding| &finding.cng_places];
        for places_of in native_places {
            if let Some(path) = self.attribute(
                findings,
                &projects,
                &Budget::of(8 << 20),
                places_of,
                &mut matches,
            ) {
                unread.get_or_insert(path);
            }
        }
        let Matches {
            mut used,
            calls,
            inferred,
        } = matches;
        unused.retain(|claim| used.get(claim).is_some_and(BTreeSet::is_empty));
        // A reviewed native version can identify the library without a call.
        // Keep the actual provided algorithms, if any, independent of that fact.
        for claim in self.by_scope.values().flatten() {
            if work.spend(32).is_none() {
                unread.get_or_insert_with(|| claim.path.clone());
                break;
            }
            if claim.kind == Kind::Native
                && claim.origin == Origin::Banner
                && pq::reviewed(&claim.package, &claim.version).is_some()
            {
                used.entry(claim).or_default();
            }
        }
        let report = used
            .iter()
            .map(|(claim, assets)| (*claim, assets))
            .chain(inferred.iter())
            .map(|(claim, assets)| {
                let mut component = claim.component(unused.contains(claim));
                if let Origin::Locked(line) = claim.origin {
                    let mut places = vec![json!({"location":claim.path,"line":line})];
                    for &(path, line) in calls.get(claim).into_iter().flatten() {
                        let mut place = json!({"location":path});
                        if let Some(line) = line {
                            place["line"] = json!(line);
                        }
                        places.push(place);
                    }
                    component["evidence"] = json!({"occurrences":places});
                    let status = if assets.is_empty() {
                        "named-only"
                    } else {
                        "named-and-used"
                    };
                    component["properties"]
                        .as_array_mut()
                        .unwrap()
                        .push(json!({"name":"oyzu-cbom:lock-status","value":status}));
                }
                if let Some(package) = self.cargo_version(claim) {
                    component["version"] = json!(package.version);
                    component["purl"] = json!(format!(
                        "pkg:cargo/{}@{}",
                        encode(&claim.package),
                        encode(&package.version)
                    ));
                    if let Some(properties) = component["properties"].as_array_mut() {
                        properties
                            .push(json!({"name": "oyzu-cbom:version-from", "value": package.from}));
                    }
                }
                pq::annotate(claim, &mut component);
                json!({
                    "component": component,
                    "provides": assets,
                })
            })
            .collect();
        (report, unread)
    }

    fn at(
        &self,
        place: &Occurrence,
        work: &Budget,
        projects: &BTreeSet<&str>,
    ) -> Option<Attribution<'_>> {
        if let Some(peer) = self.native_peer(&place.location, work)? {
            return Some(Attribution::Package(peer));
        }
        let npm = npm_symbol(place);
        let owner_kind = match place.location.rsplit_once('.').map(|(_, ext)| ext) {
            Some("java" | "kt" | "kts" | "class") => Some(Kind::Maven),
            Some("cs" | "vb") => Some(Kind::Nuget),
            _ => None,
        };
        let class = if owner_kind.is_some() {
            self.resolved_types
                .get(&shown(&place.location))
                .and_then(|calls| calls.0.get(&(place.line, shown(&place.symbol))))
                .filter(|types| types.len() == 1)
                .and_then(|types| types.first())
        } else {
            None
        };
        let containing_jar = place
            .location
            .rsplit_once("!/")
            .map(|(archive, _)| &place.location[..archive.len() + 1]);
        let calls_it = |claim: &Claim| {
            claim.called(place)
                || owner_kind == Some(claim.kind)
                    && class.is_some_and(|class| match claim.kind {
                        Kind::Maven => maven_class(&claim.package, class),
                        Kind::Nuget => {
                            claim
                                .package
                                .eq_ignore_ascii_case("BouncyCastle.Cryptography")
                                && below(class, "Org.BouncyCastle", ".")
                        }
                        _ => false,
                    })
        };
        let mut scope = place.location.as_str();
        // A manifest closer to the use asks for the library, and is not a part of
        // the project. What the project asks for is not what is used here.
        let mut is_apart = false;
        loop {
            work.spend(scope.len() + 1)?;
            if let Some(npm) = npm {
                let installed = format!("{scope}/node_modules/{npm}");
                if let Some(package) = self.installed(&installed, Kind::Npm, npm, work)? {
                    return Some(Attribution::Package(package));
                }
            }
            let mut calls = Vec::new();
            let mut owners = Vec::new();
            for claim in self.by_scope.get(scope).into_iter().flatten() {
                work.spend(place.symbol.len() + place.location.len() + 1)?;
                if claim.origin == Origin::Alias && npm == Some(claim.package.as_str()) {
                    return Some(Attribution::Uncertain);
                }
                if claim.origin.declared() && !projects.contains(scope) {
                    is_apart |= calls_it(claim);
                    continue;
                }
                if claim.origin.declared() && is_apart {
                    continue;
                }
                if claim.origin == Origin::Unresolved && calls_it(claim) {
                    return Some(Attribution::Uncertain);
                }
                if claim.origin.declared()
                    && claim.kind == Kind::Cargo
                    && !matches!(claim.origin, Origin::Locked(_))
                    && self.cargo_version(claim).is_none()
                {
                    continue;
                }
                if claim.kind == Kind::Maven
                    && !claim.origin.declared()
                    && containing_jar != Some(scope)
                {
                    continue;
                }
                if calls_it(claim) {
                    calls.push(claim);
                }
                if claim.owns(scope, place) {
                    owners.push(claim);
                }
            }
            // Within one scope, a concrete package takes precedence over a declaration.
            if calls.iter().any(|claim| !claim.origin.declared()) {
                calls.retain(|claim| !claim.origin.declared());
            }
            if calls.iter().any(|claim| claim.origin == Origin::Package) {
                calls.retain(|claim| claim.origin != Origin::Manifest);
            }
            if !owners.is_empty() || !calls.is_empty() {
                let matches = if calls.is_empty() { owners } else { calls };
                // An occurrence that names only a namespace cannot choose between
                // packages or versions that use it in the same scope.
                let Some(claim) = matches.first().filter(|_| matches.len() == 1).copied() else {
                    return Some(Attribution::Uncertain);
                };
                if claim.kind == Kind::Maven && claim.origin.declared() {
                    let mut ancestor = parent(scope);
                    while !ancestor.is_empty() {
                        work.spend(ancestor.len() + 1)?;
                        if projects.contains(ancestor) {
                            for other in self.by_scope.get(ancestor).into_iter().flatten() {
                                work.spend(other.package.len() + place.symbol.len() + 1)?;
                                if other.kind == Kind::Maven
                                    && other.origin.declared()
                                    && calls_it(other)
                                {
                                    return Some(Attribution::Uncertain);
                                }
                            }
                        }
                        ancestor = parent(ancestor);
                    }
                }
                if claim.origin == Origin::Assembly {
                    if let Some((archive, _)) = scope.rsplit_once(".nupkg!/") {
                        let package_scope = &scope[..archive.len() + ".nupkg!".len()];
                        if let Some(package) =
                            self.installed(package_scope, Kind::Nuget, &claim.package, work)?
                        {
                            return Some(Attribution::Package(package));
                        }
                    }
                }
                return Some(Attribution::Package(claim));
            }
            match scope.rsplit_once('/') {
                Some((parent, _)) => scope = parent,
                None => return Some(Attribution::NoMetadata),
            }
        }
    }

    fn installed(
        &self,
        scope: &str,
        kind: Kind,
        name: &str,
        work: &Budget,
    ) -> Option<Option<&Claim>> {
        let mut found = None;
        for claim in self.by_scope.get(scope).into_iter().flatten() {
            work.spend(name.len() + claim.package.len() + 1)?;
            if claim.origin != Origin::Package || claim.kind != kind {
                continue;
            }
            let matches = if kind == Kind::Nuget {
                claim.package.eq_ignore_ascii_case(name)
            } else {
                claim.package == name
            };
            if matches && found.replace(claim).is_some() {
                return Some(None);
            }
        }
        Some(found)
    }

    fn native_peer(&self, path: &str, work: &Budget) -> Option<Option<&Claim>> {
        let Some((scope, file)) = path.rsplit_once('/') else {
            return Some(None);
        };
        if !is_ssl(file) {
            return Some(None);
        }
        let linked = self.ssl_links.get(path);
        let own = self
            .by_scope
            .get(path)
            .into_iter()
            .flatten()
            .find(|claim| claim.kind == Kind::Native);
        if own.is_some_and(|claim| claim.package != "OpenSSL") || linked.is_none() && own.is_none()
        {
            return Some(None);
        }
        let prefix = format!("{scope}/libcrypto");
        let mut found = None;
        for (sibling, claims) in self.by_scope.range(prefix.clone()..) {
            let Some(tail) = sibling.strip_prefix(&prefix) else {
                break;
            };
            work.spend(sibling.len() + 1)?;
            if tail.contains('/') {
                continue;
            }
            for claim in claims {
                work.spend(claim.version.len() + 1)?;
                if claim.kind == Kind::Native
                    && claim.origin == Origin::Banner
                    && claim.package == "OpenSSL"
                    && !claim.version.is_empty()
                    && found.replace((sibling, claim)).is_some()
                {
                    return Some(None);
                }
            }
        }
        let found = found.and_then(|(sibling, claim)| {
            let same_link =
                linked.is_none_or(|link| sibling.rsplit('/').next() == Some(link.as_str()));
            let same_version =
                own.is_none_or(|own| own.version.is_empty() || own.version == claim.version);
            (same_link && same_version).then_some(claim)
        });
        Some(found)
    }
}

fn npm_symbol(place: &Occurrence) -> Option<&str> {
    let path = place.location.trim_end_matches(".gz");
    let extension = path.rsplit_once('.')?.1;
    if !matches!(
        extension,
        "js" | "mjs" | "cjs" | "jsx" | "ts" | "tsx" | "mts" | "cts" | "html" | "vue" | "svelte"
    ) {
        return None;
    }
    let symbol = place.symbol.trim_matches('"');
    symbol
        .rmatch_indices('.')
        .map(|(end, _)| &symbol[..end])
        .chain([symbol])
        .map(npm_package)
        .find(|package| known(Kind::Npm, package))
}

fn npm_package(name: &str) -> &str {
    let scope = usize::from(name.starts_with('@'));
    name.match_indices('/')
        .nth(scope)
        .map_or(name, |(end, _)| &name[..end])
}

fn observed(place: &Occurrence) -> Option<Claim> {
    let symbol = place.symbol.as_str();
    let name = |kind, package: &str| known(kind, package).then_some(kind);
    let (kind, package) = if let Some(package) = npm_symbol(place) {
        (Kind::Npm, package)
    } else if let Some((package, _)) = symbol
        .strip_prefix("package:")
        .and_then(|path| path.split_once('/'))
    {
        (name(Kind::Pub, package)?, package)
    } else {
        let package = [
            "golang.org/x/crypto",
            "github.com/cloudflare/circl",
            "filippo.io/edwards25519",
        ]
        .into_iter()
        .find(|package| below(symbol, package, "/"))?;
        (Kind::Go, package)
    };
    Some(Claim {
        kind,
        package: shown(package),
        module: String::new(),
        version: String::new(),
        path: String::new(),
        origin: Origin::Observed,
    })
}

pub(super) fn parent(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(parent, _)| parent)
}

pub(super) use manifests::read;

fn is_ssl(name: &str) -> bool {
    ["libssl.", "libssl-"]
        .iter()
        .any(|start| name.starts_with(start))
}

pub(super) fn native_links<'a>(
    into: &mut Cryptography,
    file: &File,
    names: impl Iterator<Item = &'a str>,
) {
    if !is_ssl(file.name()) {
        return;
    }
    let mut crypto = names
        .map(|name| name.rsplit(['/', '\\']).next().unwrap_or(name))
        .filter(|name| name.starts_with("libcrypto.") || name.starts_with("libcrypto-"));
    let Some(name) = crypto.next().filter(|_| crypto.next().is_none()) else {
        return;
    };
    if file
        .budget
        .spend(file.path.len() + name.len() + 1)
        .is_none()
        || !into.keep(file.path.len() + name.len() + 96)
    {
        into.missed(file.path, SPENT);
        return;
    }
    into.libraries
        .ssl_links
        .insert(shown(file.path), shown(name));
}

pub(super) fn go_build(into: &mut Cryptography, file: &File, modules: &str) {
    if file.budget.spend(modules.len()).is_none() {
        into.missed(file.path, SPENT);
        return;
    }
    let mut lines = modules.lines().peekable();
    while let Some(line) = lines.next() {
        let Some(line) = line.strip_prefix("dep\t") else {
            continue;
        };
        let mut fields = line.split('\t');
        let Some(package) = fields.next() else {
            continue;
        };
        let version = fields.next().unwrap_or_default();
        let version = if lines.peek().is_some_and(|line| line.starts_with("=>\t")) {
            ""
        } else {
            version
        };
        add(
            into,
            file,
            Kind::Go,
            package,
            version,
            file.path,
            Origin::GoBuild,
        );
    }
}

pub(super) fn native(into: &mut Cryptography, file: &File) {
    let name = file.name();
    if !matches!(name, "openssl" | "openssl.exe")
        && !["libcrypto.", "libcrypto-", "libssl.", "libssl-"]
            .iter()
            .any(|start| name.starts_with(start))
    {
        return;
    }
    let marks = mark(&super::native::LIBRARY_MARKS);
    let marks = std::str::from_utf8(&marks).expect("fixed ASCII marks");
    let marks: Vec<_> = marks.split('\n').take(6).collect();
    let search = aho_corasick::AhoCorasick::new(&marks).expect("fixed version prefixes");
    let mut names = BTreeSet::new();
    let mut versions = BTreeSet::new();
    for found in search.find_iter(file.bytes) {
        if file.budget.spend(48).is_none() {
            into.missed(file.path, SPENT);
            return;
        }
        let mark = marks[found.pattern().as_usize()];
        let (name, _) = mark.split_once(' ').unwrap_or((mark, ""));
        let bytes = &file.bytes[found.start() + name.len()..];
        let bytes = &bytes[..bytes.len().min(48)];
        let text = std::str::from_utf8(bytes.split(|b| *b == 0).next().unwrap_or_default())
            .unwrap_or_default();
        let version = text.split_whitespace().next().filter(|version| {
            concrete(version, Kind::Native) && version.bytes().filter(|b| *b == b'.').count() >= 2
        });
        if name == "OpenSSL" && version.is_none() {
            continue;
        }
        names.insert(name);
        if let Some(version) = version {
            versions.insert(version);
        }
        if names.len() > 1 {
            return;
        }
    }
    let Some(package) = names.first().copied() else {
        return;
    };
    let version = if versions.len() == 1 {
        versions.first().copied().unwrap_or_default()
    } else {
        ""
    };
    add(
        into,
        file,
        Kind::Native,
        package,
        version,
        file.path,
        Origin::Banner,
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(super) fn claim(kind: Kind, package: &str, version: &str, origin: Origin) -> Claim {
        Claim {
            kind,
            package: package.to_owned(),
            module: String::new(),
            version: version.to_owned(),
            path: "metadata".to_owned(),
            origin,
        }
    }

    fn place(location: &str, symbol: &str) -> Occurrence {
        Occurrence {
            evidence: Evidence::DependencyCall,
            location: location.to_owned(),
            line: None,
            symbol: symbol.to_owned(),
            caller: None,
            source: None,
        }
    }

    #[test]
    fn native_library_identity_comes_from_its_banner() {
        for (bytes, expected) in [
            (&b"LibreSSL 2.7.5\0"[..], Some(("LibreSSL", "2.7.5"))),
            (&b"BoringSSL\0"[..], Some((concat!("Boring", "SSL"), ""))),
            (&b"AWS-LC 1.59.0\0"[..], Some(("AWS-LC", "1.59.0"))),
            (&b"OpenSSL 3.0.13\0"[..], Some(("OpenSSL", "3.0.13"))),
            (&b"ordinary library data"[..], None),
        ] {
            let mut into = Cryptography::default();
            let budget = Budget::of(1 << 20);
            let file = File {
                path: "root/libcrypto.so",
                bytes,
                budget: &budget,
            };
            native(&mut into, &file);
            let found = into.libraries.by_scope.values().flatten().next();
            assert_eq!(
                found.map(|c| (c.package.as_str(), c.version.as_str())),
                expected
            );
        }
    }

    #[test]
    fn maven_coordinates_distinguish_adjacent_java_packages() {
        let implementation = place(
            "app.jar!/io/jsonwebtoken/impl/DefaultJwtSigner.class",
            "sign",
        );
        let api = claim(
            Kind::Maven,
            "io.jsonwebtoken/jjwt-api",
            "0.11.5",
            Origin::Package,
        );
        let own = claim(
            Kind::Maven,
            "io.jsonwebtoken/jjwt-impl",
            "0.11.5",
            Origin::Package,
        );
        assert!(!api.called(&implementation));
        assert!(own.called(&implementation));
        for (package, location) in [
            ("org.bouncycastle/bcprov-jdk18on", "app.jar!/org/bouncycastle/cms/CMSSignedData.class"),
            ("com.google.crypto.tink/tink", "app.jar!/com/google/crypto/tink/integration/awskms/AwsKmsClient.class"),
            ("org.jasypt/jasypt", "app.jar!/org/jasypt/spring31/properties/EncryptablePropertyPlaceholderConfigurer.class"),
        ] {
            assert!(!claim(Kind::Maven, package, "1", Origin::Package).called(&place(location, "read")));
        }
    }

    #[test]
    fn cargo_coordinates_supply_the_crate_name() {
        for (package, symbol) in [
            ("md-5", "md5::Md5::new"),
            ("rust-argon2", "argon2::hash_encoded"),
        ] {
            let place = place("program", symbol);
            assert!(claim(Kind::Cargo, package, "1", Origin::Auditable).called(&place));
            assert!(observed(&place).is_none());
        }
    }

    #[test]
    fn cargo_folders_name_one_crate_and_one_version() {
        let old = claim(Kind::Cargo, "aes", "0.7.5", Origin::Auditable);
        let new = claim(Kind::Cargo, "aes", "0.8.4", Origin::Auditable);
        let unversioned = claim(Kind::Cargo, "aes", "", Origin::Auditable);
        let own = place("program", "aes-0.8.4/src/soft.rs");
        assert!(new.called(&own) && unversioned.called(&own) && !old.called(&own));
        let other = place("program", "aes-gcm-0.10.3/src/lib.rs");
        assert!(!new.called(&other) && !unversioned.called(&other));
        assert!(claim(Kind::Cargo, "aes-gcm", "0.10.3", Origin::Auditable).called(&other));
    }

    #[test]
    fn assembly_identity_has_its_own_version_property() {
        let component = claim(
            Kind::Nuget,
            "System.Security.Cryptography",
            "8.0.0.0",
            Origin::Assembly,
        )
        .component(true);
        assert!(component.get("version").is_none());
        assert_eq!(
            component["properties"][0]["name"],
            "oyzu-cbom:assembly-version"
        );
        assert_eq!(component["properties"][0]["value"], "8.0.0.0");
    }

    #[test]
    fn openssl_parts_share_an_unambiguous_folder_identity() {
        let root = "image.tar!/layer-a!/usr/lib";
        let ssl = format!("{root}/libssl.so.3");
        let crypto = format!("{root}/libcrypto.so.3");
        let mut inventory = Inventory::default();
        inventory
            .by_scope
            .entry(ssl.clone())
            .or_default()
            .insert(claim(Kind::Native, "OpenSSL", "", Origin::Banner));
        inventory.by_scope.entry(crypto).or_default().insert(claim(
            Kind::Native,
            "OpenSSL",
            "3.0.13",
            Origin::Banner,
        ));
        inventory
            .by_scope
            .entry("image.tar!/layer-b!/usr/lib/libcrypto.so.3".into())
            .or_default()
            .insert(claim(Kind::Native, "OpenSSL", "3.2.2", Origin::Banner));
        let work = Budget::of(1 << 20);
        let place = place(&ssl, "SSL_CTX_new");
        let projects = BTreeSet::new();
        let Some(Attribution::Package(package)) = inventory.at(&place, &work, &projects) else {
            panic!("known library");
        };
        assert_eq!(package.version, "3.0.13");

        inventory
            .by_scope
            .entry(format!("{root}/libcrypto.so.4"))
            .or_default()
            .insert(claim(Kind::Native, "OpenSSL", "4.0.0", Origin::Banner));
        let Some(Attribution::Package(package)) = inventory.at(&place, &work, &projects) else {
            panic!("known library");
        };
        assert!(package.version.is_empty());
    }

    #[test]
    fn package_requirements_have_their_own_property() {
        for text in [
            "latest",
            "^4.2.0",
            "npm:other-crypto@1.0.0",
            "${library.version}",
        ] {
            let component = claim(Kind::Npm, "crypto-js", text, Origin::Declared).component(false);
            assert!(component.get("version").is_none());
            assert_eq!(component["properties"][0]["name"], "oyzu-cbom:declared-as");
            assert_eq!(component["properties"][0]["value"], text);
        }
    }

    #[test]
    fn cargo_dependency_subtables_retain_their_requirement() {
        let mut into = Cryptography::default();
        let budget = Budget::of(1 << 20);
        read(
            &mut into,
            &File {
                path: "project/Cargo.toml",
                bytes: b"[dependencies.sha2]\nversion = '0.10'\n",
                budget: &budget,
            },
        );
        let claim = into
            .libraries
            .by_scope
            .values()
            .flatten()
            .find(|one| one.package == "sha2");
        assert_eq!(claim.map(|one| one.version.as_str()), Some("0.10"));
    }

    #[test]
    fn poetry_alternatives_retain_the_written_versions() {
        let mut into = Cryptography::default();
        let budget = Budget::of(1 << 20);
        read(&mut into, &File {
            path: "project/pyproject.toml",
            bytes: b"[tool.poetry.dependencies]\ncryptography = [\n{ version = '^43' },\n{ version = '^44' },\n]\n",
            budget: &budget,
        });
        let version = &into.libraries.by_scope["project"].first().unwrap().version;
        assert!(version.contains("^43") && version.contains("^44"));
    }
}
