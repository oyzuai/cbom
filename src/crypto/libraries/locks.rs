//! Exact registry versions recorded by package managers. Parse one record at a
//! time. Never use a repository URL, a checksum, or a download path as a version.
use super::{
    add, concrete, known, manifests::unquote, parent, toml, Cryptography, File, Kind, Origin,
    MAX_NAME,
};
use serde::de::IgnoredAny;

const UNREAD: &str = "has a lock file that could not be read completely";
const MAX_ROWS: usize = 500_000;
pub(super) const MAX_LOCK: usize = 32 << 20;

pub(super) fn charge_rows(file: &File, text: &str) -> bool {
    let rows = text.lines().take(MAX_ROWS + 1).count();
    rows <= MAX_ROWS && file.budget.spend(rows * 32).is_some()
}

pub(super) fn read(into: &mut Cryptography, file: &File) -> bool {
    let kind = match file.name() {
        "package-lock.json" | "yarn.lock" | "pnpm-lock.yaml" => Kind::Npm,
        "poetry.lock" | "uv.lock" | "Pipfile.lock" => Kind::Python,
        "Gemfile.lock" => Kind::Gem,
        "composer.lock" => Kind::Composer,
        "packages.lock.json" => Kind::Nuget,
        "go.sum" => Kind::Go,
        "gradle.lockfile" => Kind::Maven,
        "mix.lock" => Kind::Hex,
        _ => return false,
    };
    let Ok(text) = std::str::from_utf8(file.bytes) else {
        into.missed(file.path, UNREAD);
        return true;
    };
    if file.bytes.len() > MAX_LOCK || file.budget.spend(file.bytes.len()).is_none() {
        into.missed(file.path, UNREAD);
        return true;
    }
    let text = text.trim_start_matches('\u{feff}');
    let mut bad = false;
    let mut put = |package: &str, version: &str, line: u32| {
        if package.len() > MAX_NAME
            || (kind == Kind::Composer && !package.contains('/'))
            || (kind == Kind::Gem && package.contains('/'))
            || !known(kind, package)
        {
            return;
        }
        if version.len() > 128 || !concrete(version, kind) {
            bad = true;
            return;
        }
        add(
            into,
            file,
            kind,
            package,
            version,
            parent(file.path),
            Origin::Locked(line),
        );
    };
    let okay = match file.name() {
        "package-lock.json" | "Pipfile.lock" | "composer.lock" | "packages.lock.json" => {
            let mut json = Json {
                rest: text,
                line: 1,
                entries: 0,
                file,
            };
            json.root(kind, &mut put).is_some() && json.rest.trim().is_empty()
        }
        "uv.lock" | "poetry.lock" => {
            charge_rows(file, text)
                && toml::locked(text, |name, version, _, line| put(name, version, line))
        }
        _ => lines(file, text, &mut put),
    };
    if !okay || bad {
        into.missed(file.path, UNREAD);
    }
    true
}

type Put<'a> = dyn FnMut(&str, &str, u32) + 'a;

fn lines(file: &File, text: &str, put: &mut Put<'_>) -> bool {
    let mut active = false;
    let mut yarn: Option<(&str, u32)> = None;
    for (index, row) in text.lines().enumerate() {
        if index >= MAX_ROWS || file.budget.spend(row.len() + 32).is_none() {
            return false;
        }
        let line = index as u32 + 1;
        let item = row.trim();
        if item.is_empty() || item.starts_with('#') {
            continue;
        }
        match file.name() {
            "go.sum" => {
                let mut fields = item.split_ascii_whitespace();
                let (Some(name), Some(version), Some(sum)) =
                    (fields.next(), fields.next(), fields.next())
                else {
                    return false;
                };
                if !sum.starts_with("h1:") || fields.next().is_some() {
                    return false;
                }
                if !version.ends_with("/go.mod") {
                    put(name, version, line);
                }
            }
            "gradle.lockfile" => {
                let Some((coord, _)) = item.split_once('=') else {
                    return false;
                };
                if coord == "empty" {
                    continue;
                }
                let mut parts = coord.split(':');
                let (Some(group), Some(name), Some(version)) =
                    (parts.next(), parts.next(), parts.next())
                else {
                    return false;
                };
                if group.len() + name.len() <= MAX_NAME {
                    put(&format!("{group}/{name}"), version, line);
                }
            }
            "Gemfile.lock" => {
                if !row.starts_with(' ') {
                    active = item == "GEM";
                } else if active && row.starts_with("    ") && !row.starts_with("     ") {
                    if let Some((name, version)) =
                        item.strip_suffix(')').and_then(|s| s.split_once(" ("))
                    {
                        put(name, version, line);
                    }
                }
            }
            "mix.lock" => {
                if let Some((_, rest)) = item.split_once("{:hex,") {
                    let mut parts = rest.split(',').map(str::trim);
                    let (Some(name), Some(version)) = (parts.next(), parts.next()) else {
                        return false;
                    };
                    put(
                        unquote(name.trim_start_matches(':')),
                        unquote(version),
                        line,
                    );
                }
            }
            "pnpm-lock.yaml" => {
                if !row.starts_with(' ') {
                    active = item == "packages:";
                    continue;
                }
                if active && row.starts_with("  ") && !row.starts_with("   ") {
                    let key = unquote(
                        item.split_once(": ")
                            .map_or(item.trim_end_matches(':'), |(key, _)| key),
                    )
                    .trim_start_matches('/');
                    let key = key.split('(').next().unwrap_or_default();
                    if let Some((name, version)) = key
                        .rsplit_once('@')
                        .filter(|(n, _)| !n.is_empty())
                        .or_else(|| key.rsplit_once('/'))
                    {
                        put(name, version.split('_').next().unwrap_or_default(), line);
                    } else {
                        put(key, "", line);
                    }
                }
            }
            "yarn.lock" => {
                if !row.starts_with([' ', '\t']) {
                    if let Some((name, at)) = yarn.take() {
                        put(name, "", at);
                    }
                    let key = unquote(
                        item.trim_end_matches(':')
                            .split(',')
                            .next()
                            .unwrap_or_default(),
                    );
                    yarn = key
                        .get(1..)
                        .and_then(|s| s.find('@'))
                        .map(|n| (&key[..n + 1], line))
                        .or(Some((key, line)));
                } else if let Some(version) = item
                    .strip_prefix("version ")
                    .or_else(|| item.strip_prefix("version: "))
                {
                    if let Some((name, at)) = yarn.take() {
                        put(name, unquote(version.trim()), at);
                    }
                }
            }
            _ => unreachable!(),
        }
    }
    if let Some((name, at)) = yarn {
        put(name, "", at);
    }
    true
}

/// A JSON cursor. serde_json decodes strings and skips opaque values. The
/// grammar below descends only through the few relevant levels of each format.
struct Json<'a, 'f> {
    rest: &'a str,
    line: u32,
    entries: usize,
    file: &'f File<'f>,
}

impl Json<'_, '_> {
    fn advance(&mut self, n: usize) {
        self.line += self.rest[..n].bytes().filter(|b| *b == b'\n').count() as u32;
        self.rest = &self.rest[n..];
    }

    fn token(&mut self, token: char) -> bool {
        self.advance(self.rest.len() - self.rest.trim_start_matches([' ', '\t', '\r', '\n']).len());
        if self.rest.starts_with(token) {
            self.advance(1);
            true
        } else {
            false
        }
    }

    fn take<T: serde::de::DeserializeOwned>(&mut self) -> Option<T> {
        let mut stream = serde_json::Deserializer::from_str(self.rest).into_iter::<T>();
        let value = stream.next()?.ok()?;
        self.advance(stream.byte_offset());
        Some(value)
    }

    fn each(
        &mut self,
        array: bool,
        mut visit: impl FnMut(&mut Self, &str, u32) -> Option<()>,
    ) -> Option<()> {
        let (open, close) = if array { ('[', ']') } else { ('{', '}') };
        self.token(open).then_some(())?;
        if self.token(close) {
            return Some(());
        }
        loop {
            self.entries += 1;
            if self.entries > MAX_ROWS {
                return None;
            }
            self.file.budget.spend(64)?;
            let line = self.line;
            let key = if array {
                String::new()
            } else {
                let key = self.take::<String>()?;
                self.token(':').then_some(())?;
                key
            };
            visit(self, &key, line)?;
            if self.token(close) {
                return Some(());
            }
            self.token(',').then_some(())?;
            self.advance(self.rest.len() - self.rest.trim_start().len());
        }
    }

    fn package(
        &mut self,
        kind: Kind,
        key: &str,
        line: u32,
        put: &mut Put<'_>,
        depth: usize,
    ) -> Option<()> {
        if depth > 32 {
            return None;
        }
        let mut package = key.to_owned();
        let mut version = String::new();
        self.each(false, |json, field, _| {
            match (kind, field) {
                (Kind::Composer | Kind::Npm, "name") => package = json.take()?,
                (Kind::Nuget, "resolved")
                | (Kind::Npm | Kind::Python | Kind::Composer, "version") => {
                    version = json.take()?
                }
                (Kind::Npm, "dependencies") if !key.contains("node_modules/") => {
                    json.each(false, |j, k, l| j.package(kind, k, l, put, depth + 1))?;
                }
                _ => {
                    json.take::<IgnoredAny>()?;
                }
            }
            Some(())
        })?;
        if kind == Kind::Npm && package.contains("node_modules/") {
            package = package.rsplit("node_modules/").next()?.to_owned();
        }
        if !package.is_empty() {
            put(
                &package,
                version.strip_prefix("==").unwrap_or(&version),
                line,
            );
        }
        Some(())
    }

    fn root(&mut self, kind: Kind, put: &mut Put<'_>) -> Option<()> {
        self.each(false, |json, key, _| match (kind, key) {
            (Kind::Composer, "packages" | "packages-dev") => {
                json.each(true, |j, k, l| j.package(kind, k, l, put, 0))
            }
            (Kind::Nuget, "dependencies") => json.each(false, |framework, _, _| {
                framework.each(false, |j, k, l| j.package(kind, k, l, put, 0))
            }),
            (Kind::Npm, "packages") => json.each(false, |j, k, l| {
                if k.starts_with("node_modules/") || k.contains("/node_modules/") {
                    j.package(kind, k, l, put, 0)
                } else {
                    j.take::<IgnoredAny>().map(|_| ())
                }
            }),
            (Kind::Npm, "dependencies") | (Kind::Python, "default" | "develop") => {
                json.each(false, |j, k, l| j.package(kind, k, l, put, 0))
            }
            _ => json.take::<IgnoredAny>().map(|_| ()),
        })
    }
}

/// Checksums in go.sum include old and indirect versions. Only the version
/// actually required by the neighboring go.mod identifies this dependency.
pub(super) fn reconcile(claims: &mut std::collections::BTreeSet<super::Claim>) {
    if !claims.iter().any(|c| matches!(c.origin, Origin::Locked(_))) {
        return;
    }
    let declared: std::collections::BTreeSet<_> = claims
        .iter()
        .filter(|c| c.origin == Origin::Declared)
        .map(|c| (c.kind, c.package.clone(), c.version.clone()))
        .collect();
    let mut locked = std::collections::BTreeSet::new();
    claims.retain(|claim| {
        if !matches!(claim.origin, Origin::Locked(_)) {
            return true;
        }
        let key = (claim.kind, claim.package.clone(), claim.version.clone());
        if claim.kind == Kind::Go && !declared.contains(&key) {
            return false;
        }
        locked.insert(key)
    });
    // A single lock in this scope can supersede a compatible requirement.
    // Keep conflicting metadata visible without attributing calls to the pin.
    let mut pins = std::collections::BTreeMap::new();
    for (kind, name, version) in &locked {
        pins.entry((*kind, name.as_str()))
            .and_modify(|version| *version = None)
            .or_insert(Some(version.as_str()));
    }
    let mut unresolved = Vec::new();
    claims.retain(|claim| {
        if claim.origin != Origin::Declared {
            return true;
        }
        let Some(pin) = pins.get(&(claim.kind, claim.package.as_str())) else {
            return true;
        };
        if !pin.is_some_and(|version| compatible(claim.kind, &claim.version, version)) {
            unresolved.push(super::Claim {
                origin: Origin::Unresolved,
                ..claim.clone()
            });
        }
        false
    });
    claims.extend(unresolved);
}

fn compatible(kind: Kind, requirement: &str, pin: &str) -> bool {
    if requirement.is_empty() || requirement == pin {
        return true;
    }
    match kind {
        Kind::Cargo => toml::matches_release(requirement, pin),
        // Only the three-number forms share Cargo's caret and tilde bounds.
        Kind::Npm if requirement.starts_with(['^', '~']) => {
            concrete(&requirement[1..], Kind::Npm) && toml::matches_release(requirement, pin)
        }
        _ => false,
    }
}
