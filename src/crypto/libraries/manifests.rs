//! Metadata from package files and dependency declarations.

use super::{add, known, parent, Cryptography, File, Kind, Origin};
use crate::unpack::xml::{self, Part, Xml};
use serde_json::Value;
use std::collections::BTreeMap;

const MAX_MANIFEST: usize = 2 << 20;
const UNREAD: &str = "has package metadata that could not be read";

pub(in crate::crypto) fn read(into: &mut Cryptography, file: &File) {
    let file_name = file.name();
    let path = file.path;
    let own = super::own_source(path);
    let source = into.is_source;
    // A single explicit source file has no parent path. It can still
    // establish exact pins without establishing a workspace.
    let project = own
        && (path.contains('/')
            || source && matches!(file_name, "Cargo.lock" | "requirements.txt" | "pom.xml"));
    if own && source && super::locks::read(into, file) {
        return;
    }
    if matches!(
        file_name,
        "go.work" | "settings.gradle" | "settings.gradle.kts"
    ) {
        if project {
            if file.bytes.len() > MAX_MANIFEST || file.budget.spend(file.bytes.len()).is_none() {
                into.missed(path, UNREAD);
            } else if let Ok(text) = std::str::from_utf8(file.bytes) {
                super::workspace::read(into, file, text);
            } else {
                into.missed(path, UNREAD);
            }
        }
        return;
    }
    let in_maven = path
        .rsplit_once("META-INF/maven/")
        .filter(|(scope, _)| scope.ends_with('/'));
    let parent = parent(path);
    let in_gem = path.contains(".gem!/") && !path.contains("!/data.tar");
    let kind = match file_name {
        "package.json" => Kind::Npm,
        "composer.json" => Kind::Composer,
        "METADATA" if parent.ends_with(".dist-info") => Kind::Python,
        "PKG-INFO" if !parent.ends_with(".egg-info") => Kind::Python,
        "requirements.txt" | "pyproject.toml" if project => Kind::Python,
        "metadata" | "metadata.gz" if in_gem => Kind::Gem,
        "Gemfile" if project => Kind::Gem,
        "pom.properties" if in_maven.is_some() => Kind::Maven,
        "MANIFEST.MF" if path.ends_with(".jar!/META-INF/MANIFEST.MF") => Kind::Maven,
        "pom.xml" | "build.gradle" | "build.gradle.kts" if project => Kind::Maven,
        "go.mod" if project => Kind::Go,
        "Cargo.toml" => Kind::Cargo,
        "Cargo.lock" if project => Kind::Cargo,
        "pubspec.yaml" if project => Kind::Pub,
        "packages.config" if project => Kind::Nuget,
        name if (project && name.ends_with(".csproj")) || name.ends_with(".nuspec") => Kind::Nuget,
        _ => return,
    };
    let size = if source && file_name == "Cargo.lock" {
        super::locks::MAX_LOCK
    } else {
        MAX_MANIFEST
    };
    if file.bytes.len() > size || file.budget.spend(file.bytes.len()).is_none() {
        into.missed(path, UNREAD);
        return;
    }
    let Ok(text) = std::str::from_utf8(file.bytes) else {
        into.missed(path, UNREAD);
        return;
    };
    let text = text.trim_start_matches('\u{feff}');
    if source
        && matches!(file_name, "Cargo.lock" | "requirements.txt" | "pom.xml")
        && !super::locks::charge_rows(file, text)
    {
        into.missed(path, UNREAD);
        return;
    }
    if project
        && matches!(
            file_name,
            "package.json" | "pom.xml" | "Cargo.toml" | "pyproject.toml"
        )
    {
        super::workspace::read(into, file, text);
    }
    let mut record = |package: &str, version: &str, scope: &str, origin| {
        add(
            into,
            file,
            kind,
            package.trim(),
            version.trim(),
            scope,
            origin,
        );
    };
    let okay = match file_name {
        "package.json" | "composer.json" => json_metadata(kind, text, parent, project, &mut record),
        "METADATA" | "PKG-INFO" => {
            let mut package = "";
            let mut version = "";
            for line in text.lines().take_while(|line| !line.is_empty()) {
                if let Some(name) = line.strip_prefix("Name:") {
                    package = name;
                } else if let Some(value) = line.strip_prefix("Version:") {
                    version = value;
                }
            }
            let scope = if file_name == "METADATA" {
                super::parent(parent)
            } else {
                parent
            };
            record(package, version, scope, Origin::Package);
            !package.is_empty()
        }
        "pom.properties" => {
            let (scope, relative) = in_maven.expect("checked above");
            let (mut group, mut package, mut version) = ("", "", "");
            for line in text.lines().map(str::trim) {
                if let Some((key, value)) = line.split_once(['=', ':']) {
                    match key.trim() {
                        "groupId" => group = value.trim(),
                        "artifactId" => package = value.trim(),
                        "version" => version = value.trim(),
                        _ => {}
                    }
                }
            }
            if group.len() + package.len() > super::MAX_NAME {
                false
            } else {
                let name = format!("{group}/{package}");
                if relative.strip_suffix("/pom.properties") == Some(name.as_str()) {
                    record(&name, version, scope.trim_end_matches('/'), Origin::Package);
                    true
                } else {
                    false
                }
            }
        }
        "MANIFEST.MF" => {
            let (mut name, mut version) = ("", "");
            for line in text.lines().take_while(|line| !line.is_empty()) {
                if let Some(value) = line.strip_prefix("Bundle-SymbolicName: ") {
                    name = value;
                } else if let Some(value) = line.strip_prefix("Bundle-Version: ") {
                    version = value;
                }
            }
            if name.starts_with("bcprov-") && name.len() < super::MAX_NAME {
                let scope = parent.trim_end_matches("/META-INF");
                record(
                    &format!("org.bouncycastle/{name}"),
                    version,
                    scope,
                    Origin::Manifest,
                );
            }
            true
        }
        "Cargo.toml" => {
            let mut declares = |package: &str, version: &str, key: &str| {
                super::add_named(
                    into,
                    file,
                    kind,
                    (package, key),
                    version.trim(),
                    parent,
                    Origin::Declared,
                );
            };
            let okay = !project || super::toml::dependencies(text, false, &mut declares);
            if let Some((archive, _)) = path.rsplit_once(".crate!/") {
                let mut in_package = false;
                let (mut name, mut version) = ("", "");
                for line in text.lines().map(|line| uncomment(line, '#').trim()) {
                    if line.starts_with('[') {
                        in_package = line == "[package]";
                    } else if in_package {
                        if let Some((key, value)) = line.split_once('=') {
                            match key.trim() {
                                "name" => name = unquote(value.trim()),
                                "version" => version = unquote(value.trim()),
                                _ => {}
                            }
                        }
                    }
                }
                if archive
                    .rsplit('/')
                    .next()
                    .and_then(|stem| stem.strip_prefix(name))
                    .and_then(|tail| tail.strip_prefix('-'))
                    == Some(version)
                {
                    add(into, file, kind, name, version, parent, Origin::Package);
                }
            }
            okay
        }
        "Cargo.lock" => super::cargo_lock(into, file, text),
        "metadata" | "metadata.gz" => {
            let (mut package, mut version) = ("", "");
            let mut version_object = false;
            for line in text.lines() {
                if let Some(name) = line.strip_prefix("name:") {
                    package = unquote(name.trim());
                }
                if let Some(value) = line.strip_prefix("version:") {
                    version_object = value.trim().starts_with("!ruby/object:");
                    if !version_object {
                        version = unquote(value.trim());
                    }
                } else if version_object {
                    if let Some(value) = line.trim_start().strip_prefix("version:") {
                        version = unquote(value.trim());
                        version_object = false;
                    } else if !line.starts_with(' ') {
                        version_object = false;
                    }
                }
            }
            let scope = path
                .split_once(".gem!/")
                .map_or(parent, |(item, _)| &path[..item.len() + 5]);
            record(package, version, scope, Origin::Package);
            !package.is_empty()
        }
        _ => {
            let mut declares = |package: &str, version: &str| {
                record(package, version, parent, Origin::Declared);
            };
            match file_name {
                "requirements.txt" => {
                    let mut rows = text.lines().enumerate().peekable();
                    while let Some((index, line)) = rows.next() {
                        requirement(
                            line.split('#').next().unwrap_or_default(),
                            &mut |package, version| {
                                if let Some(pin) =
                                    pip_pin(version, rows.peek().map(|(_, next)| *next))
                                        .filter(|pin| source && super::concrete(pin, kind))
                                {
                                    record(package, pin, parent, Origin::Locked(index as u32 + 1));
                                } else {
                                    record(package, version, parent, Origin::Declared);
                                }
                            },
                        );
                    }
                    true
                }
                "go.mod" => go(text, &mut declares),
                "pyproject.toml" => {
                    super::toml::dependencies(text, true, &mut |package, version, _| {
                        declares(package, version)
                    })
                }
                "Gemfile" => ruby(text, &mut declares),
                "pubspec.yaml" => pubspec(text, &mut declares),
                "build.gradle" | "build.gradle.kts" => gradle(text, &mut declares),
                _ if file_name.ends_with(".nuspec") => {
                    let mut info = ["".to_owned(), "".to_owned()];
                    let okay = xml_fields(text, |path, _, value, _| match path {
                        ["package", "metadata", "id"] => info[0].push_str(value),
                        ["package", "metadata", "version"] => info[1].push_str(value),
                        _ => {}
                    });
                    if okay {
                        record(&info[0], &info[1], parent, Origin::Package);
                    }
                    okay
                }
                _ => xml_declarations(text, &mut |package, version, line| {
                    let origin =
                        if source && file_name == "pom.xml" && super::concrete(version, kind) {
                            Origin::Locked(line)
                        } else {
                            Origin::Declared
                        };
                    record(package, version, parent, origin);
                }),
            }
        }
    };
    if !okay {
        into.missed(path, UNREAD);
    }
}

fn json_metadata(
    kind: Kind,
    text: &str,
    scope: &str,
    project: bool,
    out: &mut impl FnMut(&str, &str, &str, Origin),
) -> bool {
    let Ok(value) = serde_json::from_str::<Value>(text) else {
        return false;
    };
    let Some(metadata) = value.as_object() else {
        return false;
    };
    if let Some(name) = metadata.get("name").and_then(Value::as_str) {
        let version = metadata
            .get("version")
            .and_then(Value::as_str)
            .unwrap_or_default();
        out(name, version, scope, Origin::Package);
    }
    let fields: &[&str] = match kind {
        Kind::Npm => &[
            "dependencies",
            "devDependencies",
            "optionalDependencies",
            "peerDependencies",
        ],
        _ => &["require", "require-dev"],
    };
    let mut okay = true;
    for field in fields {
        let Some(entries) = metadata.get(*field) else {
            continue;
        };
        let Some(entries) = entries.as_object() else {
            okay = false;
            continue;
        };
        for (name, version) in entries {
            match version.as_str() {
                Some(version) if kind == Kind::Npm && version.starts_with("npm:") => {
                    out(name, version, scope, Origin::Alias);
                    if project {
                        if let Some((actual, _)) = version["npm:".len()..].rsplit_once('@') {
                            out(actual, version, scope, Origin::Declared);
                        }
                    }
                }
                Some(version) if project => {
                    let origin = match *field {
                        "devDependencies" | "require-dev" => Origin::Development,
                        _ => Origin::Declared,
                    };
                    out(name, version, scope, origin);
                }
                None if project && known(kind, name) => okay = false,
                _ => {}
            }
        }
    }
    okay
}

pub(super) fn unquote(text: &str) -> &str {
    match text.as_bytes() {
        [b'"', .., b'"'] | [b'\'', .., b'\''] => &text[1..text.len() - 1],
        _ => text,
    }
}

// PEP 440 allows whitespace around the version operator. pip can put
// --hash options on the same line or on a continuation. Do not turn a
// multi-part constraint into a pin by dropping the rest of the specifier.
fn pip_pin<'a>(version: &'a str, next: Option<&str>) -> Option<&'a str> {
    let version = version.strip_prefix("==")?;
    let version = if let Some(first) = version.strip_suffix('\\') {
        if !next?.trim_start().starts_with("--hash=") {
            return None;
        }
        first
    } else {
        version
    };
    let mut parts = version.split_ascii_whitespace();
    let pin = parts.next()?;
    parts
        .all(|option| option.starts_with("--hash="))
        .then_some(pin)
}

pub(super) fn requirement(line: &str, out: &mut impl FnMut(&str, &str)) {
    let line = line.trim();
    let end = line
        .find(|ch: char| !ch.is_ascii_alphanumeric() && !"._-".contains(ch))
        .unwrap_or(line.len());
    if end == 0 {
        return;
    }
    let (package, rest) = line.split_at(end);
    let rest = rest
        .strip_prefix('[')
        .and_then(|extras| extras.split_once(']'))
        .map_or(rest, |(_, rest)| rest);
    let version = rest.split(';').next().unwrap_or_default().trim();
    // A direct URL identifies a source, and may contain credentials.
    let version = if version.starts_with('@') {
        ""
    } else {
        version
    };
    out(package, version);
}

fn go(text: &str, out: &mut impl FnMut(&str, &str)) -> bool {
    let mut block = "";
    let mut okay = true;
    let mut requires = Vec::new();
    let mut replaces = BTreeMap::new();
    for line in text.lines() {
        let line = line.split("//").next().unwrap_or_default().trim();
        if line == ")" {
            block = "";
            continue;
        }
        let (directive, spec) = if block.is_empty() {
            let mut words = line.splitn(2, char::is_whitespace);
            let directive = words.next().unwrap_or_default();
            (directive, words.next().unwrap_or_default().trim())
        } else {
            (block, line)
        };
        if !matches!(directive, "require" | "replace") || spec.is_empty() {
            continue;
        }
        if spec == "(" {
            block = directive;
            continue;
        }
        if directive == "require" {
            let mut parts = spec.split_whitespace();
            match (parts.next(), parts.next(), parts.next()) {
                (Some(package), Some(version), None) => {
                    requires.push((unquote(package), unquote(version)))
                }
                _ => okay = false,
            }
        } else if let Some((left, right)) = spec.split_once("=>") {
            let mut left = left.split_whitespace().map(unquote);
            let mut right = right.split_whitespace().map(unquote);
            if let (Some(package), Some(replacement)) = (left.next(), right.next()) {
                let from = left.next().unwrap_or_default();
                let version = right.next().unwrap_or_default();
                replaces.insert((package, from), (replacement, version));
            } else {
                okay = false;
            }
        } else {
            okay = false;
        }
    }
    for (package, version) in requires {
        let replacement = replaces
            .get(&(package, version))
            .or_else(|| replaces.get(&(package, "")));
        match replacement {
            Some(&(name, new)) if package == name => out(package, new),
            Some(_) => out(package, ""),
            None => out(package, version),
        }
    }
    okay && block.is_empty()
}

pub(super) fn uncomment(line: &str, marker: char) -> &str {
    let mut quote = None;
    for (at, letter) in line.char_indices() {
        if quote == Some(letter) {
            quote = None;
        } else if quote.is_none() {
            if letter == marker {
                return &line[..at];
            }
            if matches!(letter, '\'' | '"') {
                quote = Some(letter);
            }
        }
    }
    line
}

pub(super) fn quoted_values(mut text: &str) -> (Vec<&str>, bool) {
    let mut values = Vec::new();
    loop {
        text = text.trim_start_matches(|ch: char| ch.is_whitespace() || ch == ',');
        let Some(quote) = text.chars().next().filter(|ch| matches!(ch, '\'' | '"')) else {
            return (values, text.starts_with(']'));
        };
        let Some((value, rest)) = text[1..].split_once(quote) else {
            return (values, false);
        };
        values.push(value);
        text = rest;
    }
}

fn ruby(text: &str, out: &mut impl FnMut(&str, &str)) -> bool {
    let mut okay = true;
    for line in text.lines().map(|line| uncomment(line, '#').trim()) {
        let Some(rest) = line
            .strip_prefix("gem")
            .filter(|rest| rest.starts_with([' ', '\t', '(']))
        else {
            continue;
        };
        let (values, _) = quoted_values(rest.trim_start().trim_start_matches('('));
        match values.as_slice() {
            [package, version, ..] => out(package, version),
            [package] => out(package, ""),
            [] => okay = false,
        }
    }
    okay
}

fn pubspec(text: &str, out: &mut impl FnMut(&str, &str)) -> bool {
    let mut dependencies = false;
    let mut indent = None;
    let mut okay = true;
    for line in text
        .lines()
        .map(|line| uncomment(line, '#').trim_end())
        .filter(|line| !line.trim().is_empty())
    {
        if !line.starts_with(' ') {
            dependencies = matches!(line, "dependencies:" | "dev_dependencies:");
            indent = None;
        } else if dependencies {
            let trimmed = line.trim_start();
            let width = line.len() - trimmed.len();
            if width > *indent.get_or_insert(width) {
                continue;
            }
            if let Some((package, version)) = trimmed.split_once(':') {
                let version = unquote(version.trim());
                out(
                    package.trim(),
                    if version.starts_with('{') {
                        ""
                    } else {
                        version
                    },
                );
            } else {
                okay = false;
            }
        }
    }
    okay
}

fn gradle(text: &str, out: &mut impl FnMut(&str, &str)) -> bool {
    let mut quoted = None;
    let mut line_comment = false;
    let mut block_comment = false;
    let mut bytes = text.bytes().enumerate().peekable();
    while let Some((at, byte)) = bytes.next() {
        let following = bytes.peek().map(|(_, byte)| *byte);
        if line_comment {
            line_comment = byte != b'\n';
        } else if block_comment {
            if byte == b'*' && following == Some(b'/') {
                bytes.next();
                block_comment = false;
            }
        } else if let Some((quote, start)) = quoted {
            if byte == b'\\' {
                bytes.next();
            } else if byte == quote {
                let literal = &text[start..at];
                if let Some((group, rest)) = literal.split_once(':') {
                    if let Some((package, version)) = rest.split_once(':') {
                        if group.len() + package.len() < super::MAX_NAME && !version.contains(':') {
                            let end = start - 1;
                            let beginning = text.ceil_char_boundary(end.saturating_sub(128));
                            let prefix =
                                text[beginning..end].rsplit('\n').next().unwrap_or_default();
                            let method = prefix
                                .trim_end_matches([' ', '\t', '('])
                                .split(|ch: char| !ch.is_ascii_alphanumeric())
                                .next_back()
                                .unwrap_or_default();
                            if matches!(
                                method,
                                "api"
                                    | "implementation"
                                    | "compileOnly"
                                    | "runtimeOnly"
                                    | "testImplementation"
                                    | "testRuntimeOnly"
                                    | "classpath"
                            ) {
                                out(&format!("{group}/{package}"), version);
                            }
                        }
                    }
                }
                quoted = None;
            }
        } else {
            match (byte, following) {
                (b'/', Some(b'/')) => {
                    bytes.next();
                    line_comment = true;
                }
                (b'/', Some(b'*')) => {
                    bytes.next();
                    block_comment = true;
                }
                (b'\'' | b'"', _) => quoted = Some((byte, at + 1)),
                _ => {}
            }
        }
    }
    !block_comment && quoted.is_none()
}

fn xml_fields(text: &str, mut visit: impl FnMut(&[&str], Option<&str>, &str, u32)) -> bool {
    let mut path = Vec::new();
    let (mut offset, mut line) = (0, 1);
    for part in Xml::new(text) {
        match part {
            Part::Open(name, attrs) if path.len() < 64 => {
                // Opening tag names borrow from the original XML in input order.
                let start = name.as_ptr() as usize - text.as_ptr() as usize;
                line += text[offset..start].bytes().filter(|b| *b == b'\n').count() as u32;
                offset = start;
                path.push(name);
                visit(&path, Some(attrs), "", line);
            }
            Part::Close(name) if path.pop() == Some(name) => visit(&path, None, "", line),
            Part::Text(text) => visit(&path, None, &text, line),
            _ => return false,
        }
    }
    path.is_empty()
}

fn xml_declarations(text: &str, out: &mut impl FnMut(&str, &str, u32)) -> bool {
    let mut at = 1;
    let (mut group, mut artifact, mut version, mut include) =
        (String::new(), String::new(), String::new(), None);
    xml_fields(text, |path, attrs, text, line| match path {
        ["project", "dependencies", "dependency"] if attrs.is_some() => {
            at = line;
            group.clear();
            artifact.clear();
            version.clear();
        }
        ["project", "dependencies", "dependency", "groupId"] => group.push_str(text),
        ["project", "dependencies", "dependency", "artifactId"] => artifact.push_str(text),
        ["project", "dependencies", "dependency", "version"] => version.push_str(text),
        ["project", "dependencies"] if !artifact.is_empty() && attrs.is_none() => {
            if group.len() + artifact.len() < super::MAX_NAME {
                out(
                    &format!("{}/{}", group.trim(), artifact.trim()),
                    version.trim(),
                    at,
                );
            }
            artifact.clear();
        }
        ["packages", "package"] => {
            if let Some(name) = attrs.and_then(|attrs| xml::value(attrs, "id")) {
                let version = attrs
                    .and_then(|attrs| xml::value(attrs, "version"))
                    .unwrap_or_default();
                out(name, version, line);
            }
        }
        [.., "ItemGroup", "PackageReference"] if attrs.is_some() => {
            let attrs = attrs.unwrap_or_default();
            include = xml::value(attrs, "Include")
                .filter(|name| name.len() <= super::MAX_NAME)
                .map(str::to_owned);
            version.clear();
            version.push_str(xml::value(attrs, "Version").unwrap_or_default());
        }
        [.., "ItemGroup", "PackageReference", "Version"] => version.push_str(text),
        [.., "ItemGroup"] if attrs.is_none() => {
            if let Some(name) = include.take() {
                out(&name, version.trim(), line);
            }
        }
        _ => {}
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn go_reads_versioned_and_directory_replacements() {
        for (replacement, expected) in [("golang.org/x/crypto v0.29.0", "v0.29.0"), ("../fork", "")]
        {
            let text = format!("module sample\nrequire golang.org/x/crypto v0.31.0\nreplace golang.org/x/crypto => {replacement}\n");
            let mut found = vec![];
            assert!(go(&text, &mut |package, version| found
                .push((package.to_owned(), version.to_owned()))));
            assert_eq!(
                found,
                [("golang.org/x/crypto".to_owned(), expected.to_owned())]
            );
        }
    }
}
