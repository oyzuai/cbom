//! XML, as far as settings need it: elements, what they have, and text. Nothing
//! that a document defines for itself is put in, since that can be made endless.

use super::{
    super::{algorithms::hash, material::base64},
    meaning::{is_open, Reader, BROKEN, CHOSEN, OPEN, TOO_MUCH, UNKNOWN},
};
use std::collections::HashSet;

pub(in crate::crypto) const DEPENDENCY_INJECTION: &str = "Microsoft.Extensions.DependencyInjection";
pub(in crate::crypto) const WEB_USINGS: [&str; 2] =
    ["Microsoft.AspNetCore.Builder", DEPENDENCY_INJECTION];

#[derive(Clone, Copy, PartialEq, Eq)]
pub(in crate::crypto) enum WebImportFile {
    Project,
    Props,
    Targets,
}

/// A bit for each Web SDK import that remains available.
pub(in crate::crypto) fn web_implicit_usings(
    text: &str,
    budget: &crate::Budget,
    kind: WebImportFile,
) -> Option<u8> {
    budget.spend(1 + text.len() / 4)?;
    let project = kind == WebImportFile::Project;
    let mut imports = (1 << WEB_USINGS.len()) - 1;
    let mut depth = 0;
    let mut web = false;
    let mut group = false;
    let mut in_target = false;
    let mut property = false;
    let mut enabled = !project;
    for event in Xml::new(text) {
        budget.spend(1)?;
        match event.ok()? {
            Event::Open {
                name, attributes, ..
            } => {
                depth += 1;
                match (depth, name) {
                    (1, "Project") => {
                        web = !project
                            || attributes.iter().any(|attribute| {
                                attribute.name == "Sdk"
                                    && attribute.value.split('/').next()
                                        == Some("Microsoft.NET.Sdk.Web")
                            });
                    }
                    (1, _) => return None,
                    (2, "PropertyGroup") => group = attributes.is_empty(),
                    (2, "Target") => in_target = true,
                    (_, name)
                        if name.eq_ignore_ascii_case("DirectoryBuildTargetsPath")
                            || name.eq_ignore_ascii_case("DirectoryBuildPropsPath") =>
                    {
                        return None;
                    }
                    (_, name)
                        if kind != WebImportFile::Props
                            && name.eq_ignore_ascii_case("ImplicitUsings") =>
                    {
                        if !project || depth != 3 || !group || !attributes.is_empty() {
                            return None;
                        }
                        property = true;
                        enabled = false;
                    }
                    (_, name)
                        if (kind != WebImportFile::Props || in_target)
                            && name.eq_ignore_ascii_case("Using") =>
                    {
                        for removal in attributes
                            .iter()
                            .filter(|a| a.name.eq_ignore_ascii_case("Remove"))
                        {
                            for value in removal.value.split(';').map(str::trim) {
                                budget.spend(1)?;
                                if value.contains(['$', '@', '%', '*', '?']) {
                                    imports = 0;
                                } else if let Some(index) = WEB_USINGS
                                    .iter()
                                    .position(|namespace| namespace.eq_ignore_ascii_case(value))
                                {
                                    imports &= !(1 << index);
                                }
                            }
                        }
                    }
                    (_, "Import" | "ImportGroup") => return None,
                    _ if property => return None,
                    _ => {}
                }
            }
            Event::Text(text, _) if property => {
                enabled = matches!(text.trim().to_ascii_lowercase().as_str(), "enable" | "true");
            }
            Event::Text(..) => {}
            Event::Close => {
                property &= depth != 3;
                group &= depth != 2;
                in_target &= depth != 2;
                depth -= 1;
            }
        }
    }
    Some(if web && enabled { imports } else { 0 })
}

pub(in crate::crypto) enum Event<'a> {
    Open {
        name: &'a str,
        attributes: Vec<Attribute<'a>>,
        line: u32,
    },
    Text(String, u32),
    Close,
}

pub(in crate::crypto) struct Attribute<'a> {
    pub name: &'a str,
    pub value: String,
    pub line: u32,
}

enum AndroidElement {
    Root,
    BaseConfig {
        has_anchors: bool,
    },
    Config {
        line: u32,
        has_domain: bool,
        has_set: bool,
        has_anchors: bool,
    },
    TrustAnchors,
    DebugOverrides,
    DebugAnchors,
    Domain {
        line: u32,
        text: String,
        valid: bool,
    },
    PinSet,
    Pin {
        line: Option<u32>,
        body: Vec<u8>,
        valid: bool,
    },
    Other,
}

/// The Android source resource names the digest of the TLS public key.
pub(super) fn android_pins(reader: &mut Reader, text: &str) {
    const MAX_TEXT: usize = 1 << 20;
    const MAX_DEPTH: usize = 64;
    static ROOT: [u8; 23] = crate::turned(b"network-security-config");
    static BASE: [u8; 11] = crate::turned(b"base-config");
    static CONFIG: [u8; 13] = crate::turned(b"domain-config");
    static DOMAIN: [u8; 6] = crate::turned(b"domain");
    static PIN_SET: [u8; 7] = crate::turned(b"pin-set");
    static PIN: [u8; 3] = crate::turned(b"pin");
    static DIGEST: [u8; 6] = crate::turned(b"digest");
    static CERTIFICATES: [u8; 12] = crate::turned(b"certificates");
    static TRUST_ANCHORS: [u8; 13] = crate::turned(b"trust-anchors");
    static DEBUG_OVERRIDES: [u8; 15] = crate::turned(b"debug-overrides");
    static OVERRIDE: [u8; 12] = crate::turned(b"overridePins");
    static SRC: [u8; 3] = crate::turned(b"src");
    static EXPIRATION: [u8; 10] = crate::turned(b"expiration");
    let root = crate::mark(&ROOT);
    let base = crate::mark(&BASE);
    let config = crate::mark(&CONFIG);
    let domain = crate::mark(&DOMAIN);
    let pin_set = crate::mark(&PIN_SET);
    let pin = crate::mark(&PIN);
    let digest = crate::mark(&DIGEST);
    let certificates = crate::mark(&CERTIFICATES);
    let trust_anchors = crate::mark(&TRUST_ANCHORS);
    let debug_overrides = crate::mark(&DEBUG_OVERRIDES);
    let override_pins = crate::mark(&OVERRIDE);
    let src = crate::mark(&SRC);
    let expiration = crate::mark(&EXPIRATION);
    if text.len() > MAX_TEXT || reader.file.budget.spend(text.len()).is_none() {
        return reader.missed("", 1, TOO_MUCH);
    }
    use AndroidElement::*;
    let mut xml = Xml::new(text);
    let mut parents = Vec::new();
    let mut pins = Vec::new();
    let mut domains = HashSet::new();
    let mut rejected = false;
    let mut seen_root = false;
    let mut seen_base = false;
    let mut seen_debug = false;
    while let Some(event) = xml.next() {
        if let Some(line) = xml.unresolved.take() {
            reader.missed("", line, CHOSEN);
        }
        match event {
            Ok(Event::Open {
                name,
                attributes,
                line,
            }) => {
                let name = name.rsplit(':').next().unwrap_or(name).as_bytes();
                if parents.len() == MAX_DEPTH {
                    return reader.missed("", line, TOO_MUCH);
                }
                let mut names = HashSet::new();
                if attributes.iter().any(|attr| !names.insert(attr.name)) {
                    return reader.missed("", line, BROKEN);
                }
                for attr in &attributes {
                    if is_open(&attr.value) && (name != pin || attr.name.as_bytes() != digest) {
                        reader.missed("", attr.line, CHOSEN);
                    }
                }
                let element = match parents.last_mut() {
                    None => {
                        if seen_root || name != root {
                            return reader.missed("", line, BROKEN);
                        }
                        seen_root = true;
                        Root
                    }
                    Some(Pin { valid, .. } | Domain { valid, .. }) => {
                        *valid = false;
                        Other
                    }
                    Some(Root) if name == base => {
                        if std::mem::replace(&mut seen_base, true) {
                            rejected = true;
                            reader.missed("base-config", line, BROKEN);
                        }
                        BaseConfig { has_anchors: false }
                    }
                    Some(Root | Config { .. }) if name == config => Config {
                        line,
                        has_domain: false,
                        has_set: false,
                        has_anchors: false,
                    },
                    Some(BaseConfig { .. }) if name == domain || name == config => {
                        return reader.missed("base-config", line, BROKEN);
                    }
                    Some(Root) if name == debug_overrides => {
                        if std::mem::replace(&mut seen_debug, true) {
                            return reader.missed("debug-overrides", line, BROKEN);
                        }
                        DebugOverrides
                    }
                    Some(DebugOverrides) if name == trust_anchors => DebugAnchors,
                    Some(DebugAnchors) if name == certificates => {
                        if let Some(attr) = attributes
                            .iter()
                            .find(|attr| attr.name.as_bytes() == src && attr.value == "user")
                        {
                            reader.missed(
                                "certificates.src",
                                attr.line,
                                "trust in user certificates depends on the build mode",
                            );
                        }
                        let overrides = attributes
                            .iter()
                            .find(|attr| attr.name.as_bytes() == override_pins)
                            .and_then(|attr| pin_override(attr.value.trim()));
                        if overrides != Some(false) {
                            reader.missed(
                                "debug-overrides",
                                line,
                                "pin overrides depend on the build mode",
                            );
                        }
                        Other
                    }
                    Some(BaseConfig { has_anchors } | Config { has_anchors, .. })
                        if name == trust_anchors =>
                    {
                        if std::mem::replace(has_anchors, true) {
                            rejected = true;
                            reader.missed("trust-anchors", line, BROKEN);
                        }
                        TrustAnchors
                    }
                    Some(TrustAnchors) if name == certificates => {
                        let attr = |name: &[u8]| {
                            attributes.iter().find(|attr| attr.name.as_bytes() == name)
                        };
                        match attr(&src) {
                            Some(attr) if attr.value == "user" => reader.missed(
                                "certificates.src",
                                attr.line,
                                "trusts user certificates",
                            ),
                            Some(attr)
                                if matches!(attr.value.as_str(), "system" | "wfa")
                                    || attr.value.starts_with('@')
                                    || is_open(&attr.value) => {}
                            _ => {
                                rejected = true;
                                reader.missed("certificates.src", line, BROKEN);
                            }
                        }
                        if let Some(attr) = attr(&override_pins) {
                            let value = attr.value.trim();
                            match pin_override(value) {
                                Some(true) => reader.missed(
                                    "certificates.overridePins",
                                    attr.line,
                                    "can override public-key pins",
                                ),
                                Some(false) => {}
                                None => reader.missed(
                                    "certificates.overridePins",
                                    attr.line,
                                    if value.starts_with(['@', '?']) || is_open(value) {
                                        CHOSEN
                                    } else {
                                        UNKNOWN
                                    },
                                ),
                            }
                        }
                        Other
                    }
                    Some(Config { .. }) if name == domain => Domain {
                        line,
                        text: String::new(),
                        valid: true,
                    },
                    Some(Config { has_set, .. }) if name == pin_set => {
                        if *has_set {
                            rejected = true;
                            reader.missed("pin-set", line, BROKEN);
                            Other
                        } else {
                            *has_set = true;
                            for attr in attributes
                                .iter()
                                .filter(|attr| attr.name.as_bytes() == expiration)
                            {
                                if valid_date(&attr.value) {
                                    reader.into.note(
                                        reader.file.path,
                                        format!("pin-set expiration is {}", attr.value),
                                    );
                                } else {
                                    rejected = true;
                                    if !is_open(&attr.value) {
                                        reader.missed("pin-set.expiration", attr.line, UNKNOWN);
                                    }
                                }
                            }
                            PinSet
                        }
                    }
                    Some(PinSet) if name == pin => {
                        let mut attributes = attributes
                            .iter()
                            .filter(|attr| attr.name.as_bytes() == digest);
                        let digest_line = match attributes
                            .next()
                            .filter(|_| attributes.next().is_none())
                        {
                            Some(attr) if attr.value.eq_ignore_ascii_case("SHA-256") => {
                                Some(attr.line)
                            }
                            Some(attr) if is_open(&attr.value) || attr.value.starts_with('@') => {
                                reader.missed("pin.digest", attr.line, CHOSEN);
                                None
                            }
                            _ => {
                                reader.missed("pin.digest", line, UNKNOWN);
                                None
                            }
                        };
                        Pin {
                            line: digest_line,
                            body: Vec::new(),
                            valid: digest_line.is_some(),
                        }
                    }
                    _ => {
                        if name == pin_set {
                            rejected |= matches!(parents.last(), Some(BaseConfig { .. }));
                            reader.missed(
                                "pin-set",
                                line,
                                "pin set is outside a domain configuration",
                            );
                        } else if name == pin {
                            reader.missed("pin", line, UNKNOWN);
                        }
                        Other
                    }
                };
                parents.push(element);
            }
            Ok(Event::Close) => match parents.pop() {
                Some(Pin { line, body, valid }) => {
                    if valid && pin_body(&body) {
                        pins.extend(line);
                    } else {
                        rejected = true;
                        if let Some(line) = line {
                            reader.missed(
                                "pin",
                                line,
                                "pin does not contain a 32-byte SHA-256 digest",
                            );
                        }
                    }
                }
                Some(Domain { line, text, valid }) => {
                    if let Some(Config { has_domain, .. }) = parents.last_mut() {
                        *has_domain = true;
                        let domain = text.trim_matches(|ch| ch <= ' ');
                        if !valid || domain.is_empty() || domain.starts_with('.') {
                            rejected = true;
                            reader.missed("domain", line, BROKEN);
                        } else {
                            let domain = domain.to_lowercase();
                            if domain.len() > super::super::MAX_NAME {
                                rejected = true;
                                reader.missed("domain", line, TOO_MUCH);
                            } else if !domains.insert(domain) {
                                rejected = true;
                                reader.missed("domain", line, "domain is declared more than once");
                            }
                        }
                    }
                }
                Some(Config {
                    line,
                    has_domain: false,
                    ..
                }) => {
                    rejected = true;
                    reader.missed("domain-config", line, "domain configuration has no domain");
                }
                _ => {}
            },
            Ok(Event::Text(text, line)) => {
                if parents.is_empty() {
                    return reader.missed("", line, BROKEN);
                }
                let open = is_open(&text);
                if open {
                    reader.missed("", line, CHOSEN);
                }
                match parents.last_mut() {
                    Some(Pin { body, valid, .. }) => {
                        *valid &= !open;
                        body.extend(
                            text.bytes()
                                .filter(|byte| {
                                    byte.is_ascii_alphanumeric() || b"+/=".contains(byte)
                                })
                                .take(45 - body.len()),
                        );
                    }
                    Some(Domain {
                        text: domain,
                        valid,
                        ..
                    }) => {
                        *valid &= !open;
                        domain.push_str(&text);
                    }
                    _ => {}
                }
            }
            Err(()) => return reader.missed("", xml.line(), BROKEN),
        }
    }
    if !seen_root {
        return reader.missed("", 1, BROKEN);
    }
    if rejected {
        return;
    }
    for line in pins {
        reader.tls("pin.digest", line);
        reader.set(
            &[hash("SHA-256").expect("known digest")],
            "pin.digest",
            line,
        );
    }
}

fn pin_override(value: &str) -> Option<bool> {
    match value {
        "true" | "TRUE" | "True" => Some(true),
        "false" | "FALSE" | "False" => Some(false),
        _ if value.starts_with('+') => None,
        _ => match value.strip_prefix("0x") {
            Some(hex) if hex.bytes().all(|b| b.is_ascii_hexdigit()) => {
                u32::from_str_radix(hex, 16).ok().map(|number| number != 0)
            }
            Some(_) => None,
            None => value.parse::<i32>().ok().map(|number| number != 0),
        },
    }
}

fn pin_body(body: &[u8]) -> bool {
    matches!(body.len(), 43 | 44)
        && body.get(43).is_none_or(|byte| *byte == b'=')
        && body[..43]
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/'))
        && base64(body).is_some_and(|digest| digest.len() == 32)
}

fn valid_date(value: &str) -> bool {
    if !matches!(value.as_bytes(), [year @ .., b'-', m1, m2, b'-', d1, d2]
        if year.len() == 4 && year.iter().chain([m1, m2, d1, d2]).all(u8::is_ascii_digit))
    {
        return false;
    }
    let year: u32 = value[..4].parse().expect("four digits");
    let month: u32 = value[5..7].parse().expect("two digits");
    let day: u32 = value[8..].parse().expect("two digits");
    let last = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if year.is_multiple_of(4) && (!year.is_multiple_of(100) || year.is_multiple_of(400)) => {
            29
        }
        2 => 28,
        _ => 0,
    };
    year != 0 && (1..=last).contains(&day)
}

/// It ends at the end of the text, or with an error where it isn't XML.
pub(in crate::crypto) struct Xml<'a> {
    rest: &'a str,
    line: u32,
    /// The elements that are open.
    open: Vec<&'a str>,
    /// The last one was closed where it began: `<a/>`.
    closes: bool,
    done: bool,
    unresolved: Option<u32>,
    doctype_allowed: bool,
    basic: bool,
}

impl<'a> Xml<'a> {
    pub(in crate::crypto) fn new(text: &'a str) -> Self {
        Self {
            rest: text.trim_start_matches('\u{feff}'),
            line: 1,
            open: Vec::new(),
            closes: false,
            done: false,
            unresolved: None,
            doctype_allowed: true,
            basic: false,
        }
    }

    pub(in crate::crypto) fn basic(text: &'a str) -> Self {
        Self {
            basic: true,
            ..Self::new(text)
        }
    }

    pub(super) fn line(&self) -> u32 {
        self.line
    }

    pub(in crate::crypto) fn remaining(&self) -> usize {
        self.rest.len()
    }

    /// The next bytes, which are then behind.
    fn take(&mut self, length: usize) -> &'a str {
        let (taken, rest) = self.rest.split_at(length);
        let ends = taken.bytes().filter(|byte| *byte == b'\n').count();
        self.line = self
            .line
            .saturating_add(u32::try_from(ends).unwrap_or(u32::MAX));
        self.rest = rest;
        taken
    }

    /// What is before this text, which is left out.
    fn until(&mut self, end: &str) -> Option<&'a str> {
        let at = self.rest.find(end)?;
        let before = self.take(at);
        self.take(end.len());
        Some(before)
    }

    fn space(&mut self) -> bool {
        let rest = self.rest.trim_start();
        let length = self.rest.len() - rest.len();
        self.take(length);
        length > 0
    }

    fn name(&mut self) -> Option<&'a str> {
        let is_part = |c: char| c.is_alphanumeric() || "-_.:".contains(c);
        let end = self.rest.find(|c| !is_part(c)).unwrap_or(self.rest.len());
        (end > 0).then(|| self.take(end))
    }

    fn embedded(&self) -> bool {
        self.basic && self.rest.starts_with("<%=")
    }

    fn skip_expression(&mut self) -> Option<()> {
        self.take(3);
        let mut rest = self.rest;
        let mut quoted = false;
        while let Some(at) = rest.find(['"', '\u{201c}', '\u{201d}', '\'', '%']) {
            rest = &rest[at..];
            let ch = rest.chars().next()?;
            if !quoted && rest.starts_with("%>") {
                self.take(self.rest.len() - rest.len() + 2);
                return Some(());
            }
            rest = &rest[ch.len_utf8()..];
            match ch {
                '"' | '\u{201c}' | '\u{201d}' => quoted = !quoted,
                '\'' if !quoted => rest = &rest[rest.find(['\n', '\r'])?..],
                _ => {}
            }
        }
        None
    }

    fn literal_name(&mut self) -> Option<Option<&'a str>> {
        let name = self.name();
        if name.is_none_or(|name| name.ends_with(':')) && self.embedded() {
            self.skip_expression()?;
            return Some(None);
        }
        name.map(Some)
    }

    fn element(&mut self) -> Option<Event<'a>> {
        self.doctype_allowed = false;
        let line = self.line;
        self.take(1);
        let name = self.literal_name()?.unwrap_or("");
        let mut attributes = Vec::new();
        loop {
            let apart = self.space();
            if self.rest.starts_with("/>") {
                self.take(2);
                self.closes = true;
                break;
            }
            if self.rest.starts_with('>') {
                self.take(1);
                break;
            }
            if !apart {
                return None;
            }
            let line = self.line;
            let name = self.literal_name()?;
            if name.is_none() && !self.rest.trim_start().starts_with('=') {
                continue;
            }
            self.space();
            self.rest.starts_with('=').then(|| self.take(1))?;
            self.space();
            if self.embedded() {
                self.skip_expression()?;
                continue;
            }
            let quote = match self.rest.as_bytes().first()? {
                b'"' => "\"",
                b'\'' => "'",
                _ => return None,
            };
            self.take(1);
            let value = decoded(self.until(quote)?)?;
            if let Some(name) = name {
                attributes.push(Attribute { name, value, line });
            }
        }
        self.open.push(name);
        Some(Event::Open {
            name,
            attributes,
            line,
        })
    }

    fn doctype(&mut self) -> Option<()> {
        if !std::mem::take(&mut self.doctype_allowed) {
            return None;
        }
        let line = self.line;
        self.take("<!DOCTYPE".len());
        self.space().then_some(())?;
        self.name()?;
        self.space();
        let mut unresolved = self.rest.starts_with("SYSTEM") || self.rest.starts_with("PUBLIC");
        let mut subset = false;
        let mut quote = None;
        let mut next = 0;
        for (at, byte) in self.rest.bytes().enumerate() {
            if at < next {
                continue;
            }
            if let Some(end) = quote {
                if byte == end {
                    quote = None;
                }
                continue;
            }
            match byte {
                b'\'' | b'"' => quote = Some(byte),
                b'[' => subset = true,
                b']' => subset = false,
                b'<' if self.rest[at..].starts_with("<!--") => {
                    next = at + 4 + self.rest[at + 4..].find("-->")? + 3;
                }
                b'<' if self.rest[at..].starts_with("<?") => {
                    next = at + 2 + self.rest[at + 2..].find("?>")? + 2;
                }
                b'%' if subset => {
                    unresolved |= self
                        .rest
                        .as_bytes()
                        .get(at + 1)
                        .is_some_and(|byte| !byte.is_ascii_whitespace());
                }
                b'>' if !subset => {
                    self.take(at + 1);
                    if unresolved && self.unresolved.is_none() {
                        self.unresolved = Some(line);
                    }
                    return Some(());
                }
                _ => {}
            }
        }
        None
    }

    /// `None` when it isn't XML from here on.
    fn event(&mut self) -> Option<Option<Event<'a>>> {
        if self.closes {
            self.closes = false;
            self.open.pop();
            return Some(Some(Event::Close));
        }
        loop {
            let line = self.line;
            if self.rest.is_empty() {
                return self.open.is_empty().then_some(None);
            }
            if self.rest.starts_with("<!--") {
                self.until("-->")?;
            } else if self.rest.starts_with("<![CDATA[") {
                self.take(9);
                let text = self.until("]]>")?;
                return Some(Some(Event::Text(text.to_owned(), line)));
            } else if self.rest.starts_with("<?") {
                self.until("?>")?;
            } else if self.rest.starts_with("<!DOCTYPE") {
                self.doctype()?;
            } else if self.rest.starts_with("<!") {
                let end = self.rest.find(['[', '>'])?;
                let is_long = self.rest[end..].starts_with('[');
                self.take(end + 1);
                if is_long {
                    self.until("]")?;
                    self.until(">")?;
                }
            } else if self.rest.starts_with("</") {
                self.take(2);
                let name = if self.basic && self.rest.starts_with('>') {
                    ""
                } else {
                    self.name()?
                };
                self.space();
                self.rest.starts_with('>').then(|| self.take(1))?;
                return (self.open.pop()? == name).then_some(Some(Event::Close));
            } else if self.embedded() {
                self.skip_expression()?;
            } else if self.rest.starts_with('<') {
                return self.element().map(Some);
            } else {
                let end = self.rest.find('<').unwrap_or(self.rest.len());
                let text = self.take(end);
                if !text.trim().is_empty() {
                    return Some(Some(Event::Text(decoded(text)?, line)));
                }
            }
        }
    }
}

impl<'a> Iterator for Xml<'a> {
    type Item = Result<Event<'a>, ()>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let event = self.event();
        self.done = !matches!(event, Some(Some(_)));
        match event {
            Some(event) => event.map(Ok),
            None => Some(Err(())),
        }
    }
}

/// With the letters that `&lt;` and `&#60;` stand for. What another name stands
/// for isn't known.
fn decoded(text: &str) -> Option<String> {
    let mut parts = text.split('&');
    let mut out = parts.next().unwrap_or_default().to_owned();
    for part in parts {
        let (name, rest) = part.split_once(';')?;
        out.push(match name {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "quot" => '"',
            "apos" => '\'',
            _ if name.starts_with('#') => character_reference(&name[1..])?,
            _ if entity_name(name) => OPEN,
            _ => return None,
        });
        out.push_str(rest);
    }
    Some(out)
}

fn character_reference(number: &str) -> Option<char> {
    let code = if let Some(hex) = number.strip_prefix('x') {
        hex.bytes().all(|b| b.is_ascii_hexdigit()).then_some(())?;
        u32::from_str_radix(hex, 16).ok()?
    } else {
        number.bytes().all(|b| b.is_ascii_digit()).then_some(())?;
        number.parse().ok()?
    };
    match code {
        0x9 | 0xa | 0xd | 0x20..=0xd7ff | 0xe000..=0xfffd | 0x10000..=0x10ffff => {
            char::from_u32(code)
        }
        _ => None,
    }
}

fn entity_name(name: &str) -> bool {
    fn start(c: char) -> bool {
        matches!(c, ':' | '_' | 'A'..='Z' | 'a'..='z' | '\u{c0}'..='\u{d6}'
            | '\u{d8}'..='\u{f6}' | '\u{f8}'..='\u{2ff}' | '\u{370}'..='\u{37d}'
            | '\u{37f}'..='\u{1fff}' | '\u{200c}'..='\u{200d}' | '\u{2070}'..='\u{218f}'
            | '\u{2c00}'..='\u{2fef}' | '\u{3001}'..='\u{d7ff}' | '\u{f900}'..='\u{fdcf}'
            | '\u{fdf0}'..='\u{fffd}' | '\u{10000}'..='\u{effff}')
    }
    let mut chars = name.chars();
    chars.next().is_some_and(start)
        && chars.all(|c| {
            start(c)
                || matches!(c, '-' | '.' | '0'..='9' | '\u{b7}'
            | '\u{300}'..='\u{36f}' | '\u{203f}'..='\u{2040}')
        })
}

#[cfg(test)]
mod tests {
    use super::{Event, Xml};

    fn told(text: &str) -> String {
        let mut out = String::new();
        for event in Xml::new(text) {
            match event {
                Ok(Event::Open {
                    name, attributes, ..
                }) => {
                    out += name;
                    for of in attributes {
                        out += &format!(" {}={}@{}", of.name, of.value, of.line);
                    }
                    out += "(";
                }
                Ok(Event::Text(text, line)) => out += &format!("{text}@{line}"),
                Ok(Event::Close) => out += ")",
                Err(()) => out += "!",
            }
        }
        out
    }

    #[test]
    fn elements_and_what_is_not_one() {
        for (text, expected) in [
            (
                "<?xml version='1.0'?>\n<a b='1'\n c=\"&lt;&#65;\"/>",
                "a b=1@2 c=<A@3()",
            ),
            ("<a><!-- <b/> -->x<![CDATA[<c>]]></a>", "a(x@1<c>@1)"),
            ("<!DOCTYPE a [<!ENTITY b 'c'>]><a d='&b;'/>", "a d=\0@1()"),
            ("<a></b>", "a(!"),
            ("<a>", "a(!"),
            ("<a b=c/>", "!"),
            ("<a b='1'c='2'/>", "!"),
            ("<a b='1/>", "!"),
            ("<!-- a", "!"),
            ("</a>", "!"),
        ] {
            assert_eq!(told(text), expected, "{text}");
        }
    }
}
