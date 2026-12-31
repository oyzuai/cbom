//! XML, as far as settings need it: elements, what they have, and text. Nothing
//! that a document defines for itself is put in, since that can be made endless.

use super::meaning::OPEN;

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

/// It ends at the end of the text, or with an error where it isn't XML.
pub(in crate::crypto) struct Xml<'a> {
    rest: &'a str,
    line: u32,
    /// The elements that are open.
    open: Vec<&'a str>,
    /// The last one was closed where it began: `<a/>`.
    closes: bool,
    done: bool,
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
            let value = decoded(self.until(quote)?);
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
                    return Some(Some(Event::Text(decoded(text), line)));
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
fn decoded(text: &str) -> String {
    let mut parts = text.split('&');
    let mut out = parts.next().unwrap_or_default().to_owned();
    for part in parts {
        let Some((name, rest)) = part.split_once(';') else {
            out.push('&');
            out.push_str(part);
            continue;
        };
        let number = name.strip_prefix('#').and_then(|number| {
            let code = match number.strip_prefix(['x', 'X']) {
                Some(number) => u32::from_str_radix(number, 16),
                None => number.parse(),
            };
            char::from_u32(code.ok()?).filter(|letter| *letter > '\u{1}')
        });
        out.push(match name {
            "amp" => '&',
            "lt" => '<',
            "gt" => '>',
            "quot" => '"',
            "apos" => '\'',
            _ => number.unwrap_or(OPEN),
        });
        out.push_str(rest);
    }
    out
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
