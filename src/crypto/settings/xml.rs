//! XML, as far as settings need it: elements, what they have, and text. Nothing
//! that a document defines for itself is put in, since that can be made endless.

use super::{
    super::algorithms::hash,
    meaning::{is_open, Reader, BROKEN, CHOSEN, OPEN, TOO_MUCH, UNKNOWN},
};

pub(super) enum Event<'a> {
    Open {
        name: &'a str,
        attributes: Vec<Attribute<'a>>,
        line: u32,
    },
    Text(String, u32),
    Close,
}

pub(super) struct Attribute<'a> {
    pub name: &'a str,
    pub value: String,
    pub line: u32,
}

/// The Android source resource names the digest of the TLS public key.
pub(super) fn android_pins(reader: &mut Reader, text: &str) {
    const MAX_TEXT: usize = 1 << 20;
    const MAX_DEPTH: usize = 64;
    static ROOT: [u8; 23] = crate::turned(b"network-security-config");
    static PIN_SET: [u8; 7] = crate::turned(b"pin-set");
    static PIN: [u8; 3] = crate::turned(b"pin");
    static DIGEST: [u8; 6] = crate::turned(b"digest");
    static CERTIFICATES: [u8; 12] = crate::turned(b"certificates");
    static OVERRIDE: [u8; 12] = crate::turned(b"overridePins");
    static SRC: [u8; 3] = crate::turned(b"src");
    static EXPIRATION: [u8; 10] = crate::turned(b"expiration");
    let (root, pin_set, pin, digest) = (
        crate::mark(&ROOT),
        crate::mark(&PIN_SET),
        crate::mark(&PIN),
        crate::mark(&DIGEST),
    );
    if text.len() > MAX_TEXT || reader.file.budget.spend(text.len()).is_none() {
        return reader.missed("", 1, TOO_MUCH);
    }
    let mut xml = Xml::new(text);
    let certificates = crate::mark(&CERTIFICATES);
    let override_pins = crate::mark(&OVERRIDE);
    let src = crate::mark(&SRC);
    let expiration = crate::mark(&EXPIRATION);
    let mut parents: Vec<&str> = Vec::new();
    let mut seen_root = false;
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
                let name = name.rsplit(':').next().unwrap_or(name);
                if parents.is_empty() {
                    if seen_root || name.as_bytes() != root {
                        return reader.missed("", line, BROKEN);
                    }
                    seen_root = true;
                }
                if parents.len() == MAX_DEPTH {
                    return reader.missed("", line, TOO_MUCH);
                }
                for attr in &attributes {
                    if is_open(&attr.value)
                        && (name.as_bytes() != pin || attr.name.as_bytes() != digest)
                    {
                        reader.missed("", attr.line, CHOSEN);
                    }
                }
                if name.as_bytes() == pin {
                    let mut attributes = attributes
                        .iter()
                        .filter(|attr| attr.name.as_bytes() == digest);
                    match attributes.next().filter(|_| attributes.next().is_none()) {
                        Some(attr)
                            if parents
                                .last()
                                .is_some_and(|parent| parent.as_bytes() == pin_set)
                                && attr.value.eq_ignore_ascii_case("SHA-256") =>
                        {
                            reader.tls("pin.digest", attr.line);
                            reader.set(
                                &[hash("SHA-256").expect("known digest")],
                                "pin.digest",
                                attr.line,
                            );
                        }
                        Some(attr) if is_open(&attr.value) || attr.value.starts_with('@') => {
                            reader.missed("pin.digest", attr.line, CHOSEN);
                        }
                        _ => reader.missed("pin.digest", line, UNKNOWN),
                    }
                } else if name.as_bytes() == certificates {
                    for attr in attributes {
                        if attr.name.as_bytes() == override_pins && attr.value == "true" {
                            reader.missed(
                                "certificates.overridePins",
                                attr.line,
                                "can override public-key pins",
                            );
                        } else if attr.name.as_bytes() == src && attr.value == "user" {
                            reader.missed(
                                "certificates.src",
                                attr.line,
                                "trusts user certificates",
                            );
                        }
                    }
                } else if name.as_bytes() == pin_set {
                    for attr in attributes
                        .iter()
                        .filter(|attr| attr.name.as_bytes() == expiration)
                    {
                        if date_shape(attr.value.as_bytes()) {
                            reader.into.note(
                                reader.file.path,
                                format!("pin-set expiration is {}", attr.value),
                            );
                        } else if !is_open(&attr.value) {
                            reader.missed("pin-set.expiration", attr.line, UNKNOWN);
                        }
                    }
                }
                parents.push(name);
            }
            Ok(Event::Close) => {
                parents.pop();
            }
            Ok(Event::Text(_, line)) if parents.is_empty() => {
                return reader.missed("", line, BROKEN)
            }
            Ok(Event::Text(text, line)) if is_open(&text) => reader.missed("", line, CHOSEN),
            Ok(Event::Text(..)) => {}
            Err(()) => return reader.missed("", xml.line(), BROKEN),
        }
    }
    if !seen_root {
        reader.missed("", 1, BROKEN);
    }
}

fn date_shape(value: &[u8]) -> bool {
    matches!(value, [year @ .., b'-', m1, m2, b'-', d1, d2]
        if year.len() == 4 && year.iter().chain([m1, m2, d1, d2]).all(u8::is_ascii_digit))
}

/// It ends at the end of the text, or with an error where it isn't XML.
pub(super) struct Xml<'a> {
    rest: &'a str,
    line: u32,
    /// The elements that are open.
    open: Vec<&'a str>,
    /// The last one was closed where it began: `<a/>`.
    closes: bool,
    done: bool,
    unresolved: Option<u32>,
}

impl<'a> Xml<'a> {
    pub(super) fn new(text: &'a str) -> Self {
        Self {
            rest: text.trim_start_matches('\u{feff}'),
            line: 1,
            open: Vec::new(),
            closes: false,
            done: false,
            unresolved: None,
        }
    }

    pub(super) fn line(&self) -> u32 {
        self.line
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

    fn element(&mut self) -> Option<Event<'a>> {
        let line = self.line;
        self.take(1);
        let name = self.name()?;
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
            let name = self.name()?;
            self.space();
            self.rest.starts_with('=').then(|| self.take(1))?;
            self.space();
            let quote = match self.rest.as_bytes().first()? {
                b'"' => "\"",
                b'\'' => "'",
                _ => return None,
            };
            self.take(1);
            let value = decoded(self.until(quote)?);
            attributes.push(Attribute { name, value, line });
        }
        self.open.push(name);
        Some(Event::Open {
            name,
            attributes,
            line,
        })
    }

    fn doctype(&mut self) -> Option<()> {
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
                let name = self.name()?;
                self.space();
                self.rest.starts_with('>').then(|| self.take(1))?;
                return (self.open.pop()? == name).then_some(Some(Event::Close));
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
