//! As much of XML as the lists in installers and disk images of Apple need: tags, and
//! the text between them. Nothing in it can lead to another file.

pub enum Part<'a> {
    /// With its attributes as they are written.
    Open(&'a str, &'a str),
    Close(&'a str),
    Text(String),
}

pub struct Xml<'a> {
    rest: &'a str,
    /// A tag that closes itself.
    closed: Option<&'a str>,
}

impl<'a> Xml<'a> {
    pub fn new(text: &'a str) -> Self {
        Self {
            rest: text,
            closed: None,
        }
    }
}

impl<'a> Iterator for Xml<'a> {
    type Item = Part<'a>;

    fn next(&mut self) -> Option<Part<'a>> {
        if let Some(name) = self.closed.take() {
            return Some(Part::Close(name));
        }
        loop {
            let Some(tag) = self.rest.strip_prefix('<') else {
                if self.rest.is_empty() {
                    return None;
                }
                let end = self.rest.find('<').unwrap_or(self.rest.len());
                let (text, rest) = self.rest.split_at(end);
                self.rest = rest;
                return Some(Part::Text(plain(text)));
            };
            let until = |mark: &str| {
                let (inner, rest) = tag.split_once(mark)?;
                Some((inner, rest))
            };
            if let Some(text) = tag.strip_prefix("![CDATA[") {
                let (text, rest) = text.split_once("]]>")?;
                self.rest = rest;
                return Some(Part::Text(text.to_owned()));
            }
            if tag.starts_with("!--") {
                self.rest = until("-->")?.1;
                continue;
            }
            let (inner, rest) = until(">")?;
            self.rest = rest;
            if inner.starts_with(['?', '!']) {
                continue;
            }
            if let Some(name) = inner.strip_prefix('/') {
                return Some(Part::Close(name.trim()));
            }
            let (inner, is_closed) = match inner.strip_suffix('/') {
                Some(inner) => (inner, true),
                None => (inner, false),
            };
            let (name, about) = inner.split_once(char::is_whitespace).unwrap_or((inner, ""));
            self.closed = is_closed.then_some(name);
            return Some(Part::Open(name, about));
        }
    }
}

/// The value of an attribute.
pub fn value<'a>(about: &'a str, name: &str) -> Option<&'a str> {
    let mut rest = about;
    while let Some((key, after)) = rest.split_once('=') {
        let after = after.trim_start();
        let quote = after.chars().next().filter(|c| matches!(c, '"' | '\''))?;
        let (value, next) = after[1..].split_once(quote)?;
        if key.trim() == name {
            return Some(value);
        }
        rest = next;
    }
    None
}

/// With the letters for which a name or a number is written.
fn plain(text: &str) -> String {
    if !text.contains('&') {
        return text.to_owned();
    }
    let mut all = String::new();
    let mut parts = text.split('&');
    all.extend(parts.next());
    for part in parts {
        let known = part.split_once(';').and_then(|(name, rest)| {
            let letter = match name {
                "lt" => '<',
                "gt" => '>',
                "amp" => '&',
                "quot" => '"',
                "apos" => '\'',
                _ => {
                    let number = name.strip_prefix('#')?;
                    let number = match number.strip_prefix(['x', 'X']) {
                        Some(number) => u32::from_str_radix(number, 16),
                        None => number.parse(),
                    };
                    char::from_u32(number.ok()?)?
                }
            };
            Some((letter, rest))
        });
        match known {
            Some((letter, rest)) => {
                all.push(letter);
                all.push_str(rest);
            }
            None => {
                all.push('&');
                all.push_str(part);
            }
        }
    }
    all
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tags_and_text() {
        let text = "<?xml version='1.0'?><!DOCTYPE a><a b='1' c = \"2\">x &lt;&#65;&no;\
            <!-- <d> --><e/><![CDATA[<f>]]></a>";
        let parts: Vec<_> = Xml::new(text)
            .map(|part| match part {
                Part::Open(name, about) => format!("+{name}{}", value(about, "c").unwrap_or("")),
                Part::Close(name) => format!("-{name}"),
                Part::Text(text) => text,
            })
            .collect();
        assert_eq!(parts, ["+a2", "x <A&no;", "+e", "-e", "<f>", "-a"]);
    }
}
