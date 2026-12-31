//! Addresses that something connects to: whether they start with `https:`.

use super::{
    code::Kind,
    outline::{Link, Outline},
    uses::{algorithms, Arg, Found, Reader},
    Language,
};
use crate::crypto::address::{is_tls, ADDRESS};

use std::collections::{BTreeSet, HashMap};

const MAX_DEPTH: usize = 8;

/// All that an address can be, as far as it is seen here.
#[derive(Default)]
pub(super) struct Address {
    pub is_secure: bool,
    /// `http:`, or a file.
    pub is_plain: bool,
    /// A text that doesn't say it, such as `/users`.
    pub is_part: bool,
    pub is_open: bool,
    /// Constants of other files that say it.
    pub others: BTreeSet<String>,
}

impl Address {
    pub fn of(text: &str) -> Self {
        const PLAIN: &[&str] = &["http", "ws", "file", "data", "asset", "blob", "about"];
        let mut address = Self::default();
        let start = text.trim_start();
        let scheme = start.split_once(':').map_or("", |(scheme, _)| scheme);
        if is_tls(start.as_bytes()) {
            address.is_secure = true;
        } else if PLAIN.iter().any(|one| scheme.eq_ignore_ascii_case(one)) {
            address.is_plain = true;
        } else {
            address.is_part = true;
        }
        address
    }

    pub fn add(&mut self, other: Self) {
        self.is_secure |= other.is_secure;
        self.is_plain |= other.is_plain;
        self.is_part |= other.is_part;
        self.is_open |= other.is_open;
        self.others.extend(other.others);
    }

    /// What is told of something that surely connects to it.
    pub fn found(mut self) -> Found {
        let is_told = !self.is_open && !self.is_part;
        let others = std::mem::take(&mut self.others);
        let mut found = self.known();
        found.is_address = !others.is_empty();
        found.others = others;
        if !is_told {
            found.reason = Some(ADDRESS);
        }
        found
    }

    /// The same, of something that can be more than a connection: only what is
    /// known.
    pub fn known(self) -> Found {
        let mut found = Found::default();
        if self.is_secure {
            found.algorithms.extend(algorithms("TLS"));
        }
        found
    }
}

/// Reads what an expression is the address of. Nothing if it is too much work.
pub(super) fn address(outline: &Outline, range: (u32, u32)) -> Option<Address> {
    let mut address = Address::default();
    add(outline, range, MAX_DEPTH, &mut address)?;
    Some(address)
}

fn add(outline: &Outline, range: (u32, u32), depth: usize, out: &mut Address) -> Option<()> {
    let Some(depth) = depth.checked_sub(1) else {
        out.is_open = true;
        return Some(());
    };
    let values = outline.values(range);
    out.is_open |= values.open || values.places.is_empty();
    for (from, to) in values.places {
        outline.budget.spend(16)?;
        starts(outline, (from, to), depth, out)?;
    }
    Some(())
}

/// What stands first says it: `"https://" + host`, `URL(string: "https://…")!`
fn starts(
    outline: &Outline,
    (from, to): (u32, u32),
    depth: usize,
    out: &mut Address,
) -> Option<()> {
    match outline.kind(from) {
        Some(Kind::Text) => {
            out.add(Address::of(outline.text(from)?));
            return Some(());
        }
        Some(Kind::Pieces) => {
            let end = outline.other(from);
            // An empty piece can stand in front of a hole.
            let is_empty = |at: u32| outline.text(at).is_some_and(|text| text.trim().is_empty());
            let first = (from + 1..end).take(2).find(|at| !is_empty(*at));
            return match first {
                Some(hole) if outline.kind(hole) == Some(Kind::Hole) => {
                    add(outline, (hole + 1, outline.other(hole)), depth, out)
                }
                Some(text) if outline.text(text).is_some() => {
                    out.add(Address::of(outline.text(text)?));
                    Some(())
                }
                _ => {
                    out.is_open = true;
                    Some(())
                }
            };
        }
        Some(Kind::Word) => {}
        _ => {
            out.is_open = true;
            return Some(());
        }
    }
    let (links, end) = outline.chain_in((from, to))?;
    let name: Vec<&str> = links.iter().take(2).map(|link| link.name).collect();
    let is_free = |link: &Link| link.given.is_none();
    let made = match name[..] {
        ["Uri", "https"] => {
            out.is_secure = true;
            return Some(());
        }
        ["Uri", "http" | "file"] => {
            out.is_plain = true;
            return Some(());
        }
        ["Uri", "parse" | "tryParse"] => links[1].given,
        ["Uri", ..]
        | ["URL"
        | "NSURL"
        | "URLRequest"
        | "NSURLRequest"
        | "NSMutableURLRequest"
        | "URLComponents"
        | "NSURLComponents", ..] => links[0].given,
        _ => None,
    };
    if let Some(open) = made {
        let given = outline.given(open);
        outline.budget.spend(given.len() * 8)?;
        let labelled = |wanted: &str| given.iter().find(|(label, _)| *label == Some(wanted));
        if labelled("fileURLWithPath").is_some() || labelled("filePath").is_some() {
            out.is_plain = true;
            return Some(());
        }
        // `Uri(scheme: 'https', host: host)`
        if let Some((_, scheme)) = labelled("scheme") {
            let texts = outline.texts(*scheme);
            for text in &texts.known {
                out.add(Address::of(&format!("{text}:")));
            }
            out.is_open |= texts.open || !texts.others.is_empty();
            return Some(());
        }
        // `URL(string: "/users", relativeTo: base)`
        let mut first = Address::default();
        let Some((_, range)) = given.first().filter(|(_, range)| range.0 < range.1) else {
            out.is_open = true;
            return Some(());
        };
        add(outline, *range, depth, &mut first)?;
        if let Some((_, base)) = labelled("relativeTo").filter(|_| first.is_part) {
            first.is_part = false;
            add(outline, *base, depth, &mut first)?;
        }
        out.add(first);
        return Some(());
    }
    // `Settings.server`, which only Dart's reader looks for in other files.
    let is_constant = end == to && links.iter().all(is_free) && !outline.is_own(from);
    if is_constant && outline.language == Language::Dart {
        out.others.insert(links[links.len() - 1].name.to_owned());
        return Some(());
    }
    // `base + "/users"`, `base.appendingPathComponent("users")`: what comes first
    // has to be something shorter than all of this.
    let of_this = matches!(links[0].name, "this" | "self" | "Self" | "widget");
    let shorter = match (links.len(), of_this) {
        _ if end < to => Some(end),
        (3.., true) if links[1].given.is_none() => Some(from + 3),
        (2.., false) if links[0].given.is_none() => Some(from + 1),
        (2.., false) => links[0].given.map(|open| outline.other(open) + 1),
        _ => None,
    };
    match shorter.filter(|shorter| *shorter < to) {
        Some(shorter) => add(outline, (from, shorter), depth, out),
        None => {
            out.is_open = true;
            Some(())
        }
    }
}

/// Whether the name of what a method is called on has one of these in it:
/// `client.get(…)`, `widget.api.get(…)`, `Dio().get(…)`.
pub(super) fn is_on(outline: &Outline, member: u32, parts: &[&str]) -> bool {
    let Some(mut at) = member.checked_sub(2) else {
        return false;
    };
    if outline.is(at, ")") {
        at = outline.other(at).wrapping_sub(1);
    }
    let name = outline.word(at);
    if name.len() > 256 {
        return false;
    }
    let name = name.to_ascii_lowercase();
    parts.iter().any(|part| name.contains(part))
}

const CLIENTS: &[&str] = &["api", "client", "dio", "http", "session"];

/// A method that connects to something that it is given.
pub(super) struct Method {
    pub package: &'static str,
    /// `HttpClient.getUrl`
    pub name: &'static str,
    pub which: Arg,
    /// Other things have a method with this name too.
    pub is_common: bool,
}

pub(super) const fn method(package: &'static str, name: &'static str, which: Arg) -> Method {
    Method {
        package,
        name,
        which,
        is_common: false,
    }
}

pub(super) const fn common(package: &'static str, name: &'static str, which: Arg) -> Method {
    Method {
        package,
        name,
        which,
        is_common: true,
    }
}

pub(super) type Methods = HashMap<&'static str, Vec<&'static Method>>;

/// By their own names.
pub(super) fn methods(all: &'static [Method]) -> Methods {
    let mut methods = Methods::new();
    for method in all {
        let name = method.name.rsplit('.').next().unwrap_or(method.name);
        methods.entry(name).or_default().push(method);
    }
    methods
}

/// What the call of a method connects to. Nothing in the outer one if it is too
/// much work, and in the inner one if this is another method.
pub(super) fn connects(reader: &Reader, index: u32, method: &Method) -> Option<Option<Address>> {
    let outline = reader.outline;
    outline.budget.spend(16)?;
    let open = Some(index + 1).filter(|open| outline.is(*open, "("));
    let Some(range) = reader.given(open, method.which) else {
        return Some(None);
    };
    let address = address(outline, range)?;
    // `box.get('name')`
    let is_other = method.is_common && address.is_part && !is_on(outline, index, CLIENTS);
    Some((!is_other).then_some(address))
}
