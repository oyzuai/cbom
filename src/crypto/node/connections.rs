//! Connections that a script opens with something that uses TLS by itself. Only
//! the address says so: `fetch("https://…")`.

use super::{
    program::{Program, Value, Values, HOLE},
    tokens::Kind,
};
use crate::crypto::address::{self, of, Address};

/// Libraries that are called themselves, or have a function for each method of
/// HTTP, and are given the address first.
const LIBRARIES: &[&str] = &[
    "axios",
    "bent",
    "centra",
    "cross-fetch",
    "engine.io-client",
    "eventsource",
    "got",
    "isomorphic-fetch",
    "isomorphic-unfetch",
    "isomorphic-ws",
    "jquery",
    "ky",
    "ky-universal",
    "make-fetch-happen",
    "minipass-fetch",
    "needle",
    "node-fetch",
    "node-fetch-native",
    "ofetch",
    "partysocket",
    "phin",
    "popsicle",
    "reconnecting-websocket",
    "request",
    "request-promise",
    "request-promise-native",
    "socket.io-client",
    "superagent",
    "undici",
    "unfetch",
    "whatwg-fetch",
    "wretch",
    "ws",
];

/// What asks for something by its address.
const METHODS: &[&[u8]] = &[
    b"$get",
    b"ajax",
    b"connect",
    b"del",
    b"delete",
    b"fetch",
    b"get",
    b"getJSON",
    b"head",
    b"options",
    b"patch",
    b"post",
    b"postForm",
    b"put",
    b"request",
    b"stream",
];

/// Where an object for such a function has the address.
const KEYS: &[&[u8]] = &[
    b"baseURL",
    b"baseUrl",
    b"prefixUrl",
    b"url",
    b"uri",
    b"href",
    b"origin",
    b"protocol",
];

/// Functions that are there without asking for a module.
pub(super) fn is_global(name: &[u8]) -> bool {
    matches!(
        name,
        b"fetch" | b"WebSocket" | b"EventSource" | b"WebTransport" | b"importScripts"
    )
}

pub(super) fn is_method(name: &[u8]) -> bool {
    METHODS.contains(&name) || matches!(name, b"open" | b"sendBeacon") || is_global(name)
}

/// The names of jQuery, which is there without being asked for.
pub(super) fn is_jquery(object: &[u8], name: &[u8]) -> bool {
    let is_name = matches!(object, b"$" | b"jQuery");
    is_name && matches!(name, b"ajax" | b"get" | b"getJSON" | b"getScript" | b"post")
}

pub(super) fn is_tls(text: impl AsRef<[u8]>) -> bool {
    address::is_tls(text.as_ref())
}

pub(super) fn is_library(module: &str) -> bool {
    LIBRARIES.binary_search(&module).is_ok()
}

/// Whether this function of a module opens a connection to what it is given.
pub(super) fn opens(module: &str, path: &[&str]) -> bool {
    let Some(name) = path.first() else {
        return is_library(module) && !matches!(module, "undici" | "jquery");
    };
    match module {
        "http2" => *name == "connect",
        "undici" => matches!(
            *name,
            "fetch"
                | "request"
                | "stream"
                | "pipeline"
                | "connect"
                | "Client"
                | "Pool"
                | "WebSocket"
                | "EventSource"
        ),
        _ if path.len() > 1 || !is_library(module) => false,
        _ => {
            let others = [
                "create",
                "extend",
                "WebSocket",
                "EventSource",
                "io",
                "getScript",
            ];
            others.contains(name) || METHODS.contains(&name.as_bytes())
        }
    }
}

impl Program<'_> {
    /// Whether the first argument is written as an address with TLS.
    pub(super) fn is_given_tls(&self, open: u32) -> bool {
        match self.kind(open + 1) {
            Some(Kind::Text) => is_tls(self.quoted(open + 1)),
            Some(Kind::Open) => {
                self.text(open + 1) == b"`"
                    && self.kind(open + 2) == Some(Kind::Chunk)
                    && is_tls(self.text(open + 2))
            }
            _ => false,
        }
    }

    /// What the address says that a function is given, first or after the method.
    pub(super) fn addresses(&self, arguments: &[(u32, u32)]) -> Vec<Address> {
        let mut out = Vec::new();
        for (at, (start, end)) in arguments.iter().take(2).enumerate() {
            let values = self.value_of(*start, *end);
            // `request("GET", "https://…")`
            let is_method = |value: &Value| matches!(value, Value::Text(text) if is_verb(text));
            let is_last = at + 1 == arguments.len();
            if at == 0 && !is_last && values.known.iter().any(is_method) {
                continue;
            }
            self.said(&values, (*start, *end), 0, &mut out);
            break;
        }
        if arguments.is_empty() {
            out.push(Address::Open);
        }
        out.sort_unstable();
        out.dedup();
        out
    }

    fn said(&self, values: &Values, here: (u32, u32), deep: u32, out: &mut Vec<Address>) {
        // A long text is known by how it begins.
        let (mut start, end) = here;
        if self.kind(start) == Some(Kind::Text) && start + 1 == end {
            return out.push(match is_tls(self.quoted(start)) {
                true => Address::Tls,
                false => Address::Plain,
            });
        }
        // `new URL("/a", "https://…")` and `new Request("https://…")`
        start += u32::from(self.text(start) == b"new");
        let is_made = matches!(self.text(start), b"URL" | b"Request");
        if let Some(arguments) = self.called_with(start).filter(|_| is_made && deep < 4) {
            let mut inside = Vec::new();
            for (start, end) in arguments.iter().take(2).rev() {
                let values = self.value_of(*start, *end);
                self.said(&values, (*start, *end), deep + 1, &mut inside);
                if self.text(here.0 + 1) == b"Request" {
                    continue;
                }
                // The second is what the first is added to.
                if !inside.iter().all(|one| *one == Address::Plain) {
                    break;
                }
            }
            return out.append(&mut inside);
        }
        let mut is_open = values.open;
        for value in &values.known {
            match value {
                Value::Text(text) => out.push(of(text, &[HOLE])),
                Value::Object(open) if deep < 4 => {
                    let mut has_any = false;
                    for key in KEYS {
                        let found = self.option(*open, key, Some(here), Self::DEPTH);
                        if let Some(found) = found {
                            has_any = true;
                            self.said(&found, (0, 0), 4, out);
                        }
                    }
                    is_open |= !has_any;
                }
                Value::Null => {}
                _ => is_open = true,
            }
        }
        if is_open {
            out.push(Address::Open);
        }
    }
}

/// The methods of HTTP, as they are given to a function.
pub(super) fn is_verb(text: &str) -> bool {
    const ALL: &[&str] = &["GET", "POST", "PUT", "DELETE", "HEAD", "PATCH", "OPTIONS"];
    ALL.iter().any(|verb| text.eq_ignore_ascii_case(verb))
}

#[test]
fn the_libraries_are_in_order() {
    assert!(LIBRARIES.is_sorted());
}
