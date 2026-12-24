//! Connections that a program opens with a library that uses TLS by itself. Only
//! the address says so: `https://…`.

use super::{
    flow::{Program, Term},
    module::{At, Node},
    parser::Pass,
};
use crate::crypto::settings::{OPEN, OPEN_NAMED};

/// What the address of a connection says of TLS.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub(super) enum Address {
    Plain,
    Tls,
    /// It isn't known before the program runs.
    Open,
}

/// Which argument is the address, by its place and names.
pub(super) type Place = (usize, &'static [&'static str]);

const URL: &[&str] = &["url"];

/// Where the function gets its address, if it opens a connection to one.
pub(super) fn opens(path: &str) -> Option<Place> {
    let (library, _) = path.split_once('.')?;
    let last = path.rsplit('.').next()?;
    let is = |end: &str| path.strip_prefix(library) == Some(end);
    match library {
        "requests" | "httpx" => {
            if last.ends_with(')') {
                return None;
            }
            match last {
                "get" | "post" | "put" | "delete" | "head" | "patch" | "options"
                    if !path.contains(").headers") && !path.contains(").cookies") =>
                {
                    // `requests.get(url).headers.get(name)`
                    let of = &path[..path.len() - last.len() - 1];
                    is_client(of).then_some((0, URL))
                }
                "request" | "stream" | "build_request" => {
                    is_client(&path[..path.len() - last.len() - 1]).then_some((1, URL))
                }
                "Request" => Some((1, URL)),
                // The addresses after it begin with this one.
                "Client" | "AsyncClient" if library == "httpx" => Some((usize::MAX, &["base_url"])),
                _ => None,
            }
        }
        "aiohttp" => match last {
            "ClientSession" => Some((0, &["base_url"])),
            "request" if is(".request") => Some((1, URL)),
            _ => {
                let of = path.strip_suffix(last)?;
                let is_session = matches!(
                    of,
                    "aiohttp.ClientSession()." | "aiohttp.client.ClientSession()."
                );
                match last {
                    _ if !is_session => None,
                    "get" | "post" | "put" | "delete" | "head" | "patch" | "options"
                    | "ws_connect" => Some((0, URL)),
                    "request" => Some((1, URL)),
                    _ => None,
                }
            }
        },
        "urllib" => match last {
            "urlopen" | "Request" | "urlretrieve" if path.starts_with("urllib.request.") => {
                Some((0, &["url", "fullurl"]))
            }
            "open" => (is(".request.build_opener().open") || is(".request.OpenerDirector().open"))
                .then_some((0, &["fullurl"])),
            _ => None,
        },
        "urllib3" => match last {
            "request" | "urlopen" | "request_encode_url" | "request_encode_body"
                if is(".request")
                    || path.contains("PoolManager().")
                    || path.contains("ProxyManager().") =>
            {
                Some((1, URL))
            }
            "connection_from_url" => Some((0, URL)),
            _ => None,
        },
        "websockets" => (last == "connect").then_some((0, &["uri"])),
        "websocket" => {
            matches!(last, "create_connection" | "WebSocketApp").then_some((0, &["url"]))
        }
        "xmlrpc" => is(".client.ServerProxy").then_some((0, &["uri"])),
        _ => None,
    }
}

/// The library itself, or what keeps its connections.
fn is_client(path: &str) -> bool {
    matches!(
        path,
        "requests"
            | "requests.api"
            | "requests.Session()"
            | "requests.session()"
            | "requests.sessions.Session()"
            | "requests.sessions.session()"
            | "httpx"
            | "httpx.Client()"
            | "httpx.AsyncClient()"
    )
}

/// Whether something with this method can be what keeps connections open, where
/// that isn't known.
pub(super) fn is_method(name: &str) -> Option<Place> {
    match name {
        "get" | "post" | "put" | "delete" | "head" | "patch" | "options" | "ws_connect"
        | "urlopen" | "open" => Some((0, URL)),
        "request" | "stream" => Some((1, URL)),
        _ => None,
    }
}

/// Whether the text of a program has an address with TLS as a text.
pub(super) fn has_address(text: &str) -> bool {
    text.match_indices("https:")
        .any(|(at, _)| text[..at].ends_with(['"', '\'']))
}

/// A word that a program has to use to open one of these connections.
pub(super) fn is_word(word: &str) -> bool {
    matches!(
        word,
        "requests"
            | "httpx"
            | "aiohttp"
            | "urllib"
            | "urllib3"
            | "websockets"
            | "websocket"
            | "xmlrpc"
            | "http"
            | "smtplib"
            | "imaplib"
            | "poplib"
            | "ftplib"
    )
}

/// Whether the path is of a library that opens such connections.
pub(super) fn is_of(path: &str) -> bool {
    path.split(['.', '(']).next().is_some_and(is_word)
}

/// What an address says, as far as it is known.
pub(super) fn of(text: &str) -> Address {
    let text = text.trim_start();
    let starts = |start: &str| {
        text.get(..start.len())
            .is_some_and(|begin| begin.eq_ignore_ascii_case(start))
    };
    if starts("https:") || starts("wss:") || starts("ftps:") {
        return Address::Tls;
    }
    // Nothing before the first mark tells how it begins.
    let known = text.split([OPEN, OPEN_NAMED]).next().unwrap_or(text);
    let is_cut = known.len() < text.len();
    match is_cut && !known.contains(':') && !known.starts_with('/') {
        true => Address::Open,
        false => Address::Plain,
    }
}

impl Program<'_> {
    /// What the address says that this call is given. `None` where it is optional
    /// and isn't there.
    pub(super) fn address(&mut self, call: (u32, u32), place: Place) -> Vec<Address> {
        let (module, number) = call;
        let args = &self.modules[module as usize].calls[number as usize].args;
        let is_spread = args.iter().any(|(pass, _)| *pass == Pass::Spread);
        let mut places = args.iter().take_while(|(pass, _)| *pass != Pass::Spread);
        let at = places
            .by_ref()
            .filter(|(pass, _)| *pass == Pass::Place)
            .nth(place.0);
        let named = || {
            args.iter().find(|(pass, _)| {
                matches!(pass, Pass::Name(name) if place.1.contains(&self.names.text(*name)))
            })
        };
        let Some((_, at)) = at.or_else(named) else {
            // A client doesn't have to be given one.
            let is_needed = place.1 != ["base_url"];
            return match is_spread || is_needed {
                true => vec![Address::Open],
                false => Vec::new(),
            };
        };
        let mut out = Vec::new();
        self.addresses(module, *at, 0, &mut out);
        out.sort_unstable();
        out.dedup();
        out
    }

    fn addresses(&mut self, module: u32, at: At, deep: u32, out: &mut Vec<Address>) {
        let here = &self.modules[module as usize];
        // What it says at its beginning is known of a text that is long too.
        if let Node::Text(text) = here.nodes[at as usize] {
            return out.push(of(self.names.text(text)));
        }
        for term in self.terms(module, at).iter() {
            let path = match term {
                Term::Text(text) => {
                    out.push(of(self.names.text(*text)));
                    continue;
                }
                Term::Library { path, from } => Some((self.names.text(*path).to_owned(), *from)),
                Term::Nothing => continue,
                _ => None,
            };
            match path {
                // It was looked at where the request was made.
                Some((path, _)) if path.ends_with("Request()") => {}
                // `httpx.URL("https://…")`
                Some((path, Some((module, call))))
                    if deep < 4 && matches!(&*path, "httpx.URL()" | "yarl.URL()") =>
                {
                    let args = &self.modules[module as usize].calls[call as usize].args;
                    match args.first() {
                        Some((Pass::Place, at)) => self.addresses(module, *at, deep + 1, out),
                        _ => out.push(Address::Open),
                    }
                }
                _ => {
                    let words = self.word(module, at);
                    out.extend(words.iter().map(|word| of(word)));
                    return;
                }
            }
        }
        if out.is_empty() && self.terms(module, at).is_empty() {
            out.push(Address::Open);
        }
    }
}
