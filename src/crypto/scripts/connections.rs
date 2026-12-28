//! Connections that are opened with something that uses TLS by itself. Only the
//! address says so: `Net::HTTP.get(URI("https://…"))`.

use super::{
    code::{Kind, HOLE},
    program::{Program, Use, Value, Values},
    Language,
};
use crate::crypto::address::{is_tls, of, Address};

/// How a function is given its address.
#[derive(Clone, Copy, PartialEq, Debug)]
pub(super) enum How {
    /// First, or behind the method of HTTP, or in options.
    First,
    /// The same for something that doesn't need one yet.
    Maybe,
    /// Also the path of a file, which most of them are.
    File,
    /// `curl_setopt($a, CURLOPT_URL, "https://…")`
    Option,
}

const VERBS: &[&str] = &["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];
const METHODS: &[&str] = &[
    "get", "post", "put", "patch", "delete", "head", "options", "request",
];

/// The functions that go by the names of the methods of HTTP.
fn is_method(name: &str) -> bool {
    let small = name.to_ascii_lowercase();
    let small = small.strip_suffix("async").unwrap_or(&small);
    METHODS.contains(&small)
        || matches!(
            small,
            "execute" | "mirror" | "post_form" | "request_uri" | "ws_connect" | "websocket"
        )
}

/// The modules of Perl that have functions, and not only objects.
pub(super) fn has_functions(module: &str) -> bool {
    matches!(
        module,
        "HTTP::Request::Common" | "LWP::Simple" | "AnyEvent::HTTP"
    )
}

/// Whether the function opens a connection to an address that it is given.
pub(super) fn opens(language: Language, class: &str, name: &str) -> Option<How> {
    use How::{File, First, Maybe, Option as Set};
    let is_plain = class.is_empty();
    match language {
        Language::Php => {
            let (class, name) = (class.to_ascii_lowercase(), name.to_ascii_lowercase());
            match (&*class, &*name) {
                ("", "curl_init") => Some(Maybe),
                ("", "curl_setopt" | "curl_setopt_array") => Some(Set),
                ("", "fsockopen" | "pfsockopen" | "stream_socket_client")
                | ("", "stream_socket_server" | "drupal_http_request") => Some(First),
                ("", "file_get_contents" | "fopen" | "copy" | "readfile" | "file")
                | ("", "simplexml_load_file" | "get_headers" | "getimagesize") => Some(File),
                ("", _)
                    if name.starts_with("wp_remote_") || name.starts_with("wp_safe_remote_") =>
                {
                    let is_request = is_method(name.rsplit('_').next().unwrap_or(&name));
                    is_request.then_some(First)
                }
                ("soapclient", "new") => Some(First),
                ("guzzlehttp\\client" | "symfony\\component\\httpclient\\httpclient", _)
                    if matches!(&*name, "new" | "create") =>
                {
                    Some(Maybe)
                }
                ("guzzlehttp\\psr7\\request" | "http_request2", "new")
                | ("laminas\\http\\client" | "zend\\http\\client", "new" | "seturi")
                | ("http_request2", "seturl") => Some(First),
                (
                    "guzzlehttp\\client"
                    | "http"
                    | "illuminate\\support\\facades\\http"
                    | "requests"
                    | "wporg\\requests\\requests"
                    | "curl\\curl"
                    | "httpful\\request"
                    | "unirest\\request",
                    _,
                ) if is_method(&name) => Some(First),
                _ => None,
            }
        }
        Language::Ruby => match (class, name) {
            ("" | "Kernel", "open") => Some(File),
            ("URI", "open") | ("OpenURI", "open_uri") => Some(First),
            ("Net::HTTP", "get" | "get_response" | "get_print" | "post" | "post_form") => {
                Some(First)
            }
            ("RestClient::Request" | "Typhoeus::Request", "execute" | "new")
            | ("WebSocket::Client::Simple", "connect")
            | ("Faye::WebSocket::Client", "new")
            | ("Down", "download" | "open")
            | ("Curl::Easy", "new" | "perform" | "http_get" | "http_post")
            | ("RestClient::Resource", "new")
            | ("Wasabi" | "Savon", "client") => Some(First),
            ("Faraday" | "Faraday::Connection" | "Excon" | "HTTPX", "new" | "with")
            | ("Patron::Session", "new") => Some(Maybe),
            (
                "Faraday"
                | "Faraday::Connection"
                | "HTTParty"
                | "RestClient"
                | "HTTP"
                | "HTTPX"
                | "Typhoeus"
                | "Excon"
                | "HTTPClient"
                | "Curl"
                | "Mechanize"
                | "Patron::Session"
                | "Unirest",
                _,
            ) if is_method(name) => Some(First),
            _ => None,
        },
        Language::Perl => match (class, name) {
            ("HTTP::Request", "new") => Some(First),
            ("REST::Client" | "Mojo::UserAgent", "new") => Some(Maybe),
            ("SOAP::Lite", "proxy" | "service") => Some(First),
            ("HTTP::Request::Common", "GET" | "POST" | "PUT" | "DELETE" | "HEAD" | "PATCH")
            | ("LWP::Simple", "get" | "getprint" | "getstore" | "head" | "mirror")
            | ("AnyEvent::HTTP", "http_get" | "http_post" | "http_head" | "http_request") => {
                Some(First)
            }
            (
                "LWP::UserAgent"
                | "LWP::RobotUA"
                | "LWP"
                | "HTTP::Tiny"
                | "HTTP::Thin"
                | "WWW::Mechanize"
                | "Mojo::UserAgent"
                | "REST::Client"
                | "Furl"
                | "LWP::UserAgent::Determined",
                _,
            ) if is_method(name) => Some(First),
            ("WWW::Curl::Easy" | "Net::Curl::Easy", "setopt") => Some(Set),
            _ => None,
        },
        Language::Lua => match (class, name) {
            ("socket.http" | "copas.http" | "http.request" | "requests" | "luasec.https", _)
                if is_method(name) || name == "new_from_uri" =>
            {
                Some(First)
            }
            ("resty.http", "request_uri" | "connect") => Some(First),
            ("cURL" | "lcurl", "easy") | ("cURL", "easy_init") => Some(Maybe),
            ("" | "http", "http_request") if is_plain => Some(First),
            _ => None,
        },
    }
}

/// Whether what a file is asked for by name can take an address with TLS.
pub(super) fn is_asking(name: &str) -> bool {
    is_method(name)
}

/// Classes that hold an address, or a request that was looked at when it was made.
fn holds(class: &str) -> Option<bool> {
    let last = class.rsplit(['\\', ':', '.']).next().unwrap_or(class);
    match last {
        "URI" | "Uri" | "URL" => Some(true),
        "Request" => Some(false),
        _ => None,
    }
}

impl Program<'_> {
    /// What the address says that a function is given.
    pub(super) fn addresses(&self, how: How, found: &Use) -> Vec<Address> {
        let mut out = Vec::new();
        let all = &found.arguments;
        if how == How::Option {
            self.set(all, &mut out);
        } else {
            for (at, (start, end)) in all.iter().take(2).enumerate() {
                let is_last = at + 1 == all.len();
                if at == 0 && !is_last && self.is_verb(*start, *end) {
                    continue;
                }
                // `f(url: "https://…")`, whose names stand among the arguments.
                match self.pair_of(all).filter(|_| at == 0) {
                    Some(range) => {
                        self.keyed_by(range, &mut out);
                    }
                    None if how == How::Maybe && self.is_list(*start, *end) => {}
                    None => self.said(*start, *end, 0, &mut out),
                }
                break;
            }
            if out.is_empty() && how == How::First {
                out.push(Address::Open);
            }
        }
        if how == How::File && !out.contains(&Address::Tls) {
            let is_address = all.first().is_some_and(|(start, end)| {
                (*start..*end)
                    .take(40)
                    .any(|at| is_called_address(self.text(at)))
            });
            if !is_address {
                out.clear();
            }
        }
        out.sort_unstable();
        out.dedup();
        out
    }

    /// Options without an address in them, which can come later.
    fn is_list(&self, start: u32, end: u32) -> bool {
        let known = self.value_of(start, end).known;
        let lists = known.iter().filter_map(|value| match value {
            Value::List(from, to) => Some((*from, *to)),
            _ => None,
        });
        let mut lists = lists.peekable();
        lists.peek().is_some() && lists.all(|range| !self.keyed_by(range, &mut Vec::new()))
    }

    fn is_verb(&self, start: u32, end: u32) -> bool {
        // `HTTP::Request->new(GET => "https://…")`
        let name = String::from_utf8_lossy(self.text(start));
        if start + 1 == end && VERBS.contains(&&*name) {
            return true;
        }
        self.value_of(start, end).known.iter().any(|value| {
            matches!(value, Value::Text(text) | Value::Name(text)
                if VERBS.iter().any(|verb| text.eq_ignore_ascii_case(verb)))
        })
    }

    /// Where the options are, if the function is given these alone.
    fn pair_of(&self, all: &[(u32, u32)]) -> Option<(u32, u32)> {
        let (from, to) = (all.first()?.0, all.last()?.1);
        KEYS.iter()
            .any(|key| self.option(from, to, key).0.is_some())
            .then_some((from, to))
    }

    fn keyed_by(&self, (from, to): (u32, u32), out: &mut Vec<Address>) -> bool {
        let mut has_any = false;
        for key in KEYS {
            let Some((from, to)) = self.option(from, to, key).0 else {
                continue;
            };
            has_any = true;
            // `scheme = "https"`
            let is_https = |value: &Value| matches!(value, Value::Text(text) if text == "https");
            if self.value_of(from, to).known.iter().any(is_https) {
                out.push(Address::Tls);
            } else {
                self.said(from, to, 4, out);
            }
        }
        has_any
    }

    /// `curl_setopt($a, CURLOPT_URL, b)` and the same with a list.
    fn set(&self, all: &[(u32, u32)], out: &mut Vec<Address>) {
        let is_url = |at: u32| matches!(self.text(at), b"CURLOPT_URL" | b"\\CURLOPT_URL");
        // Perl calls it on an object, and has brackets behind the name.
        for (at, (start, _)) in all.iter().enumerate().take(2) {
            if is_url(*start) {
                if let Some((start, end)) = all.get(at + 1) {
                    self.said(*start, *end, 0, out);
                    return;
                }
            }
        }
        let Some((start, end)) = all.get(1) else {
            return;
        };
        for value in self.value_of(*start, *end).known {
            if let Value::List(from, to) = value {
                if let Some((from, to)) = self.option(from, to, "CURLOPT_URL").0 {
                    self.said(from, to, 0, out);
                }
            }
        }
    }

    fn said(&self, start: u32, end: u32, deep: u32, out: &mut Vec<Address>) {
        // A long text is known by how it begins.
        if let Some(text) = self.fixed(start).filter(|_| self.next(start) == end) {
            return out.push(of(text, &[HOLE]));
        }
        let Values { known, open, .. } = self.value_of(start, end);
        let mut is_open = open;
        for value in known {
            match value {
                Value::Text(text) => out.push(of(&text, &[HOLE])),
                Value::List(from, to) if deep < 4 => {
                    is_open |= !self.keyed_by((from, to), out);
                }
                Value::Made(class, text) if holds(&class) == Some(true) => {
                    out.push(of(&text, &[HOLE]));
                }
                Value::Object(class) | Value::Made(class, _) if holds(&class) == Some(false) => {
                    return out.push(Address::Plain);
                }
                Value::Null => {}
                _ => is_open = true,
            }
        }
        if !is_open {
            return;
        }
        // `URI::join("https://…", a)`, `"https://" + b.c`
        let mut inside = (start..end).take(40);
        let is_known = inside.any(|at| {
            let text = match self.kind(at) {
                Some(Kind::Text | Kind::Open) => self.fixed(at),
                _ => None,
            };
            text.is_some_and(|text| is_tls(text.as_bytes()))
        });
        out.push(match is_known {
            true => Address::Tls,
            false => Address::Open,
        });
    }
}

/// Where options have the address.
const KEYS: &[&str] = &[
    "url", "uri", "base_uri", "base_url", "wsdl", "host", "location", "scheme",
];

/// Whether a name says that it holds an address, and not the path of a file.
fn is_called_address(name: &[u8]) -> bool {
    let small = name.to_ascii_lowercase();
    ["url", "uri", "endpoint", "webhook", "href"]
        .iter()
        .any(|word| crate::contains(&small, word.as_bytes()))
}
