//! Direct client constructors, address arguments and explicit TLS settings.
//! Match a library's header and receiver or namespace together.
use super::{place, Checks, Evidence, Kind::*, Reader, Token, Value, ADDRESS};
use std::collections::HashSet;

#[derive(Default)]
pub(super) struct Headers {
    pub(super) cpr: bool,
    pub(super) qt: bool,
    socket: bool,
    web: bool,
    httplib: bool,
    poco: bool,
    boost: bool,
    rest: bool,
    lws: bool,
    mongoose: bool,
    grpc: bool,
    pq: bool,
    mysql: bool,
    redis: bool,
}

impl Headers {
    pub(super) fn include(&mut self, path: &str) -> bool {
        match path {
            "cpr/cpr.h" | "cpr/api.h" => self.cpr = true,
            "QtNetwork" | "QtNetwork/QtNetwork" => {
                self.qt = true;
                self.socket = true;
            }
            "QNetworkAccessManager"
            | "QtNetwork/QNetworkAccessManager"
            | "QtNetwork/qnetworkaccessmanager.h" => self.qt = true,
            "QSslSocket" | "QtNetwork/QSslSocket" | "QtNetwork/qsslsocket.h" => self.socket = true,
            "QWebSocket"
            | "QtWebSockets/QWebSocket"
            | "QtWebSockets/qwebsocket.h"
            | "QtWebSockets" => self.web = true,
            "httplib.h" | "httplib/httplib.h" => self.httplib = true,
            "Poco/Net/HTTPSClientSession.h" => self.poco = true,
            "boost/beast/ssl.hpp"
            | "boost/beast.hpp"
            | "boost/asio/ssl.hpp"
            | "boost/asio/ssl/context.hpp" => self.boost = true,
            "cpprest/http_client.h" | "cpprest/ws_client.h" => self.rest = true,
            "libwebsockets.h" | "libwebsockets/lws-client.h" => self.lws = true,
            "mongoose.h" => self.mongoose = true,
            "grpcpp/grpcpp.h" | "grpcpp/security/credentials.h" => self.grpc = true,
            "libpq-fe.h" | "postgresql/libpq-fe.h" => self.pq = true,
            "mysql.h" | "mysql/mysql.h" | "mariadb/mysql.h" => self.mysql = true,
            "hiredis/hiredis_ssl.h" | "hiredis_ssl.h" => self.redis = true,
            _ => return false,
        }
        true
    }

    pub(super) fn receiver(&self, word: &str) -> bool {
        match word {
            "QNetworkAccessManager" => self.qt,
            "QSslSocket" => self.socket,
            "QWebSocket" => self.web,
            "websocket_client" => self.rest,
            _ => false,
        }
    }
}

pub(super) enum Alias<'a> {
    Header(String),
    Forward(&'a str),
    OpenSsl(&'a str),
}

// Track only provably inactive sides for OpenSSL wrappers. Unknown
// conditions can hide a selector but cannot establish its header.
#[derive(Default)]
pub(super) struct Branches(Vec<Branch>);

struct Branch {
    inactive: bool,
    taken: bool,
}

impl Branches {
    pub(super) fn inactive(&self) -> bool {
        self.0.last().is_some_and(|side| side.inactive)
    }

    pub(super) fn directive(&mut self, word: &str, rest: &[Token]) {
        let test = match (word, rest) {
            (
                "if" | "elif",
                [Token {
                    kind: Number(value),
                    ..
                }, Token { kind: End, .. }, ..],
            ) => Some(*value),
            _ => None,
        };
        match word {
            "if" | "ifdef" | "ifndef" => {
                let parent = self.inactive();
                self.0.push(Branch {
                    inactive: parent || test == Some(0),
                    taken: parent || test == Some(1),
                });
            }
            "else" | "elif" | "elifdef" | "elifndef" => {
                if let Some(side) = self.0.last_mut() {
                    side.inactive = side.taken || test == Some(0);
                    side.taken |= word == "else" || test == Some(1);
                }
            }
            "endif" => {
                self.0.pop();
            }
            _ => {}
        }
    }
}

#[derive(Default)]
pub(super) struct Selectors<'a> {
    pub(super) header: bool,
    pub(super) declared: HashSet<&'a str>,
    replaced: HashSet<&'a str>,
    pub(super) branches: Branches,
}

pub(super) fn openssl_selector(name: &str) -> bool {
    matches!(
        name,
        "EVP_get_digestbyname" | "EVP_get_cipherbyname" | "EVP_MD_fetch" | "EVP_CIPHER_fetch"
    )
}

impl<'a> Reader<'a, '_> {
    // Remember only literal header names and exact one-argument forwards.
    // A different definition shadows the old one, even when unsupported.
    pub(super) fn client_macro(
        &mut self,
        definition: &'a [super::Token<'a>],
        define: bool,
        unconditional: bool,
    ) -> Option<bool> {
        let Some((first, body)) = definition.split_first() else {
            return Some(false);
        };
        let Word(name) = first.kind else {
            return Some(false);
        };
        if self.selectors.branches.inactive()
            && (openssl_selector(name)
                || matches!(self.client_macros.get(name), Some(Alias::OpenSsl(_))))
        {
            return Some(false);
        }
        self.client_macros.remove(name);
        // Only an unconditional undef can prove the replacement is gone.
        // It cannot remove the function declaration itself.
        if openssl_selector(name) {
            if define {
                self.selectors.replaced.insert(name);
            } else if unconditional && body.is_empty() {
                self.selectors.replaced.remove(name);
            }
        }
        if !define || !unconditional || body.len() > 20 || name.len() > 128 {
            return Some(false);
        }
        self.file.budget.spend(body.len() * 8)?;
        let parts: Vec<_> = body.iter().map(|t| &t.kind).collect();
        let alias = match parts.as_slice() {
            [Text(path)] if path.len() <= 96 => Alias::Header(path.clone()),
            [Sign(b'('), Word(arg), Sign(b')'), Word(call @ ("EVP_get_digestbyname" | "EVP_get_cipherbyname")), Sign(b'('), Word(value), Sign(b')')]
            | [Sign(b'('), Word(arg), Sign(b')'), Word(call @ ("EVP_MD_fetch" | "EVP_CIPHER_fetch")), Sign(b'('), Word("NULL"), Sign(b','), Word(value), Sign(b','), Word("NULL"), Sign(b')')]
                if self.openssl_target(call)
                    && value == arg
                    && arg != call
                    && *arg != "NULL"
                    && name != *call =>
            {
                Alias::OpenSsl(call)
            }
            [Sign(b'<'), .., Sign(b'>')] => {
                let Some(path) = super::headers::angle_path(&body[1..body.len() - 1]) else {
                    return Some(false);
                };
                Alias::Header(path)
            }
            [Sign(b'('), Word(arg), Sign(b')'), Word("cpr"), Sign(b':'), Sign(b':'), Word(verb), Sign(b'('), Word("cpr"), Sign(b':'), Sign(b':'), Word("Url"), Sign(open), Word(url), Sign(close), Sign(b')')]
                if self.clients.cpr
                    && !matches!(*arg, "cpr" | "Url")
                    && arg != verb
                    && arg == url
                    && matches!((open, close), (b'(', b')') | (b'{', b'}'))
                    && matches!(
                        *verb,
                        "Get" | "Post" | "Put" | "Patch" | "Delete" | "Head" | "Options"
                    ) =>
            {
                Alias::Forward(verb)
            }
            [Sign(b'('), Word(arg), Sign(b')'), Word(call), Sign(b'('), Word(manager), Sign(b','), Word(url), Sign(b','), Word(callback), Sign(b','), Word("NULL") | Number(0), Sign(b')')]
                if self.clients.mongoose
                    && arg != call
                    && *arg != "NULL"
                    && arg == url
                    && manager != arg
                    && callback != arg
                    && matches!(*call, "mg_http_connect" | "mg_ws_connect") =>
            {
                Alias::Forward(call)
            }
            _ => return Some(false),
        };
        if let Alias::Header(path) = &alias {
            if !Headers::default().include(path) {
                return Some(false);
            }
        }
        if self.client_macros.len() >= 32 {
            self.reasons
                .insert("has more client macros than are followed");
            return Some(false);
        }
        let forwarded = matches!(alias, Alias::Forward(_) | Alias::OpenSsl(_));
        // Only a parenthesis touching the name defines a function-like macro.
        let end = name.as_ptr().addr() - self.source.as_ptr().addr() + name.len();
        if forwarded && self.source.as_bytes().get(end) != Some(&b'(') {
            return Some(false);
        }
        self.client_macros.insert(name, alias);
        Some(forwarded)
    }
}

impl Reader<'_, '_> {
    pub(super) fn openssl_target(&self, call: &str) -> bool {
        self.selectors.header
            && !self.selectors.branches.inactive()
            && !self.selectors.declared.contains(call)
            && !self.selectors.replaced.contains(call)
    }

    pub(super) fn client(&mut self, at: usize, word: &str, caller: Option<&str>) -> Option<()> {
        let h = &self.clients;
        let kind = |at: usize| self.all.get(at).map(|t| &t.kind);
        let opening = |at: usize| matches!(kind(at), Some(Sign(b'(' | b'{')));
        let direct = opening(at + 1);
        let constructor = direct || matches!(kind(at + 1), Some(Word(_))) && opening(at + 2);
        let scope = || self.scope(at);
        let occurrence = || place(self.file, Evidence::Source, self.all[at].line, word, caller);
        let receiver = || {
            let offset = match at.checked_sub(1).and_then(kind) {
                Some(Sign(b'.')) => 2,
                Some(Sign(b'>')) if at >= 2 && kind(at - 2) == Some(&Sign(b'-')) => 3,
                _ => return None,
            };
            let Word(name) = kind(at.checked_sub(offset)?)? else {
                return None;
            };
            self.client_receivers
                .iter()
                .rev()
                .find(|(_, manager, _)| manager == name)
                .map(|(_, _, ty)| *ty)
        };
        let target = at + usize::from(!direct);
        match word {
            "SSLClient" if h.httplib && constructor && scope() == "httplib" => {}
            "Client" if h.httplib && constructor && scope() == "httplib" => {
                return self.cpp_address(target, 0, occurrence())
            }
            "make_unique" | "make_shared"
                if h.poco && scope() == "std" && kind(at + 1) == Some(&Sign(b'<')) =>
            {
                let class = if kind(at + 2) == Some(&Word("Poco"))
                    && kind(at + 3) == Some(&Sign(b':'))
                    && kind(at + 4) == Some(&Sign(b':'))
                    && kind(at + 5) == Some(&Word("Net"))
                    && kind(at + 6) == Some(&Sign(b':'))
                    && kind(at + 7) == Some(&Sign(b':'))
                {
                    at + 8
                } else {
                    at + 2
                };
                if kind(class) != Some(&Word("HTTPSClientSession"))
                    || kind(class + 1) != Some(&Sign(b'>'))
                    || kind(class + 2) != Some(&Sign(b'('))
                {
                    return Some(());
                }
            }
            "HTTPSClientSession" if h.poco && constructor && matches!(scope(), "Net" | "") => {}
            "context" if h.boost && constructor && scope() == "ssl" => {}
            "http_client" if h.rest && constructor && matches!(scope(), "client" | "") => {
                return self.cpp_address(target, 0, occurrence())
            }
            "SslCredentials" if h.grpc && direct && scope() == "grpc" => {}
            "connectToHostEncrypted" | "startClientEncryption"
                if direct && receiver() == Some("QSslSocket") => {}
            "open" if direct && receiver() == Some("QWebSocket") => {
                return self.cpp_address(at, 0, occurrence())
            }
            "connect" if direct && receiver() == Some("websocket_client") => {
                return self.cpp_address(at, 0, occurrence())
            }
            "mg_ws_connect" | "mg_http_connect" if h.mongoose && direct => {
                return self.cpp_address(at, 1, occurrence())
            }
            "mg_tls_init" if h.mongoose && direct => {}
            "redisInitiateSSLWithContext" | "redisInitiateSSL" if h.redis && direct => {}
            "mysql_ssl_set" if h.mysql && direct => {}
            "mysql_options" if h.mysql && direct => {
                if !matches!(
                    self.argument(at + 1, 1)?.as_slice(),
                    [Value::Name("MYSQL_OPT_SSL_MODE")]
                ) {
                    return Some(());
                }
                match self.argument(at + 1, 2)?.as_slice() {
                    [Value::Name("SSL_MODE_DISABLED")] => return Some(()),
                    [Value::Name(
                        "SSL_MODE_REQUIRED"
                        | "SSL_MODE_VERIFY_CA"
                        | "SSL_MODE_VERIFY_IDENTITY"
                        | "SSL_MODE_PREFERRED",
                    )] => {}
                    _ => {
                        self.reasons.insert(ADDRESS);
                        return Some(());
                    }
                }
            }
            "PQconnectdb" | "PQconnectStart" if h.pq && direct => {
                let values = self.argument(at + 1, 0)?;
                let [Value::Text(text)] = values.as_slice() else {
                    self.reasons.insert(ADDRESS);
                    return Some(());
                };
                self.file.budget.spend(text.len())?;
                let mode = text
                    .split([' ', '\t', '\n', '?', '&'])
                    .filter_map(|s| s.strip_prefix("sslmode="))
                    .next_back();
                match mode.map(|m| m.trim_matches('\'')) {
                    Some("require" | "verify-ca" | "verify-full" | "prefer" | "allow") => {}
                    Some("disable") => return Some(()),
                    _ => {
                        self.reasons.insert(ADDRESS);
                        return Some(());
                    }
                }
            }
            "lws_client_connect_via_info" if h.lws && direct => match self.websocket_mode(at)? {
                Some(true) => {}
                Some(false) => return Some(()),
                None => {
                    self.reasons.insert(ADDRESS);
                    return Some(());
                }
            },
            _ => return Some(()),
        }
        self.into.found_checked(Checks::Unseen, occurrence());
        Some(())
    }

    // Only the latest assignment to this structure in the same block counts.
    fn websocket_mode(&self, at: usize) -> Option<Option<bool>> {
        let values = self.argument(at + 1, 0)?;
        let [Value::Name(name)] = values.as_slice() else {
            return Some(None);
        };
        for at in (at.saturating_sub(128)..at).rev() {
            self.file.budget.spend(8)?;
            let kind = |i: usize| self.all.get(at + i).map_or(&End, |t| &t.kind);
            if matches!(kind(0), Sign(b'{' | b'}')) {
                break;
            }
            if kind(0) == &Word(name)
                && kind(1) == &Sign(b'.')
                && kind(2) == &Word("ssl_connection")
                && kind(3) == &Sign(b'=')
            {
                return Some(match kind(4) {
                    Word("LCCSCF_USE_SSL") if matches!(kind(5), Sign(b';')) => Some(true),
                    Number(0) if matches!(kind(5), Sign(b';')) => Some(false),
                    _ => None,
                });
            }
        }
        Some(None)
    }
}
