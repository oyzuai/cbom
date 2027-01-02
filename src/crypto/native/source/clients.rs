//! Direct client constructors, address arguments and explicit TLS settings.
//! Match a library's header and receiver or namespace together.
use super::{place, Checks, Evidence, Kind, Kind::*, Reader, Value, ADDRESS, MAX_HEAD};

const UNCLEAR_RECEIVER: &str = "calls connectToHostEncrypted on a receiver whose type is unclear";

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
}

#[derive(Clone, Copy)]
struct Scope {
    depth: usize,
    end: usize,
}

pub(super) struct Receiver<'a> {
    pub(super) name: &'a str,
    pub(super) ty: &'a str,
    scope: Scope,
    // Only the first intervening declaration matters. A new client gets its
    // own slot, even if it reuses a name hidden in an enclosing block.
    hidden: Option<(Scope, bool)>,
}

#[derive(Clone, Copy, PartialEq)]
enum Local {
    Manager,
    Other,
    Inferred,
}

// Only top-level commas introduce another name of this type. Bind it when
// we reach that comma, after calls in the preceding initializer.
pub(super) struct Declaration<'a> {
    start: usize,
    ty: Local,
    groups: usize,
    end: Option<usize>,
    range: Option<&'a str>,
}

// Read a simple named type and one declarator from a declaration boundary.
// Later declarators share the type but have their own pointer and qualifiers.
fn declarator<'a>(
    tokens: &mut impl Iterator<Item = &'a Kind<'a>>,
    previous: Option<Local>,
    parameter: bool,
) -> Option<(Local, &'a str, bool)> {
    let mut tokens = tokens.peekable();
    let mut kind = tokens.next()?;
    let ty = if let Some(ty) = previous {
        ty
    } else {
        // A case can label a declaration directly. Neither :: nor the
        // colon in a conditional expression ends the label.
        while !parameter && matches!(kind, Word("case" | "default")) {
            let mut conditionals = 0;
            loop {
                match tokens.next()? {
                    Sign(b':') if matches!(tokens.peek(), Some(Sign(b':'))) => {
                        tokens.next()?;
                    }
                    Sign(b'?') => conditionals += 1,
                    Sign(b':') if conditionals > 0 => conditionals -= 1,
                    Sign(b':') => break,
                    Sign(b';' | b'{' | b'}') => return None,
                    _ => {}
                }
            }
            kind = tokens.next()?;
        }
        while matches!(
            kind,
            Word("static" | "constexpr" | "extern" | "thread_local" | "const" | "volatile")
        ) {
            kind = tokens.next()?;
        }
        if matches!(kind, Word("struct" | "class")) {
            kind = tokens.next()?;
        }
        // Leading :: names the global type. A named namespace may supply
        // a different class with the same name.
        if kind == &Sign(b':') && tokens.next()? == &Sign(b':') {
            kind = tokens.next()?;
        }
        let mut qualified = false;
        loop {
            let Word(class) = *kind else {
                return None;
            };
            if super::STATEMENTS.contains(&class) {
                return None;
            }
            kind = tokens.next()?;
            if kind != &Sign(b':') {
                break match class {
                    "QNetworkAccessManager" if !qualified => Local::Manager,
                    "auto" => Local::Inferred,
                    _ => Local::Other,
                };
            }
            if tokens.next()? != &Sign(b':') {
                return None;
            }
            qualified = true;
            kind = tokens.next()?;
        }
    };
    while matches!(kind, Word("const" | "volatile")) {
        kind = tokens.next()?;
    }
    if matches!(kind, Sign(b'*' | b'&')) {
        kind = tokens.next()?;
        while matches!(kind, Word("const" | "volatile")) {
            kind = tokens.next()?;
        }
    }
    let Word(name) = *kind else {
        return None;
    };
    let range = match tokens.next()? {
        Sign(b':') if !parameter && previous.is_none() => true,
        Sign(b',' | b'[') => false,
        Sign(b')') if parameter => false,
        Sign(b';' | b'(' | b'{') if !parameter => false,
        Sign(b'=') if tokens.next()? != &Sign(b'=') => false,
        _ => return None,
    };
    Some((ty, name, range))
}

impl<'a> Reader<'a, '_> {
    pub(super) fn leave_client_scopes(&mut self, at: usize) {
        let active = |scope: Scope| scope.depth <= self.cpp_depth && at < scope.end;
        self.client_receivers.retain_mut(|r| {
            r.hidden = r.hidden.filter(|&(scope, _)| active(scope));
            active(r.scope)
        });
    }

    pub(super) fn bind_client(&mut self, name: &'a str, ty: &'a str, depth: usize, end: usize) {
        let scope = Scope { depth, end };
        if self.client_receivers.len() < 32 {
            self.client_receivers.push(Receiver {
                name,
                ty,
                scope,
                hidden: None,
            });
        } else {
            self.reasons.insert(ADDRESS);
            self.hide_manager(name, scope, false);
        }
    }

    fn hide_manager(&mut self, name: &str, scope: Scope, uncertain: bool) {
        if let Some(r) = self
            .client_receivers
            .iter_mut()
            .rev()
            .find(|r| r.name == name)
        {
            if r.ty == "QNetworkAccessManager" {
                r.hidden.get_or_insert((scope, uncertain));
            }
        }
    }

    // Keep the shared receiver slots in source order. For a manager, only
    // read top-level parameters of the list identified by the function reader.
    pub(super) fn client_parameters(
        &mut self,
        head: std::ops::Range<usize>,
        open: usize,
        depth: usize,
    ) -> Option<()> {
        let (mut start, mut groups) = (open + 1, 0_usize);
        for at in head {
            self.file.budget.spend(1)?;
            let kind = &self.all[at].kind;
            if matches!(kind, Word(ty) if self.clients.receiver(ty)) {
                self.client_receiver(at, depth)?;
            }
            if !self.clients.qt || at < start {
                continue;
            }
            match kind {
                Sign(b',' | b')') if groups == 0 => {
                    let parameter = &self.all[start..=at];
                    self.file.budget.spend(parameter.len().min(MAX_HEAD))?;
                    let mut kinds = parameter.iter().take(MAX_HEAD).map(|t| &t.kind);
                    if let Some((Local::Manager, name, _)) = declarator(&mut kinds, None, true) {
                        self.bind_client(name, "QNetworkAccessManager", depth, self.all.len());
                    }
                    start = if kind == &Sign(b')') {
                        self.all.len()
                    } else {
                        at + 1
                    };
                }
                Sign(b'(' | b'[' | b'{') => groups += 1,
                Sign(b')' | b']' | b'}') => groups = groups.saturating_sub(1),
                _ => {}
            }
        }
        Some(())
    }

    pub(super) fn qt_local(
        &mut self,
        at: usize,
        head: usize,
        current: &mut Option<Declaration<'a>>,
    ) -> Option<()> {
        let kind = &self.all[at].kind;
        let first = match current {
            Some(decl) if decl.groups == 0 && decl.range.is_none() && kind == &Sign(b',') => at + 1,
            Some(decl) => {
                match kind {
                    Sign(b';' | b')' | b'}') if decl.groups == 0 => {
                        // The loop variable is in scope in the body, but
                        // the range expression still sees the outer name.
                        if let (Sign(b')'), Some(name)) = (kind, decl.range) {
                            self.qt_bind(decl, name, 0)?;
                        }
                        *current = None;
                    }
                    Sign(b'(' | b'[' | b'{') => decl.groups += 1,
                    Sign(b')' | b']' | b'}') => decl.groups = decl.groups.saturating_sub(1),
                    _ => {}
                }
                return Some(());
            }
            None => {
                if !matches!(kind, Word(_) | Sign(b':'))
                    || at != head
                        && !self.in_control(at)
                        && !matches!(self.all[at - 1].kind, Sign(b')') | Word("else" | "do"))
                {
                    return Some(());
                }
                at
            }
        };

        let mut kinds = self.all[first..].iter().take(MAX_HEAD).map(|t| &t.kind);
        let before = kinds.len();
        let catch = self.in_control(at) && self.all[at - 2].kind == Word("catch");
        let binding = declarator(&mut kinds, current.as_ref().map(|d| d.ty), catch);
        self.file.budget.spend(before - kinds.len())?;
        let Some((ty, name, range)) = binding else {
            *current = None;
            return Some(());
        };
        let decl = current.get_or_insert(Declaration {
            start: first,
            ty,
            groups: 0,
            end: None,
            range: range.then_some(name),
        });
        if range {
            return Some(());
        }
        if !matches!(kind, Word(_)) {
            self.leave_client_scopes(at);
        }
        let offset = first - decl.start;
        self.qt_bind(decl, name, offset)
    }

    fn qt_bind(&mut self, decl: &mut Declaration<'a>, name: &'a str, offset: usize) -> Option<()> {
        self.file.budget.spend(self.client_receivers.len())?;
        let uncertain = decl.ty == Local::Inferred || offset > MAX_HEAD;
        let manager = decl.ty == Local::Manager && !uncertain;
        if !manager
            && !self
                .client_receivers
                .iter()
                .any(|r| r.name == name && r.ty == "QNetworkAccessManager")
        {
            return Some(());
        }
        let end = match decl.end {
            Some(end) => end,
            None => *decl.end.insert(self.client_scope_end(decl.start)?),
        };
        let depth = self.cpp_depth;
        if manager {
            self.bind_client(name, "QNetworkAccessManager", depth, end);
        } else {
            self.hide_manager(name, Scope { depth, end }, uncertain);
        }
        Some(())
    }

    // Other client types still bind at the class name. Find their scope
    // before any namespace and storage qualifiers.
    pub(super) fn client_type(&self, mut at: usize) -> Option<usize> {
        while at >= 2 && self.all[at - 1].kind == Sign(b':') && self.all[at - 2].kind == Sign(b':')
        {
            self.file.budget.spend(2)?;
            at -= 2;
            if at == 0
                || !matches!(self.all[at - 1].kind, Word(w) if !matches!(w, "const" | "volatile" | "static"))
            {
                break;
            }
            self.file.budget.spend(1)?;
            at -= 1;
        }
        while at > 0 && matches!(self.all[at - 1].kind, Word("const" | "volatile" | "static")) {
            self.file.budget.spend(1)?;
            at -= 1;
        }
        Some(at)
    }

    fn in_control(&self, ty: usize) -> bool {
        ty >= 2
            && self.all[ty - 1].kind == Sign(b'(')
            && matches!(
                self.all[ty - 2].kind,
                Word("if" | "for" | "while" | "switch" | "catch")
            )
    }

    pub(super) fn client_scope_end(&self, start: usize) -> Option<usize> {
        if self.in_control(start) {
            return self.control_end(start - 2);
        }
        let Some(previous) = start.checked_sub(1) else {
            return Some(self.all.len());
        };
        match self.all[previous].kind {
            // A declaration used as an unbraced body ends with that statement.
            Sign(b')') | Word("else" | "do") => return self.control_end(start),
            Sign(b';') => {
                // A condition can follow an initializer in the same header.
                let mut groups = 0;
                for i in (previous.saturating_sub(super::MAX_HEAD)..previous).rev() {
                    self.file.budget.spend(1)?;
                    match self.all[i].kind {
                        Sign(b')' | b']' | b'}') => groups += 1,
                        Sign(b'(' | b'[' | b'{') if groups > 0 => groups -= 1,
                        Sign(b'(') if self.in_control(i + 1) => return self.control_end(i - 1),
                        Sign(b'(' | b'{' | b';') if groups == 0 => break,
                        _ => {}
                    }
                }
            }
            _ => {}
        }
        Some(self.all.len())
    }

    // A condition or initializer belongs to the controlled statement, including
    // its else arm. Count unbraced nested ifs so each else binds to the nearest.
    fn control_end(&self, at: usize) -> Option<usize> {
        let mut groups = 0_usize;
        let mut branches = 0;
        let mut do_loops = 0;
        for (i, token) in self.all.iter().enumerate().skip(at) {
            self.file.budget.spend(1)?;
            match token.kind {
                Word("if") if groups == 0 => branches += 1,
                Word("do") if groups == 0 => do_loops += 1,
                Sign(b'(' | b'[' | b'{') => groups += 1,
                Sign(b')' | b']' | b'}') => groups = groups.saturating_sub(1),
                _ => {}
            }
            if groups == 0 && matches!(token.kind, Sign(b';' | b'}')) {
                match self.all.get(i + 1).map(|t| &t.kind) {
                    Some(Word("while")) if do_loops > 0 => do_loops -= 1,
                    Some(Word("else")) if branches > 0 => branches -= 1,
                    _ => return Some(i + 1),
                }
            }
        }
        Some(self.all.len())
    }

    // Remember only literal header names and exact one-argument forwards.
    // A different definition shadows the old one, even when unsupported.
    pub(super) fn client_macro(
        &mut self,
        definition: &'a [super::Token<'a>],
        unconditional: bool,
    ) -> Option<bool> {
        let Some((first, body)) = definition.split_first() else {
            return Some(false);
        };
        let Word(name) = first.kind else {
            return Some(false);
        };
        self.client_macros.remove(name);
        if !unconditional || body.len() > 20 || name.len() > 128 {
            return Some(false);
        }
        self.file.budget.spend(body.len() * 8)?;
        let parts: Vec<_> = body.iter().map(|t| &t.kind).collect();
        let alias = match parts.as_slice() {
            [Text(path)] if path.len() <= 96 => Alias::Header(path.clone()),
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
        let forwarded = matches!(alias, Alias::Forward(_));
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
            let index = at.checked_sub(offset)?;
            let Word(name) = kind(index)? else {
                return None;
            };
            let receiver = self
                .client_receivers
                .iter()
                .rev()
                .find(|r| r.name == *name)?;
            if receiver.ty == "QNetworkAccessManager" {
                // A member or namespace name is not the local manager.
                let mut before = self.all[..index].iter().rev().map(|t| &t.kind);
                if matches!(
                    (before.next(), before.next()),
                    (Some(Sign(b'.')), _)
                        | (Some(Sign(b'>')), Some(Sign(b'-')))
                        | (Some(Sign(b':')), Some(Sign(b':')))
                ) {
                    return None;
                }
            }
            Some(receiver)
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
            "connectToHostEncrypted" if direct => match receiver() {
                Some(r) if r.ty == "QSslSocket" => {}
                Some(r) if r.ty == "QNetworkAccessManager" => {
                    if let Some((_, uncertain)) = r.hidden {
                        if uncertain {
                            self.reasons.insert(UNCLEAR_RECEIVER);
                        }
                        return Some(());
                    }
                }
                _ => return Some(()),
            },
            "startClientEncryption"
                if direct && receiver().is_some_and(|r| r.ty == "QSslSocket") => {}
            "open" if direct && receiver().is_some_and(|r| r.ty == "QWebSocket") => {
                return self.cpp_address(at, 0, occurrence())
            }
            "connect" if direct && receiver().is_some_and(|r| r.ty == "websocket_client") => {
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
