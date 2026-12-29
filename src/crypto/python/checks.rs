//! What a program says of the check of certificates: `verify=False`,
//! `context.check_hostname = False`.

use super::{
    connections,
    flow::{Program, Term, Terms},
    module::{At, Node, Set},
    parser::Pass,
};
use crate::crypto::checks::Checks;

/// What is known of the check at one place.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub(super) struct Told {
    pub checks: Checks,
    /// It may be off, which is only known when the program runs.
    pub maybe: bool,
}

/// How the value of an argument or attribute says it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum How {
    /// `False` turns it off.
    Verify,
    /// `CERT_NONE` does.
    Needs,
    /// `False` only takes the name of the host out of it.
    Hostname,
    /// A dictionary with settings for `ssl`.
    Options,
}

/// The arguments that say it, of what opens connections or keeps them.
fn arguments(path: &str) -> &'static [(&'static str, How)] {
    const VERIFY: &[(&str, How)] = &[("verify", How::Verify)];
    const SSL: &[(&str, How)] = &[
        ("cert_reqs", How::Needs),
        ("assert_hostname", How::Hostname),
        ("check_hostname", How::Hostname),
    ];
    match path.split(['.', '(']).next().unwrap_or(path) {
        "requests" | "httpx" => VERIFY,
        "aiohttp" => &[("ssl", How::Verify), ("verify_ssl", How::Verify)],
        "urllib3" | "ssl" => SSL,
        "websocket" => &[("sslopt", How::Options)],
        _ => &[],
    }
}

/// What keeps connections with TLS or opens them later on, to addresses that it
/// isn't given here.
pub(super) fn is_client(path: &str) -> bool {
    matches!(
        path,
        "httpx.Client"
            | "httpx.AsyncClient"
            | "httpx.HTTPTransport"
            | "httpx.AsyncHTTPTransport"
            | "aiohttp.TCPConnector"
            | "aiohttp.connector.TCPConnector"
            | "ssl.wrap_socket"
            | "urllib3.PoolManager"
            | "urllib3.poolmanager.PoolManager"
            | "urllib3.ProxyManager"
            | "urllib3.poolmanager.ProxyManager"
            | "urllib3.HTTPSConnectionPool"
            | "urllib3.connectionpool.HTTPSConnectionPool"
    )
}

/// Something of a library that has the check turned off by itself.
pub(super) fn is_unchecked(path: &str) -> bool {
    path == "ssl._create_unverified_context"
}

/// How the value counts, if this is set on an object of a library, or on
/// something that isn't known.
fn attribute(object: Option<&str>, name: &str) -> Option<How> {
    let is_ssl = object.is_none_or(|path| {
        ["ssl.", "OpenSSL.", "urllib3."]
            .iter()
            .any(|start| path.starts_with(start))
    });
    match name {
        "verify" if object.is_some_and(connections::is_client) => Some(How::Verify),
        "verify_mode" if is_ssl => Some(How::Needs),
        "check_hostname" if is_ssl => Some(How::Hostname),
        _ => None,
    }
}

impl Program<'_> {
    /// What the arguments of a call say.
    pub(super) fn checks(&mut self, call: (u32, u32), path: &str) -> Told {
        let mut told = Told::default();
        for (name, how) in arguments(path) {
            for value in self.named(call, name) {
                self.says(&value, *how, &mut told);
            }
        }
        told
    }

    /// What is given by this name, also with `**{…}`. What can be in one that
    /// isn't known is nothing that the code shows.
    fn named(&mut self, call: (u32, u32), wanted: &str) -> Vec<Terms> {
        let (module, number) = call;
        let modules = self.modules;
        let mut out = Vec::new();
        for (pass, value) in &modules[module as usize].calls[number as usize].args {
            match pass {
                Pass::Name(name) if self.names.text(*name) == wanted => {
                    out.push(self.terms(module, *value));
                }
                Pass::Spread | Pass::Keywords => {
                    let spread = self.terms(module, *value);
                    out.extend(self.in_dictionary(&spread, wanted));
                }
                _ => {}
            }
        }
        out
    }

    fn in_dictionary(&mut self, terms: &Terms, wanted: &str) -> Vec<Terms> {
        let modules = self.modules;
        let mut out = Vec::new();
        for term in terms.iter() {
            let Term::Many(module, at) = term else {
                continue;
            };
            let whole = self.whole(*module, *at);
            for (module, at) in whole.parts.iter().copied() {
                let here = &modules[module as usize];
                let Node::Dict(from, count) = here.nodes[at as usize] else {
                    continue;
                };
                for [key, value] in here.part(from, count).as_chunks::<2>().0 {
                    self.steps = self.steps.saturating_sub(1);
                    if self.steps == 0 {
                        return out;
                    }
                    if self.is_text(module, *key, wanted) {
                        out.push(self.terms(module, *value));
                    }
                }
            }
        }
        out
    }

    fn is_text(&self, module: u32, at: At, wanted: &str) -> bool {
        matches!(self.modules[module as usize].nodes[at as usize],
            Node::Text(text) if self.names.text(text) == wanted)
    }

    fn says(&mut self, value: &Terms, how: How, told: &mut Told) {
        if how == How::Options {
            for (name, how) in arguments("ssl") {
                for value in self.in_dictionary(value, name) {
                    self.says(&value, *how, told);
                }
            }
            return;
        }
        told.maybe |= value.is_empty();
        let (mut offs, mut others) = (0, 0);
        for term in value.iter() {
            let is_off = match term {
                Term::Bool(on) => how != How::Needs && !on,
                Term::Int(number) => *number == 0,
                Term::Text(text) => {
                    how == How::Needs && matches!(self.names.text(*text), "CERT_NONE" | "NONE")
                }
                Term::Library { path, .. } => {
                    let path = self.names.text(*path);
                    // Where a program is told from outside what to do.
                    told.maybe |= path.starts_with("os.") || path.starts_with("sys.");
                    how == How::Needs && path.ends_with("CERT_NONE")
                }
                Term::Open => {
                    told.maybe = true;
                    false
                }
                _ => false,
            };
            *(if is_off { &mut offs } else { &mut others }) += 1;
        }
        // Where it can be both, a caller or a table chooses.
        told.maybe |= offs > 0 && others > 0;
        if offs > 0 && others == 0 {
            told.checks = told.checks.max(match how {
                How::Hostname => Checks::HostnameOff,
                _ => Checks::Off,
            });
        }
    }

    /// What is set on an object: `session.verify = False`.
    pub(super) fn sets_checks(&mut self, module: u32, set: &Set) -> Told {
        let mut told = Told::default();
        let Some(name) = set.name.map(|name| self.names.text(name).to_owned()) else {
            return told;
        };
        if !matches!(&*name, "verify" | "verify_mode" | "check_hostname") {
            return told;
        }
        let objects = self.terms(module, set.object);
        let how = match &objects[..] {
            [] => attribute(None, &name),
            objects => objects.iter().find_map(|term| match term {
                Term::Open => attribute(None, &name),
                Term::Library { path, .. } => attribute(Some(self.names.text(*path)), &name),
                _ => None,
            }),
        };
        if let Some(how) = how {
            let value = self.terms(module, set.value);
            self.says(&value, how, &mut told);
        }
        told
    }
}
