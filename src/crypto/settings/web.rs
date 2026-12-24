//! Programs that connect to an address they are given. Only the address says that
//! they use TLS, and most of their options have other values.

use super::{
    super::address::{of, Address},
    meaning::{OPEN, OPEN_NAMED},
};

/// What the words of a command say of its connections.
#[derive(Default, PartialEq, Debug)]
pub(super) struct Web {
    pub tls: bool,
    pub ssh: bool,
    /// An address isn't known before it runs.
    pub open: bool,
    /// An unknown program is given an address with TLS.
    pub handed: bool,
}

impl Web {
    fn takes(&mut self, word: &str) {
        match said(word) {
            Address::Tls => self.tls = true,
            Address::Open => self.open = true,
            Address::Plain => {}
        }
    }
}

fn said(word: &str) -> Address {
    of(word.trim_start_matches(['"', '\'']), &[OPEN, OPEN_NAMED])
}

/// Programs that connect to each address they are given.
const CLIENTS: &[&str] = &[
    "ab", "apk", "apt", "apt-get", "aria2c", "axel", "brew", "cargo", "choco", "composer", "conda",
    "dnf", "elinks", "gem", "hey", "http", "https", "hurl", "k6", "kubectl", "helm", "links",
    "lynx", "microdnf", "npm", "npx", "oc", "pip", "pip3", "pnpm", "poetry", "rpm", "skopeo",
    "svn", "tdnf", "uv", "vegeta", "w3m", "websocat", "wrk", "xh", "yarn", "yt-dlp", "yum",
    "zypper",
];

/// Programs that only look at texts and files.
const LOCAL: &[&str] = &[
    "awk", "basename", "case", "cat", "cut", "declare", "dirname", "echo", "egrep", "expr",
    "fgrep", "find", "for", "gawk", "grep", "in", "jq", "local", "perl", "printf", "read",
    "readonly", "return", "sed", "set", "test", "tr", "true", "typeset", "yq", "[", "[[", ":",
];

/// Options of curl with a value of one letter, and those of wget.
const CURL: &str = "AbcCdDeEFhHKmoPQrtTuUwxXyYz";
const WGET: &str = "oaeiBtOTwQPUlARDIX";

/// Long options with a value that is no address to connect to.
const VALUES: &[&str] = &[
    "aws-sigv4",
    "ca-certificate",
    "ca-directory",
    "cacert",
    "capath",
    "cert",
    "cert-type",
    "certificate",
    "ciphers",
    "config",
    "connect-timeout",
    "connect-to",
    "continue-at",
    "cookie",
    "cookie-jar",
    "curves",
    "cut-dirs",
    "data",
    "data-ascii",
    "data-binary",
    "data-raw",
    "data-urlencode",
    "directory-prefix",
    "dns-timeout",
    "domains",
    "dump-header",
    "exclude-directories",
    "form",
    "form-string",
    "header",
    "http-password",
    "http-user",
    "interface",
    "json",
    "key",
    "key-type",
    "level",
    "limit-rate",
    "max-filesize",
    "max-redirs",
    "max-redirect",
    "max-time",
    "method",
    "netrc-file",
    "noproxy",
    "output",
    "output-dir",
    "output-document",
    "output-file",
    "pass",
    "password",
    "pinnedpubkey",
    "post-data",
    "post-file",
    "private-key",
    "progress",
    "proto",
    "proto-default",
    "proto-redir",
    "proxy-header",
    "proxy-user",
    "quota",
    "range",
    "read-timeout",
    "referer",
    "request",
    "resolve",
    "retry",
    "retry-connrefused",
    "retry-delay",
    "retry-max-time",
    "secure-protocol",
    "speed-limit",
    "speed-time",
    "timeout",
    "tls-max",
    "tls13-ciphers",
    "tries",
    "unix-socket",
    "upload-file",
    "url-query",
    "user",
    "user-agent",
    "wait",
    "write-out",
];

/// The words of `curl` and `wget`. These come from another program if it is fed.
pub(super) fn download(name: &str, words: &[String], is_fed: bool) -> Web {
    let mut web = Web::default();
    let letters = if name == "curl" { CURL } else { WGET };
    let (mut has_any, mut is_asking) = (false, false);
    let mut words = words.iter();
    while let Some(word) = words.next() {
        if let Some(option) = word.strip_prefix("--") {
            let (option, value) = match option.split_once('=') {
                Some((option, value)) => (option, Some(value)),
                None => (option, None),
            };
            match option {
                "help" | "version" | "manual" => is_asking = true,
                "ssl" | "ssl-reqd" | "ftp-ssl" | "ftp-ssl-reqd" => web.tls = true,
                "proto-default" | "proto" => {
                    let value = value.or_else(|| words.next().map(String::as_str));
                    let value = value.unwrap_or_default().trim_matches(['"', '\'']);
                    web.tls |= matches!(value, "https" | "=https" | "-all,https" | "ftps");
                }
                "url" => {
                    has_any = true;
                    let value = value.or_else(|| words.next().map(String::as_str));
                    web.takes(value.unwrap_or_default());
                }
                "config" | "input-file" => {
                    has_any = true;
                    let value = value.or_else(|| words.next().map(String::as_str));
                    listed(&mut web, value.unwrap_or_default());
                }
                _ if VALUES.contains(&option) => {
                    if value.is_none() {
                        words.next();
                    }
                }
                // The address of a proxy, or of a server for names.
                _ => web.tls |= value.is_some_and(|value| said(value) == Address::Tls),
            }
            continue;
        }
        if let Some(option) = word.strip_prefix('-').filter(|option| !option.is_empty()) {
            is_asking |= option.starts_with('V') || word == "-h";
            // `-nv` of wget has no value.
            let is_none = name == "wget" && option.starts_with('n');
            let at = option.find(|letter| letters.contains(letter));
            let Some(at) = at.filter(|_| !is_none) else {
                continue;
            };
            let value = match &option[at + 1..] {
                "" => words.next().map_or("", String::as_str),
                value => value,
            };
            match (name, &option[at..=at]) {
                ("curl", "x") => web.tls |= said(value) == Address::Tls,
                ("curl", "K") | ("wget", "i") => {
                    has_any = true;
                    listed(&mut web, value);
                }
                _ => {}
            }
            continue;
        }
        has_any = true;
        web.takes(word);
    }
    web.open |= !has_any && !is_asking && (is_fed || web != Web::default());
    web
}

/// A file with addresses in it, which can be at one itself.
fn listed(web: &mut Web, value: &str) {
    web.open = true;
    web.tls |= said(value) == Address::Tls;
}

/// Any other program.
pub(super) fn other(name: &str, words: &[String]) -> Web {
    let mut web = Web::default();
    if name == "git" {
        git(&mut web, words);
        return web;
    }
    let is_tls = |word: &String| {
        let value = match word.split_once('=') {
            Some((option, value)) if option.starts_with('-') => value,
            _ => word,
        };
        said(value) == Address::Tls
    };
    if !LOCAL.contains(&name) && words.iter().any(is_tls) {
        web.tls = CLIENTS.contains(&name);
        web.handed = !web.tls;
    }
    // `https a.b` of HTTPie
    web.tls |= name == "https" && !words.is_empty();
    web
}

fn git(web: &mut Web, words: &[String]) {
    let mut words = words.iter();
    let verb = loop {
        match words.next().map(String::as_str) {
            Some("-c" | "-C") => {
                words.next();
            }
            Some(word) if word.starts_with('-') => {}
            word => break word,
        }
    };
    let is_connecting = matches!(
        verb,
        Some("clone" | "fetch" | "pull" | "push" | "ls-remote" | "submodule" | "archive")
    );
    if !is_connecting {
        return;
    }
    // Options that have a word of their own.
    const TAKES: &[&str] = &[
        "-b",
        "--branch",
        "--depth",
        "-o",
        "--origin",
        "-c",
        "--config",
        "--reference",
        "-j",
        "--jobs",
        "--filter",
        "--shallow-since",
        "--template",
        "--separate-git-dir",
        "-u",
        "--upload-pack",
    ];
    let mut is_first = true;
    while let Some(word) = words.next() {
        if TAKES.contains(&word.as_str()) {
            words.next();
            continue;
        }
        if word.starts_with('-') {
            continue;
        }
        let host = word.split(['/', ':']).next().unwrap_or(word);
        match said(word) {
            Address::Tls => web.tls = true,
            _ if word.starts_with("ssh://") || host.contains('@') && word.contains(':') => {
                web.ssh = true;
            }
            // Others name something that was set up before, or a branch.
            Address::Open => web.open |= is_first && matches!(verb, Some("clone" | "ls-remote")),
            Address::Plain => {}
        }
        is_first = false;
    }
}
