//! The settings of nginx: a name, values, and `;` or a block in braces.

use super::{
    super::{checks::Checks, Evidence, TlsVersions},
    meaning::{alone, low, names_any, Reader, Setting, BROKEN, OPEN, UNKNOWN},
    names,
};

/// Whether a text is one, by its blocks or what it says of TLS. Where its name
/// says so too, including others is enough.
pub(super) fn is_nginx(text: &str, is_named: bool) -> bool {
    text.lines().map(str::trim).any(|line| {
        let block = line.split_once('{').map(|(block, _)| block);
        let name = block.and_then(|block| block.split_whitespace().next());
        matches!(
            name,
            Some("server" | "http" | "location" | "upstream" | "stream")
        ) || is_named && line.starts_with("include ") && line.contains(';')
            || line.ends_with(';')
                && ["ssl_", "proxy_ssl_", "grpc_ssl_"]
                    .iter()
                    .any(|start| line.starts_with(start))
    })
}

/// They come with nginx, and set nothing here.
const OWN_FILES: &[&str] = &[
    "fastcgi.conf",
    "fastcgi_params",
    "koi-utf",
    "koi-win",
    "mime.types",
    "proxy_params",
    "scgi_params",
    "uwsgi_params",
    "win-utf",
];

/// Settings with texts for people, logs or other servers.
const OTHERS: &[&str] = &[
    "access_log",
    "add_header",
    "add_trailer",
    "alias",
    "charset",
    "default_type",
    "error_log",
    "error_page",
    "fastcgi_param",
    "grpc_set_header",
    "if",
    "include",
    "index",
    "load_module",
    "location",
    "log_format",
    "map",
    "proxy_hide_header",
    "proxy_pass",
    "proxy_set_header",
    "return",
    "rewrite",
    "root",
    "server",
    "server_name",
    "try_files",
    "upstream",
    "uwsgi_param",
];

pub(super) fn read(reader: &mut Reader, text: &str) {
    let mut words: Vec<String> = Vec::new();
    let (mut line, mut start) = (1, 1);
    let mut scopes = vec![Protocols::default()];
    let mut block = 0_usize;
    let mut letters = text.char_indices().peekable();
    while let Some((at, letter)) = letters.next() {
        match letter {
            '\n' => line += 1,
            _ if letter.is_whitespace() => {}
            '#' => while letters.next_if(|(_, letter)| *letter != '\n').is_some() {},
            ';' | '{' | '}' => {
                let name = words.first().map_or("", String::as_str);
                if letter == '{' && name.ends_with("_by_lua_block") {
                    // Where the code ends can only be told by reading it.
                    return reader.missed(
                        name,
                        line,
                        "has Lua in it, which is not read yet, and neither is what follows",
                    );
                }
                if letter == ';' && name == "ssl_protocols" {
                    let protocols = scopes.last_mut().unwrap();
                    protocols.seen.extend(
                        words[1..]
                            .iter()
                            .filter_map(|word| names::version(word, true)),
                    );
                    protocols.last = Some((std::mem::take(&mut words), start));
                } else {
                    directive(reader, &words, start);
                    words.clear();
                }
                match letter {
                    '{' => {
                        block += 1;
                        scopes.push(Protocols {
                            block,
                            ..Protocols::default()
                        });
                    }
                    '}' if scopes.len() == 1 => {
                        return reader.missed("", line, BROKEN);
                    }
                    '}' => scopes.pop().unwrap().tell(reader),
                    _ => {}
                }
            }
            _ => {
                if words.is_empty() {
                    start = line;
                }
                let mut word = String::new();
                let quote = (letter == '"' || letter == '\'').then_some(letter);
                if quote.is_none() {
                    word.push(letter);
                }
                let mut before = letter;
                let mut closed = quote.is_none();
                while let Some((_, next)) = letters.peek().copied() {
                    let ends = match quote {
                        Some(quote) => next == quote && before != '\\',
                        // `${name}` is a variable, and no block.
                        None => {
                            next.is_whitespace()
                                || next == ';'
                                || next == '{' && before != '$'
                                || next == '}' && !word.contains("${")
                        }
                    };
                    if ends {
                        if quote.is_some() {
                            letters.next();
                            closed = true;
                        }
                        break;
                    }
                    line += u32::from(next == '\n');
                    word.push(next);
                    before = next;
                    letters.next();
                }
                if !closed {
                    return reader.missed("", start, BROKEN);
                }
                words.push(variables(&word));
                debug_assert!(at < text.len());
            }
        }
    }
    if !words.is_empty() || scopes.len() > 1 {
        directive(reader, &words, start);
        reader.missed("", line, BROKEN);
    }
    for protocols in scopes {
        protocols.tell(reader);
    }
}

#[derive(Default)]
struct Protocols {
    block: usize,
    last: Option<(Vec<String>, u32)>,
    seen: std::collections::BTreeSet<&'static str>,
}

impl Protocols {
    fn tell(self, reader: &mut Reader) {
        let Some((words, line)) = self.last else {
            return;
        };
        let caller = reader.caller.take();
        reader.caller = Some(match caller.as_deref() {
            Some(outer) => format!("{outer}, nginx block {}", self.block),
            None => format!("nginx block {}", self.block),
        });
        directive(reader, &words, line);
        reader.tls(&words[0], line).versions.extend(self.seen);
        reader.caller = caller;
    }
}

/// The word with a mark for each variable, which nginx only knows when it runs.
fn variables(word: &str) -> String {
    let mut out = String::new();
    let mut rest = word;
    while let Some(at) = rest.find('$') {
        out.push_str(&rest[..at]);
        let name = &rest[at + 1..];
        let name = name.strip_prefix('{').unwrap_or(name);
        let end = name.find(|c: char| !c.is_ascii_alphanumeric() && c != '_');
        rest = &name[end.unwrap_or(name.len())..];
        rest = rest.strip_prefix('}').unwrap_or(rest);
        out.push(OPEN);
    }
    out.push_str(rest);
    out
}

fn directive(reader: &mut Reader, words: &[String], line: u32) {
    let Some((name, values)) = words.split_first() else {
        return;
    };
    // The same settings exist for the connections to other servers.
    let own = ["proxy_ssl", "grpc_ssl", "uwsgi_ssl", "zone_sync_ssl"];
    let own = own.iter().find(|start| name.starts_with(*start));
    let base = own.map_or(name.as_str(), |start| &name[start.len() - 3..]);
    let value = values.join(" ");
    let mut setting = |name: &str, value: &str| {
        reader.setting(&Setting {
            name,
            shown: name,
            value,
            line,
            tls: name.starts_with("ssl") || base == "ssl_conf_command",
            named: false,
            kind: "",
            beside: &alone,
        });
    };
    match base {
        "include" => {
            let file = value.rsplit('/').next().unwrap_or(&value);
            if !OWN_FILES.contains(&file) {
                reader.includes(&value, line);
            }
        }
        "ssl_protocols" => {
            let list: Option<Vec<_>> = values
                .iter()
                .map(|word| names::version(word, true))
                .collect();
            if let Some(list) = list.filter(|list| !list.is_empty()) {
                reader
                    .tls_versions(name, line, TlsVersions::list(list.iter().copied()))
                    .versions
                    .extend(list);
            } else {
                setting(name, &value);
                let versions = values.iter().filter_map(|word| names::version(word, true));
                reader.tls_versions(name, line, TlsVersions::named(versions).open());
            }
        }
        "ssl_ciphers" | "ssl_ecdh_curve" => setting(name, &value),
        "ssl_conf_command" => {
            if let Some((command, value)) = values.split_first() {
                setting(command, &value.join(" "));
            }
        }
        "ssl_certificate" | "ssl_certificate_key" => {
            reader.tls(name, line);
        }
        "ssl" if value.eq_ignore_ascii_case("on") => {
            reader.tls(name, line);
        }
        "ssl_dhparam" => {
            let dh = names::algorithms("DH").unwrap_or_default();
            reader.set(&dh, name, line);
        }
        "listen" => {
            if values.iter().any(|value| value == "ssl") {
                reader.tls("listen ssl", line);
            }
            if values.iter().any(|value| value == "quic") {
                // QUIC uses TLS 1.3 (RFC 9001, section 4.2).
                reader
                    .tls_versions("listen quic", line, TlsVersions::list(["1.3"]))
                    .versions
                    .insert("1.3");
            }
        }
        // To another server, whose certificate nginx only looks at if it is told to.
        "proxy_pass" | "grpc_pass" | "uwsgi_pass"
            if ["https://", "grpcs://", "suwsgi://"]
                .iter()
                .any(|start| value.to_ascii_lowercase().starts_with(start)) =>
        {
            reader.tls(name, line);
        }
        "ssl_verify" if own.is_some() && value.eq_ignore_ascii_case("off") => {
            reader.checked(Checks::Off, name, line, Evidence::Config);
        }
        "ssl_verify" if own.is_some() && value.eq_ignore_ascii_case("on") => {
            reader.checked(Checks::On, name, line, Evidence::Config);
        }
        "secure_link_md5" => {
            for md5 in names::algorithms("MD5").unwrap_or_default() {
                reader.found(md5, None, name, line, Evidence::Config);
            }
        }
        // They say how it is used, and not what.
        _ if base == "ssl" || HOW.iter().any(|start| base.starts_with(start)) => {}
        _ if OTHERS.contains(&base) => {}
        _ => {
            let is_named =
                |value: &String| names_any(value) && !super::meaning::is_place(&low(name), value);
            if super::meaning::is_crypto(name) || values.iter().any(is_named) {
                reader.missed(name, line, UNKNOWN);
            }
        }
    }
}

const HOW: &[&str] = &[
    "ssl_buffer_size",
    "ssl_certificate_",
    "ssl_client_certificate",
    "ssl_crl",
    "ssl_early_data",
    "ssl_engine",
    "ssl_handshake_timeout",
    "ssl_name",
    "ssl_ocsp",
    "ssl_password_file",
    "ssl_prefer_server_ciphers",
    "ssl_preread",
    "ssl_reject_handshake",
    "ssl_server_name",
    "ssl_session_",
    "ssl_stapling",
    "ssl_trusted_certificate",
    "ssl_verify",
];
