//! Library calls where an address or an explicit transport chooses TLS.

use super::{Kind, Source, ADDRESS, MAYBE};
use crate::{
    crypto::{name, Checks, Cryptography, Evidence, File, Occurrence},
    mark, turned, SPENT,
};
use std::collections::{BTreeSet, HashMap};

pub(super) const GLOB: &str = "takes all the names of a Rust TLS library, which are not followed";
const CALL: &str = "uses a Rust TLS library through a call form that is not followed";

macro_rules! is {
    ($text:expr, $($word:literal),+ $(,)?) => {
        $( $text == bytes!($word) )||+
    };
}

macro_rules! bytes {
    ($word:literal) => {
        mark(const { &turned($word) })
    };
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Target {
    Tonic,
    WebSocket,
    Sqlx,
    SqlMode,
    Mail,
    MailParameters,
    MailTls,
    Redis,
    Mqtt,
    MqttTransport,
}

pub(super) fn is_crate(word: &str) -> bool {
    is!(
        word.as_bytes(),
        b"hyper_rustls",
        b"hyper_tls",
        b"tonic",
        b"tokio_tungstenite",
        b"sqlx",
        b"sqlx_postgres",
        b"sqlx_mysql",
        b"lettre",
        b"redis",
        b"rumqttc",
    )
}

/// The type's canonical import path and the optional member after it.
fn target(path: &str) -> Option<(Target, Option<&str>)> {
    use Target::*;

    let (krate, path) = path.split_once("::")?;
    let krate = krate.as_bytes();
    if is!(krate, b"tokio_tungstenite") {
        return (!path.contains("::")).then_some((WebSocket, Some(path)));
    }
    let (owner, member) = path
        .rsplit_once("::")
        .map_or((path, None), |(owner, end)| (owner, Some(end)));
    let role = |owner: &str| {
        let (prefix, ty) = owner.rsplit_once("::").unwrap_or(("", owner));
        let (prefix, ty) = (prefix.as_bytes(), ty.as_bytes());
        Some(
            if is!(krate, b"tonic") && is!(prefix, b"transport") && is!(ty, b"Endpoint", b"Channel")
            {
                Tonic
            } else if is!(krate, b"sqlx", b"sqlx_postgres", b"sqlx_mysql")
                && (prefix.is_empty() || is!(prefix, b"postgres", b"mysql", b"any", b"pool"))
            {
                if is!(ty, b"PgSslMode", b"MySqlSslMode") {
                    SqlMode
                } else if is!(
                    ty,
                    b"Pool",
                    b"PgPool",
                    b"MySqlPool",
                    b"AnyPool",
                    b"PoolOptions",
                    b"PgPoolOptions",
                    b"MySqlPoolOptions",
                    b"AnyPoolOptions",
                    b"PgConnection",
                    b"MySqlConnection",
                    b"AnyConnection",
                    b"PgConnectOptions",
                    b"MySqlConnectOptions",
                    b"AnyConnectOptions",
                ) {
                    Sqlx
                } else {
                    return None;
                }
            } else if is!(krate, b"lettre") && is!(prefix, b"transport::smtp::client") {
                if is!(ty, b"TlsParameters", b"TlsParametersBuilder") {
                    MailParameters
                } else if is!(ty, b"Tls") {
                    MailTls
                } else {
                    return None;
                }
            } else if is!(krate, b"lettre")
                && (prefix.is_empty() || is!(prefix, b"transport::smtp"))
                && is!(
                    ty,
                    b"SmtpTransport",
                    b"AsyncSmtpTransport",
                    b"SmtpTransportBuilder",
                    b"AsyncSmtpTransportBuilder"
                )
            {
                Mail
            } else if is!(krate, b"redis")
                && (prefix.is_empty() || is!(prefix, b"cluster"))
                && is!(ty, b"Client", b"ClusterClient", b"ClusterClientBuilder")
            {
                Redis
            } else if is!(krate, b"rumqttc") && (prefix.is_empty() || is!(prefix, b"v5")) {
                if is!(ty, b"Transport") {
                    MqttTransport
                } else if is!(ty, b"MqttOptions") {
                    Mqtt
                } else {
                    return None;
                }
            } else {
                return None;
            },
        )
    };
    role(path)
        .map(|role| (role, None))
        .or_else(|| role(owner).map(|role| (role, member)))
}

#[derive(Clone, Copy)]
enum Action {
    Address,
    Tls,
    Toggle(Checks),
    Mode,
    Config,
    Verifier,
}

fn action(role: Target, member: &str) -> Option<Action> {
    use Action::*;
    use Target::*;

    let word = member.as_bytes();
    Some(match role {
        Tonic if is!(word, b"from_static", b"from_shared", b"new", b"builder") => Address,
        Tonic if is!(word, b"tls_config") => Tls,
        Tonic if is!(word, b"tls_config_with_verifier") => Verifier,
        WebSocket
            if is!(
                word,
                b"connect_async",
                b"connect_async_with_config",
                b"connect_async_tls_with_config",
                b"client_async_tls",
                b"client_async_tls_with_config",
            ) =>
        {
            Address
        }
        Sqlx if is!(word, b"connect", b"connect_lazy", b"from_str", b"parse") => Address,
        Sqlx if is!(word, b"ssl_mode") => Mode,
        Sqlx if is!(word, b"connect_with", b"connect_lazy_with") => Config,
        Mail if is!(word, b"relay", b"starttls_relay") => Tls,
        Mail if is!(word, b"from_url") => Address,
        Mail if is!(word, b"tls") => Mode,
        MailParameters if is!(word, b"dangerous_accept_invalid_certs") => Toggle(Checks::Off),
        MailParameters if is!(word, b"dangerous_accept_invalid_hostnames") => {
            Toggle(Checks::HostnameOff)
        }
        Redis if is!(word, b"open", b"new", b"builder") => Address,
        Redis if is!(word, b"danger_accept_invalid_hostnames") => Toggle(Checks::HostnameOff),
        Mqtt if is!(word, b"parse_url") => Address,
        Mqtt if is!(word, b"set_transport") => Config,
        MqttTransport
            if is!(
                word,
                b"tls",
                b"tls_with_config",
                b"tls_with_default_config",
                b"wss",
                b"wss_with_config",
                b"wss_with_default_config",
                b"Tls",
                b"Wss",
            ) =>
        {
            Tls
        }
        _ => return None,
    })
}

fn split(text: &[u8], separator: u8) -> Option<(&[u8], &[u8])> {
    let at = text.iter().position(|byte| *byte == separator)?;
    Some((&text[..at], &text[at + 1..]))
}

fn parameter<'a>(text: &'a [u8], keys: &[&[u8]]) -> Option<&'a [u8]> {
    let (_, query) = split(text, b'?')?;
    query
        .split(|byte| *byte == b'#')
        .next()?
        .split(|byte| *byte == b'&')
        .filter_map(|item| split(item, b'='))
        .filter(|(key, _)| keys.contains(key))
        .map(|(_, value)| value)
        .last()
}

fn ssl_mode(value: &[u8]) -> Result<Option<Checks>, &'static str> {
    Ok(if is!(value, b"disable", b"disabled") {
        None
    } else if is!(
        value,
        b"verify-full",
        b"verify_full",
        b"verify_identity",
        b"verifyidentity",
        b"verifyfull"
    ) {
        Some(Checks::Unseen)
    } else if is!(value, b"verify-ca", b"verify_ca", b"verifyca") {
        Some(Checks::HostnameOff)
    } else if is!(
        value,
        b"allow",
        b"prefer",
        b"preferred",
        b"require",
        b"required"
    ) {
        Some(Checks::Off)
    } else {
        return Err(MAYBE);
    })
}

fn address(role: Target, bytes: &[u8]) -> Result<Option<Checks>, &'static str> {
    let scheme = bytes.split(|byte| *byte == b':').next().unwrap_or_default();
    let secure = |yes: bool| Ok(yes.then_some(Checks::Unseen));
    match role {
        Target::Tonic if is!(scheme, b"https", b"http") => secure(is!(scheme, b"https")),
        Target::WebSocket if is!(scheme, b"wss", b"ws") => secure(is!(scheme, b"wss")),
        Target::Redis if is!(scheme, b"redis", b"redis+unix", b"unix") => Ok(None),
        Target::Redis if is!(scheme, b"rediss") => {
            let fragment = split(bytes, b'#').map(|(_, fragment)| fragment);
            Ok(Some(
                if fragment.is_some_and(|text| is!(text, b"insecure")) {
                    Checks::Off
                } else {
                    Checks::Unseen
                },
            ))
        }
        Target::Sqlx if is!(scheme, b"sqlite") => Ok(None),
        Target::Sqlx if is!(scheme, b"postgres", b"postgresql", b"mysql", b"mariadb") => {
            if split(bytes, b'?').is_some_and(|(_, query)| query.contains(&b'%')) {
                return Err(MAYBE);
            }
            let value = parameter(bytes, &[&bytes!(b"ssl-mode"), &bytes!(b"sslmode")]);
            ssl_mode(&value.unwrap_or(b"prefer").to_ascii_lowercase())
        }
        Target::Mail if is!(scheme, b"smtp", b"smtps") => {
            let explicit = parameter(bytes, &[&bytes!(b"tls")]);
            secure(
                is!(scheme, b"smtps")
                    || explicit.is_some_and(|mode| is!(mode, b"required", b"opportunistic")),
            )
        }
        Target::Mqtt if is!(scheme, b"mqtt", b"tcp", b"ws", b"mqtts", b"ssl", b"wss") => {
            secure(is!(scheme, b"mqtts", b"ssl", b"wss"))
        }
        _ => Err(ADDRESS),
    }
}

fn library_path<'a>(
    source: &Source<'a>,
    at: usize,
) -> Result<Option<(String, usize)>, &'static str> {
    let Some(Kind::Word(first)) = source.kind(at) else {
        return Ok(None);
    };
    let imports = source.imports.get(first);
    source
        .budget
        .spend(imports.map_or(1, Vec::len))
        .ok_or(SPENT)?;
    if !is_crate(first)
        && !imports.is_some_and(|imports| {
            imports
                .iter()
                .any(|import| is_crate(import.target.split("::").next().unwrap_or_default()))
        })
    {
        return Ok(None);
    }
    let Some(written) = source.written(at) else {
        return Ok(None);
    };
    if let Some(imports) = imports {
        let path_len = written
            .parts
            .iter()
            .map(|part| part.len() + 2)
            .sum::<usize>();
        for import in imports {
            source
                .budget
                .spend(path_len + import.target.len() + 1)
                .ok_or(SPENT)?;
        }
    }
    let mut resolved = source.resolve(&written.parts, at).into_iter();
    let path = resolved.next();
    if resolved.next().is_some() {
        return Err(CALL);
    }
    Ok(path.map(|path| (path, written.end)))
}

fn argument(source: &Source, mut at: usize, mut index: usize) -> Option<usize> {
    let mut depth = 0_usize;
    while index > 0 {
        source.budget.spend(1)?;
        match source.kind(at)? {
            Kind::Sign(b'(' | b'[' | b'{') => depth += 1,
            Kind::Sign(b')' | b']' | b'}') => depth = depth.checked_sub(1)?,
            Kind::Sign(b',') if depth == 0 => index -= 1,
            _ => {}
        }
        at += 1;
    }
    Some(at)
}

fn value(
    source: &Source,
    role: Target,
    action: Action,
    open: usize,
    index: usize,
) -> Result<Option<Checks>, &'static str> {
    use Action::*;
    let call = source.kind(open) == Some(Kind::Sign(b'('));
    match action {
        Verifier => return Err(MAYBE),
        Tls if call => return Ok(Some(Checks::Unseen)),
        Tls => return Err(ADDRESS),
        _ => {}
    }
    let unknown = if matches!(action, Address | Config) {
        ADDRESS
    } else {
        MAYBE
    };
    let at = argument(source, open + 1, index)
        .filter(|_| call)
        .ok_or(unknown)?;
    let mut first = at;
    if source.kind(first) == Some(Kind::Sign(b'&')) {
        first += 1;
    }
    match (action, source.kind(first)) {
        (Address, Some(Kind::Text(text))) => {
            source.budget.spend(text.len()).ok_or(SPENT)?;
            let next = source.next(first + 1);
            if !matches!(next.0, Some(Kind::Sign(b')' | b',')))
                && !matches!(next, (Some(Kind::Sign(b'.')), Some(Kind::Word(word)), Some(Kind::Sign(b'(') | Kind::Path))
                    if is!(word.as_bytes(), b"parse", b"to_owned", b"to_string"))
            {
                return Err(ADDRESS);
            }
            address(role, text)
        }
        (Toggle(off), _) => super::given(source, open, index)
            .map(|enabled| enabled.then_some(off))
            .ok_or(MAYBE),
        (Mode | Config, _) => {
            let (path, end) = library_path(source, first)?.ok_or(unknown)?;
            let (of, Some(member)) = target(&path).ok_or(unknown)? else {
                return Err(unknown);
            };
            match (role, of) {
                (Target::Sqlx, Target::SqlMode)
                    if matches!(source.kind(end), Some(Kind::Sign(b')' | b','))) =>
                {
                    ssl_mode(&member.as_bytes().to_ascii_lowercase())
                }
                (Target::Mail, Target::MailTls) if is!(member.as_bytes(), b"None") => Ok(None),
                (Target::Mail, Target::MailTls)
                    if is!(member.as_bytes(), b"Wrapper", b"Required", b"Opportunistic") =>
                {
                    Ok(Some(Checks::Unseen))
                }
                // The transport's own call records the TLS use on its line.
                (Target::Mqtt, Target::MqttTransport)
                    if is!(member.as_bytes(), b"Tcp", b"Ws", b"tcp", b"ws")
                        || matches!(self::action(of, member), Some(Tls)) =>
                {
                    Ok(None)
                }
                _ => Err(unknown),
            }
        }
        _ => Err(unknown),
    }
}

pub(super) fn read(
    into: &mut Cryptography,
    file: &File,
    source: &Source,
) -> Result<(), &'static str> {
    let report = |into: &mut Cryptography, at: usize, word: &str, checks| {
        into.found_checked(
            checks,
            Occurrence {
                evidence: Evidence::Source,
                location: file.path.to_owned(),
                line: Some(source.tokens[at].line),
                symbol: name(word),
                caller: None,
                source: None,
            },
        );
    };
    let mut missing = BTreeSet::new();
    let mut scope = vec![HashMap::new()];
    let mut local_types = vec![BTreeSet::new()];
    let mut chains = HashMap::<usize, Target>::new();
    let mut at = 0;
    while let Some(kind) = source.kind(at) {
        file.budget.spend(1).ok_or(SPENT)?;
        let before = at.checked_sub(1).and_then(|at| source.kind(at));
        let after = source.kind(at + 1);
        match kind {
            Kind::Sign(b'{') => {
                scope.push(HashMap::new());
                local_types.push(BTreeSet::new());
            }
            Kind::Sign(b'}') if scope.len() > 1 => {
                scope.pop();
                local_types.pop();
            }
            Kind::Word("use") => {
                while !matches!(source.kind(at), Some(Kind::Sign(b';')) | None) {
                    file.budget.spend(1).ok_or(SPENT)?;
                    at += 1;
                }
                continue;
            }
            Kind::Word(word) => {
                if matches!(
                    before,
                    Some(Kind::Word("struct" | "enum" | "trait" | "type" | "union"))
                ) {
                    local_types.last_mut().expect("file scope").insert(word);
                    at += 1;
                    continue;
                }
                let binding = matches!(before, Some(Kind::Word("let" | "mut")));
                if binding {
                    let role = if matches!(after, Some(Kind::Sign(b'=' | b':'))) {
                        library_path(source, at + 2)?
                            .and_then(|(path, _)| target(&path).map(|(role, _)| role))
                    } else {
                        None
                    };
                    scope.last_mut().expect("file scope").insert(word, role);
                }
                let call = if before == Some(Kind::Sign(b'.')) {
                    let dot = at - 1;
                    let mut role = chains.remove(&dot);
                    if let (None, Some(Kind::Word(receiver))) =
                        (role, dot.checked_sub(1).and_then(|p| source.kind(p)))
                    {
                        file.budget.spend(scope.len()).ok_or(SPENT)?;
                        role = scope
                            .iter()
                            .rev()
                            .find_map(|map| map.get(receiver))
                            .copied()
                            .flatten();
                    }
                    role.map(|role| {
                        let mut end = at + 1;
                        if source.kind(end) == Some(Kind::Path)
                            && source.kind(end + 1) == Some(Kind::Sign(b'<'))
                        {
                            end = source.close(end + 1).map_or(end, |end| end + 1);
                        }
                        (role, word.to_owned(), end, 0)
                    })
                } else if !matches!(before, Some(Kind::Path))
                    || !matches!(
                        at.checked_sub(2).and_then(|p| source.kind(p)),
                        Some(Kind::Word(_) | Kind::Sign(b'>'))
                    )
                {
                    file.budget.spend(scope.len()).ok_or(SPENT)?;
                    let shadowed = !matches!(before, Some(Kind::Path))
                        && (local_types.iter().rev().any(|types| types.contains(word))
                            || after != Some(Kind::Path)
                                && scope.iter().rev().any(|names| names.contains_key(word)));
                    if let Some((path, end)) = (!shadowed)
                        .then(|| library_path(source, at))
                        .transpose()?
                        .flatten()
                    {
                        match target(&path) {
                            Some((role, Some(member))) => {
                                let method = action(role, member);
                                let receiver =
                                    matches!(method, Some(Action::Toggle(_) | Action::Mode))
                                        || matches!(
                                            (role, method),
                                            (Target::Mqtt, Some(Action::Config))
                                                | (Target::Tonic, Some(Action::Verifier))
                                        );
                                Some((role, name(member), end, usize::from(receiver)))
                            }
                            Some((role, None)) => {
                                let qualified = before == Some(Kind::Sign(b'<'))
                                    && source.close(at - 1).is_some_and(|end| {
                                        source.kind(end + 1) == Some(Kind::Path)
                                            && matches!(source.kind(end + 2), Some(Kind::Word(method)) if action(role, method).is_some())
                                    });
                                let alias = matches!(
                                    (at.checked_sub(3).and_then(|p| source.kind(p)), before),
                                    (Some(Kind::Word("type")), Some(Kind::Sign(b'=')))
                                );
                                if qualified || alias {
                                    missing.insert(CALL);
                                }
                                None
                            }
                            None => None,
                        }
                    } else {
                        None
                    }
                } else {
                    None
                };
                if let Some((role, symbol, end, index)) = call {
                    if let Some(action) = action(role, &symbol) {
                        match value(source, role, action, end, index) {
                            Ok(Some(checks)) => report(into, at, &symbol, checks),
                            Ok(None) => {}
                            Err(SPENT) => return Err(SPENT),
                            Err(reason) => {
                                missing.insert(reason);
                            }
                        }
                    }
                    if source.kind(end) == Some(Kind::Sign(b'(')) {
                        if let Some(close) = source.close(end) {
                            let dot = close
                                + 1
                                + usize::from(source.kind(close + 1) == Some(Kind::Sign(b'?')));
                            if source.kind(dot) == Some(Kind::Sign(b'.')) {
                                chains.insert(dot, role);
                            }
                        } else {
                            missing.insert(ADDRESS);
                        }
                    }
                }
            }
            _ => {}
        }
        at += 1;
    }
    if file.budget.is_spent() {
        return Err(SPENT);
    }
    for reason in missing {
        into.missed(file.path, reason);
    }
    Ok(())
}
