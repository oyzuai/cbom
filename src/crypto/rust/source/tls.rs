//! Library calls where an address or an explicit transport chooses TLS.

use super::{Kind, Source, ADDRESS, MAX_INSIDE, MAYBE};
use crate::{
    crypto::{name, Checks, Cryptography, Evidence, File, Occurrence},
    SPENT,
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
        crate::mark(const { &crate::turned($word) })
    };
}

mod types;
use types::{Ty, Types};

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
        Tonic
            if is!(
                word,
                b"from_static",
                b"from_shared",
                b"new",
                b"builder",
                b"from",
                b"try_from",
                b"connect",
                b"connect_lazy"
            ) =>
        {
            Address
        }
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
        Mqtt if is!(word, b"set_transport") => Mode,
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
    let text = split(text, b'#').map_or(text, |(before, _)| before);
    let (_, query) = split(text, b'?')?;
    query.split(|byte| *byte == b'&').rev().find_map(|item| {
        let (key, value) = split(item, b'=')?;
        keys.contains(&key).then_some(value)
    })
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
    } else if is!(value, b"prefer", b"preferred", b"require", b"required") {
        Some(Checks::Off)
    } else {
        return Err(MAYBE);
    })
}

fn address(role: Target, bytes: &[u8]) -> Result<Option<Checks>, &'static str> {
    let (scheme, rest) = split(bytes, b':').ok_or(ADDRESS)?;
    if scheme.len() > 16
        || bytes
            .iter()
            .any(|byte| byte.is_ascii_control() || *byte == b'\\')
    {
        return Err(ADDRESS);
    }
    let scheme = &scheme.to_ascii_lowercase()[..];
    if !is!(scheme, b"sqlite", b"redis+unix", b"unix")
        && !rest.strip_prefix(b"//").is_some_and(|rest| {
            let authority = rest
                .split(|byte| matches!(byte, b'/' | b'?' | b'#'))
                .next()
                .unwrap_or_default();
            !authority.is_empty() && !authority.iter().any(u8::is_ascii_whitespace)
        })
    {
        return Err(ADDRESS);
    }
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
            let hyphen = bytes!(b"ssl-mode");
            let plain = bytes!(b"sslmode");
            let keys: &[&[u8]] = if is!(scheme, b"postgres", b"postgresql") {
                &[&hyphen, &plain]
            } else {
                &[&hyphen]
            };
            let value = parameter(bytes, keys);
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
    if imports.is_none() && source.kind(at + 1) != Some(Kind::Path) {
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
    if let Some(other) = resolved.next() {
        if [path.as_deref().unwrap_or_default(), &other]
            .into_iter()
            .any(|path| path.split("::").next().is_some_and(is_crate))
        {
            return Err(CALL);
        }
        return Ok(None);
    }
    if written.parts.len() > 1 {
        let size = written.parts.iter().map(|part| part.len() + 2).sum();
        source.budget.spend(size).ok_or(SPENT)?;
    }
    let direct = || (written.parts.len() > 1 && !is_crate(first)).then(|| written.parts.join("::"));
    Ok(path.or_else(direct).map(|path| (path, written.end)))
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

fn before<'a>(source: &Source<'a>, at: usize) -> Option<Kind<'a>> {
    at.checked_sub(1).and_then(|at| source.kind(at))
}

fn arguments(source: &Source, at: usize) -> usize {
    if source.kind(at) == Some(Kind::Path) && source.kind(at + 1) == Some(Kind::Sign(b'<')) {
        return source.close(at + 1).map_or(at, |end| end + 1);
    }
    at
}

fn literal<'a>(source: &Source<'a>, mut at: usize, depth: usize) -> Result<&'a [u8], &'static str> {
    if depth == 8 {
        return Err(ADDRESS);
    }
    if source.kind(at) == Some(Kind::Sign(b'&')) {
        at += 1;
    }
    if let Some(Kind::Text(text)) = source.kind(at) {
        let mut end = at + 1;
        for _ in 0..4 {
            let Some(Kind::Word(method)) = source.kind(end + 1) else {
                break;
            };
            if source.kind(end) != Some(Kind::Sign(b'.'))
                || !is!(
                    method.as_bytes(),
                    b"parse",
                    b"to_owned",
                    b"to_string",
                    b"into",
                    b"unwrap"
                )
            {
                break;
            }
            let open = arguments(source, end + 2);
            if !matches!(
                source.next(open),
                (Some(Kind::Sign(b'(')), Some(Kind::Sign(b')')), _)
            ) {
                return Err(ADDRESS);
            }
            end = open + 2;
            end += usize::from(source.kind(end) == Some(Kind::Sign(b'?')));
        }
        if matches!(
            source.kind(end),
            Some(Kind::Sign(b')' | b',' | b';' | b'}')) | None
        ) {
            source.budget.spend(text.len()).ok_or(SPENT)?;
            return Ok(text);
        }
        return Err(ADDRESS);
    }
    if let Some((path, open)) = library_path(source, at)? {
        let uri = path.as_bytes();
        let uri = uri
            .strip_prefix(&bytes!(b"tonic::codegen::")[..])
            .unwrap_or(uri);
        if is!(
            uri,
            b"http::Uri::from_static",
            b"http::Uri::from_str",
            b"http::Uri::try_from",
            b"hyper::Uri::from_static",
            b"hyper::Uri::from_str",
            b"hyper::Uri::try_from",
            b"tonic::transport::Uri::from_static",
            b"tonic::transport::Uri::from_str",
            b"tonic::transport::Uri::try_from"
        ) && source.kind(open) == Some(Kind::Sign(b'('))
        {
            let close = source.close(open).ok_or(ADDRESS)?;
            let end = close + 1 + usize::from(source.kind(close + 1) == Some(Kind::Sign(b'?')));
            if matches!(
                source.kind(end),
                Some(Kind::Sign(b')' | b',' | b';' | b'}')) | None
            ) {
                return literal(source, open + 1, depth + 1);
            }
        }
    }
    Err(ADDRESS)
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
    if matches!(action, Address | Config) {
        return address(role, literal(source, at, 0)?);
    }
    match action {
        Toggle(off) => super::given(source, open, index)
            .map(|enabled| enabled.then_some(off))
            .ok_or(MAYBE),
        Mode => {
            let (path, end) = library_path(source, at)?.ok_or(unknown)?;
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

#[derive(Default)]
struct Libraries {
    mail: bool,
    redis: bool,
    sqlx: bool,
    mqtt: bool,
    tonic: bool,
}

impl Libraries {
    fn add(&mut self, word: &str) {
        let word = word.as_bytes();
        self.mail |= is!(word, b"lettre");
        self.redis |= is!(word, b"redis");
        self.sqlx |= is!(word, b"sqlx", b"sqlx_postgres", b"sqlx_mysql");
        self.mqtt |= is!(word, b"rumqttc");
        self.tonic |= is!(word, b"tonic");
    }

    fn method(&self, word: &str) -> Option<Target> {
        let word = word.as_bytes();
        if self.mail
            && is!(
                word,
                b"dangerous_accept_invalid_certs",
                b"dangerous_accept_invalid_hostnames"
            )
        {
            Some(Target::MailParameters)
        } else if self.redis && is!(word, b"danger_accept_invalid_hostnames") {
            Some(Target::Redis)
        } else if self.sqlx && is!(word, b"ssl_mode") {
            Some(Target::Sqlx)
        } else if self.tonic && is!(word, b"tls_config_with_verifier") {
            Some(Target::Tonic)
        } else if self.mqtt && is!(word, b"set_transport") {
            Some(Target::Mqtt)
        } else {
            None
        }
    }
}

struct Scope<'a> {
    end: usize,
    names: types::Names<'a>,
    initializers: HashMap<&'a str, usize>,
}

impl<'a> Scope<'a> {
    fn new(end: usize, names: types::Names<'a>) -> Self {
        Self {
            end,
            names,
            initializers: HashMap::new(),
        }
    }
}

fn binding<'a>(
    source: &Source,
    scopes: &[Scope<'a>],
    word: &str,
) -> Result<Option<Ty<'a>>, &'static str> {
    source.budget.spend(scopes.len()).ok_or(SPENT)?;
    Ok(scopes
        .iter()
        .rev()
        .find_map(|scope| scope.names.get(word))
        .copied()
        .flatten())
}

fn converted_address<'a>(
    source: &Source<'a>,
    scopes: &[Scope<'a>],
    start: usize,
) -> Result<&'a [u8], &'static str> {
    if let (Some(Kind::Word(word)), Some(Kind::Sign(b'.')), Some(Kind::Word(method))) =
        source.next(start)
    {
        if is!(method.as_bytes(), b"into")
            && matches!(
                source.next(start + 3),
                (
                    Some(Kind::Sign(b'(')),
                    Some(Kind::Sign(b')')),
                    Some(Kind::Sign(b';'))
                )
            )
        {
            source.budget.spend(scopes.len()).ok_or(SPENT)?;
            let origin = scopes
                .iter()
                .rev()
                .find(|scope| scope.names.contains_key(word))
                .and_then(|scope| scope.initializers.get(word))
                .ok_or(ADDRESS)?;
            return literal(source, *origin, 0);
        }
    }
    literal(source, start, 0)
}

fn receiver<'a>(
    source: &Source<'a>,
    types: &Types<'a>,
    scopes: &[Scope<'a>],
    dot: usize,
) -> Result<Option<Ty<'a>>, &'static str> {
    let mut fields = Vec::new();
    let mut end = dot;
    while let Some(Kind::Word(word)) = before(source, end) {
        if end >= 2 && before(source, end - 1) == Some(Kind::Sign(b'.')) {
            source.budget.spend(1).ok_or(SPENT)?;
            fields.push(word);
            end -= 2;
        } else {
            let mut ty = binding(source, scopes, word)?;
            for field in fields.into_iter().rev() {
                ty = types.field(ty, field);
            }
            return Ok(ty);
        }
    }
    Ok(None)
}

fn chain<'a>(
    source: &Source<'a>,
    chains: &mut HashMap<usize, Ty<'a>>,
    end: usize,
    ty: Ty<'a>,
) -> bool {
    if source.kind(end) != Some(Kind::Sign(b'(')) {
        return true;
    }
    let Some(close) = source.close(end) else {
        return false;
    };
    let dot = close + 1 + usize::from(source.kind(close + 1) == Some(Kind::Sign(b'?')));
    if source.kind(dot) == Some(Kind::Sign(b'.')) {
        chains.insert(dot, ty);
    }
    true
}

pub(super) fn read(
    into: &mut Cryptography,
    file: &File,
    source: &Source,
) -> Result<(), &'static str> {
    let mut libraries = Libraries::default();
    let mut relevant = false;
    file.budget.spend(source.tokens.len()).ok_or(SPENT)?;
    for (at, token) in source.tokens.iter().enumerate() {
        if let Kind::Word(word) = token.kind {
            relevant |= is_crate(word)
                || word.as_bytes().ends_with(&bytes!(b"Client"))
                || word.as_bytes().ends_with(&bytes!(b"_client"));
            if source.kind(at + 1) == Some(Kind::Path) && !source.modules.contains(word) {
                libraries.add(word);
            }
        }
    }
    if !relevant {
        return Ok(());
    }
    for import in source.imports.values().flatten() {
        file.budget.spend(import.target.len()).ok_or(SPENT)?;
        if let Some(first) = import
            .target
            .split("::")
            .next()
            .filter(|first| !source.modules.contains(first))
        {
            libraries.add(first);
        }
    }
    let mut types = Types::new(source)?;
    let mut missing = BTreeSet::new();
    let mut report = |at: usize, word: &str, finding| -> Result<(), &'static str> {
        match finding {
            Ok(Some(checks)) => {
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
            }
            Ok(None) => {}
            Err(SPENT) => return Err(SPENT),
            Err(reason) => {
                missing.insert(reason);
            }
        }
        Ok(())
    };
    let mut scopes = vec![Scope::new(source.tokens.len(), types::Names::new())];
    let mut chains = HashMap::new();
    let mut closure_inputs = HashMap::new();
    let mut at = 0;
    while let Some(kind) = source.kind(at) {
        file.budget.spend(1).ok_or(SPENT)?;
        while scopes.len() > 1 && scopes.last().is_some_and(|scope| scope.end <= at) {
            scopes.pop();
        }
        let prev = before(source, at);
        let after = source.kind(at + 1);
        match kind {
            Kind::Sign(b'{') => {
                scopes.push(Scope::new(
                    types.braces[at],
                    types.bodies.remove(&at).unwrap_or_default(),
                ));
            }
            Kind::Sign(b'|')
                if matches!(
                    prev,
                    Some(Kind::Sign(b'(' | b',' | b'=') | Kind::Word("move" | "return"))
                ) =>
            {
                let close = source.until(at + 1, |kind| kind == Kind::Sign(b'|'));
                if source.kind(close) == Some(Kind::Sign(b'|')) {
                    let mut names = types.names(source, at + 1, close)?;
                    if let Some((parameter, ty)) = closure_inputs.remove(&at) {
                        names.insert(parameter, Some(ty));
                    }
                    if !names.is_empty() {
                        let end = types::closure_end(source, &types.braces, close + 1);
                        scopes.push(Scope::new(end, names));
                    }
                }
            }
            Kind::Word("use") => {
                while !matches!(source.kind(at), Some(Kind::Sign(b';')) | None) {
                    file.budget.spend(1).ok_or(SPENT)?;
                    at += 1;
                }
                continue;
            }
            Kind::Text(_)
                if after == Some(Kind::Sign(b'.'))
                    && matches!(source.kind(at + 2), Some(Kind::Word(word)) if is!(word.as_bytes(), b"parse")) =>
            {
                if let Some(written) = source.written(at + 2) {
                    if let Some(inside) = written.inside.first() {
                        if let Some(Ty::Library(role @ (Target::Tonic | Target::Sqlx))) =
                            types.ty(source, inside.start)?
                        {
                            report(
                                at,
                                "parse",
                                literal(source, at, 0).and_then(|text| address(role, text)),
                            )?;
                        }
                    }
                }
            }
            Kind::Word(word) => {
                if matches!(
                    prev,
                    Some(Kind::Word("struct" | "enum" | "trait" | "type" | "union"))
                ) {
                    at += 1;
                    continue;
                }
                let declaration = prev == Some(Kind::Word("let"))
                    || (prev == Some(Kind::Word("mut"))
                        && at >= 2
                        && before(source, at - 1) == Some(Kind::Word("let")));
                if declaration {
                    let mut equal = at + 1;
                    let mut ty = None;
                    if after == Some(Kind::Sign(b':')) {
                        ty = types.ty(source, at + 2)?;
                        equal =
                            source.until(at + 2, |kind| matches!(kind, Kind::Sign(b'=' | b';')));
                    }
                    let initializer =
                        (source.kind(equal) == Some(Kind::Sign(b'='))).then_some(equal + 1);
                    if let Some(start) = initializer {
                        if ty == Some(Ty::Library(Target::Tonic))
                            && types.initializer(source, start)?.is_none()
                        {
                            report(
                                start,
                                "Endpoint",
                                converted_address(source, &scopes, start)
                                    .and_then(|text| address(Target::Tonic, text)),
                            )?;
                        }
                        if ty.is_none() {
                            ty = types.initializer(source, start)?;
                            if let (None, Some(Kind::Word(value))) = (ty, source.kind(start)) {
                                ty = binding(source, &scopes, value)?;
                            }
                        }
                    }
                    let scope = scopes.last_mut().expect("file scope");
                    scope.names.insert(word, ty);
                    scope.initializers.remove(word);
                    if let Some(start) = initializer.filter(|_| prev == Some(Kind::Word("let"))) {
                        file.budget.spend(size_of::<(&str, usize)>()).ok_or(SPENT)?;
                        scope.initializers.insert(word, start);
                    }
                } else if after == Some(Kind::Sign(b'='))
                    && source.kind(at + 2) != Some(Kind::Sign(b'='))
                {
                    file.budget.spend(scopes.len()).ok_or(SPENT)?;
                    if let Some(scope) = scopes
                        .iter_mut()
                        .rev()
                        .find(|scope| scope.names.contains_key(word))
                    {
                        scope.initializers.remove(word);
                        if let Some(ty @ None) = scope.names.get_mut(word) {
                            *ty = types.initializer(source, at + 2)?;
                        }
                    }
                }

                if prev == Some(Kind::Sign(b'.')) {
                    let dot = at - 1;
                    let ty = match chains.remove(&dot) {
                        Some(ty) => Some(ty),
                        None => receiver(source, &types, &scopes, dot)?,
                    };
                    let end = arguments(source, at + 1);
                    let is_call = source.kind(end) == Some(Kind::Sign(b'('));
                    let role = match ty {
                        Some(Ty::Library(role)) => Some(role),
                        None if is_call => libraries.method(word),
                        _ => None,
                    };
                    if let Some(role) = role {
                        let endpoint_connect = role == Target::Tonic
                            && is!(word.as_bytes(), b"connect", b"connect_lazy")
                            && source.kind(end + 1) == Some(Kind::Sign(b')'));
                        if let Some(action) = action(role, word).filter(|_| !endpoint_connect) {
                            if is_call && matches!(action, Action::Verifier) {
                                report(at, word, Ok(Some(Checks::Unseen)))?;
                            }
                            report(at, word, value(source, role, action, end, 0))?;
                        }
                        if !chain(source, &mut chains, end, Ty::Library(role)) {
                            report(at, word, Err(ADDRESS))?;
                        }
                    } else if ty.is_none()
                        && is_call
                        && (libraries.tonic || libraries.sqlx || libraries.redis)
                        && is!(
                            word.as_bytes(),
                            b"connect",
                            b"connect_with",
                            b"connect_lazy"
                        )
                    {
                        report(at, word, Err(ADDRESS))?;
                    } else if let Some(Ty::Local(owner)) = ty {
                        if let Some(result) = types.returned(Some(owner), word) {
                            chain(source, &mut chains, end, result);
                        }
                    }
                } else if prev != Some(Kind::Path)
                    || !matches!(
                        at.checked_sub(2).and_then(|p| source.kind(p)),
                        Some(Kind::Word(_) | Kind::Sign(b'>'))
                    )
                {
                    if after == Some(Kind::Sign(b'(')) {
                        if let Some(ty) = types.returned(None, word) {
                            chain(source, &mut chains, at + 1, ty);
                        }
                        if prev != Some(Kind::Path) && is!(word.as_bytes(), b"Some") {
                            file.budget.spend(scopes.len()).ok_or(SPENT)?;
                            if !scopes.iter().any(|scope| scope.names.contains_key(word)) {
                                if let Some((open, parameter, ty)) =
                                    types.option_map(source, at, word)?
                                {
                                    closure_inputs.insert(open, (parameter, ty));
                                }
                            }
                        }
                    }
                    file.budget.spend(scopes.len()).ok_or(SPENT)?;
                    let shadowed = prev != Some(Kind::Path)
                        && (types.shadows(source, at, word)?
                            || after != Some(Kind::Path)
                                && scopes
                                    .iter()
                                    .rev()
                                    .any(|scope| scope.names.contains_key(word)));
                    if !shadowed {
                        if let Some((path, end)) = library_path(source, at)? {
                            let call = target(&path).or_else(|| {
                                let (owner, member) = path.rsplit_once("::")?;
                                (types.generated(owner) && is!(member.as_bytes(), b"connect"))
                                    .then_some((Target::Tonic, Some(member)))
                            });
                            match call {
                                Some((role, Some(member))) => {
                                    if let Some(action) = action(role, member) {
                                        let instance = matches!(
                                            action,
                                            Action::Toggle(_) | Action::Mode | Action::Verifier
                                        ) || (role == Target::Sqlx
                                            && matches!(action, Action::Address | Action::Config)
                                            && path.rsplit_once("::").is_some_and(|(owner, _)| {
                                                owner.as_bytes().ends_with(&bytes!(b"PoolOptions"))
                                            }));
                                        if matches!(action, Action::Verifier)
                                            && source.kind(end) == Some(Kind::Sign(b'('))
                                        {
                                            report(at, member, Ok(Some(Checks::Unseen)))?;
                                        }
                                        report(
                                            at,
                                            member,
                                            value(source, role, action, end, usize::from(instance)),
                                        )?;
                                    }
                                    if !chain(source, &mut chains, end, Ty::Library(role)) {
                                        report(at, member, Err(ADDRESS))?;
                                    }
                                }
                                Some((role, None)) => {
                                    let qualified = prev == Some(Kind::Sign(b'<'))
                                        && source.close(at - 1).is_some_and(|end| {
                                            source.kind(end + 1) == Some(Kind::Path)
                                                && matches!(source.kind(end + 2), Some(Kind::Word(method)) if action(role, method).is_some())
                                        });
                                    let alias = matches!(
                                        (at.checked_sub(3).and_then(|p| source.kind(p)), prev),
                                        (Some(Kind::Word("type")), Some(Kind::Sign(b'=')))
                                    );
                                    if qualified || alias {
                                        report(at, word, Err(CALL))?;
                                    }
                                }
                                None => {}
                            }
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
