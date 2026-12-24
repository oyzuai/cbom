//! Code that turns the check of certificates off. Java has no setting for it, so
//! programs bring a class of their own that lets everything through, or take one
//! from a library.

use super::{
    flow::{Call, Flow, Source, Value, Ways},
    is_text,
};
use crate::crypto::checks::Checks;

/// What the platform or a library asks whether to go on with a connection.
#[derive(Clone, Copy, PartialEq, Debug)]
pub(super) enum Asked {
    /// `X509TrustManager.checkServerTrusted` throws if it isn't to be trusted.
    Manager,
    /// `HostnameVerifier.verify` says yes or no.
    Verifier,
    /// Apache's old kind of it throws.
    OldVerifier,
    /// Apache's `TrustStrategy.isTrusted` says yes or no. With a no the platform
    /// checks.
    Strategy,
    /// Android asks a program that shows a page whether to go on after an error.
    Page,
}

impl Asked {
    pub(super) fn symbol(self) -> &'static str {
        match self {
            Self::Manager => "X509TrustManager.checkServerTrusted",
            Self::Verifier => "HostnameVerifier.verify",
            Self::OldVerifier => "X509HostnameVerifier.verify",
            Self::Strategy => "TrustStrategy.isTrusted",
            Self::Page => "SslErrorHandler.proceed",
        }
    }

    pub(super) fn turns(self) -> Checks {
        match self {
            Self::Verifier | Self::OldVerifier => Checks::HostnameOff,
            Self::Manager | Self::Strategy | Self::Page => Checks::Off,
        }
    }

    /// The same for all readers, by what is known of a method's code. `None` is
    /// for one that isn't seen to turn anything off, and otherwise it is said
    /// whether that is certain.
    pub(super) fn verdict(self, body: &Body) -> Option<bool> {
        match self {
            Self::Manager | Self::OldVerifier if !body.escapes => None,
            Self::Manager | Self::OldVerifier => Some(!body.throws && !body.checks),
            Self::Verifier | Self::Strategy => {
                // It asks something that throws, and says so.
                let is_told = body.refuses && body.says_no && !body.says_other;
                let can_agree = body.says_yes && !is_told || body.says_unknown;
                let is_all = !(body.says_no || body.says_unknown || body.says_other);
                can_agree.then_some(is_all && !body.throws)
            }
            Self::Page => body.checks.then_some(!body.escapes),
        }
    }
}

/// What is known of the code of such a method.
#[derive(Default, Debug)]
pub(super) struct Body {
    /// It can end without a call that could be a check. For [`Asked::Page`] it is
    /// without the call that goes on.
    pub escapes: bool,
    /// There is such a call.
    pub checks: bool,
    pub throws: bool,
    /// One of these calls gives nothing back, so it throws if something is wrong.
    pub refuses: bool,
    pub says_yes: bool,
    pub says_no: bool,
    /// What a call gave back.
    pub says_other: bool,
    pub says_unknown: bool,
}

/// By the types in a class. Functions without a name have the same, behind what
/// they use of the method around them.
pub(super) fn asked(name: &str, kind: &str) -> Option<Asked> {
    const CHAIN: &str = "[Ljava/security/cert/X509Certificate;Ljava/lang/String;";
    let (parameters, back) = kind.split_once(')')?;
    let is_chain = parameters.ends_with(CHAIN);
    match name {
        "checkServerTrusted" if parameters[1..].starts_with(CHAIN) => Some(Asked::Manager),
        "onReceivedSslError" if parameters.contains("Landroid/webkit/SslErrorHandler;") => {
            Some(Asked::Page)
        }
        "verify" if parameters == "(Ljava/lang/String;Ljavax/net/ssl/SSLSocket;" => {
            Some(Asked::OldVerifier)
        }
        _ if back != "Z" => None,
        _ if parameters.ends_with("Ljava/lang/String;Ljavax/net/ssl/SSLSession;") => {
            Some(Asked::Verifier)
        }
        _ if is_chain => Some(Asked::Strategy),
        _ => None,
    }
}

/// The same by the names of types in source, without the packages they are in.
pub(super) fn asked_in_source(name: &str, kinds: &[(&str, u8)], back: &str) -> Option<Asked> {
    match (name, kinds) {
        ("checkServerTrusted", [("X509Certificate", 1), ("String", 0), ..]) => Some(Asked::Manager),
        ("onReceivedSslError", [_, ("SslErrorHandler", 0), _]) => Some(Asked::Page),
        ("verify", [("String", 0), ("SSLSocket", 0)]) => Some(Asked::OldVerifier),
        (_, [.., ("String", 0), ("SSLSession", 0)]) if back == "boolean" => Some(Asked::Verifier),
        (_, [.., ("X509Certificate", 1), ("String", 0)]) if back == "boolean" => {
            Some(Asked::Strategy)
        }
        _ => None,
    }
}

/// What a function without a name is for, by the type of what it is put into or
/// by the call that it is given to.
pub(super) fn asked_of(kind: &str) -> Option<Asked> {
    // `new SSLConnectionSocketFactory(context, (host, session) -> …)`
    const TAKE_VERIFIER: &[&str] = &["HostnameVerifier", "SocketFactory", "TlsStrategy"];
    if TAKE_VERIFIER.iter().any(|end| kind.ends_with(end)) {
        return Some(Asked::Verifier);
    }
    match kind {
        "hostnameVerifier"
        | "setDefaultHostnameVerifier"
        | "setHostnameVerifier"
        | "setSSLHostnameVerifier" => Some(Asked::Verifier),
        "TrustStrategy" | "loadTrustMaterial" => Some(Asked::Strategy),
        _ => None,
    }
}

/// Calls that check nothing.
const HARMLESS: &[&str] = &[
    "android/text/",
    "android/util/",
    "ch/qos/logback/",
    "java/io/",
    "java/lang/",
    "java/security/Principal",
    "java/text/",
    "java/util/",
    "javax/net/ssl/SSLSession",
    "javax/security/auth/x500/",
    "kotlin/",
    "org/apache/commons/logging/",
    "org/apache/log4j/",
    "org/apache/logging/",
    "org/slf4j/",
    "timber/log/",
];

fn is_harmless(call: &Call) -> bool {
    call.owner.is_empty()
        || HARMLESS.iter().any(|start| call.owner.starts_with(start))
        // The dates of a certificate say nothing about whose it is.
        || call.owner.starts_with("java/security/cert/") && call.name != "verify"
        || call.name == "<init>"
}

/// What a method's code says, where `ways` tells which ways lead through it that
/// don't meet the calls at some places.
pub(super) fn body(
    asked: Asked,
    flow: &Flow,
    ways: impl FnOnce(&[u32]) -> Option<Ways>,
) -> Option<Body> {
    let is_check = |call: &Call| match asked {
        Asked::Page => call.name == "proceed",
        _ => !is_harmless(call),
    };
    let calls = flow.calls.iter().filter(|(_, call)| is_check(call));
    let mut refuses = false;
    let checks: Vec<u32> = calls
        .map(|(at, call)| {
            refuses |= call.kind.ends_with(")V");
            *at
        })
        .collect();
    let Ways { escapes, throws } = ways(&checks)?;
    let mut body = Body {
        escapes,
        throws,
        refuses,
        checks: !checks.is_empty(),
        ..Body::default()
    };
    for source in flow.answer.iter().flat_map(Value::sources) {
        match source {
            Source::Number(0) | Source::Nothing => body.says_no = true,
            Source::Number(_) => body.says_yes = true,
            Source::Made(_) => body.says_other = true,
            _ => body.says_unknown = true,
        }
    }
    Some(body)
}

/// Classes of libraries that let everything through.
const OPEN: &[(&str, &str, Checks)] = &[
    (
        "io/netty/handler/ssl/util/InsecureTrustManagerFactory",
        "InsecureTrustManagerFactory",
        Checks::Off,
    ),
    (
        "org/apache/hc/client5/http/ssl/NoopHostnameVerifier",
        "NoopHostnameVerifier",
        Checks::HostnameOff,
    ),
    (
        "org/apache/hc/client5/http/ssl/TrustAllStrategy",
        "TrustAllStrategy",
        Checks::Off,
    ),
    // Anyone can sign their own.
    (
        "org/apache/hc/client5/http/ssl/TrustSelfSignedStrategy",
        "TrustSelfSignedStrategy",
        Checks::Off,
    ),
    (
        "org/apache/http/conn/ssl/AllowAllHostnameVerifier",
        "AllowAllHostnameVerifier",
        Checks::HostnameOff,
    ),
    (
        "org/apache/http/conn/ssl/NoopHostnameVerifier",
        "NoopHostnameVerifier",
        Checks::HostnameOff,
    ),
    (
        "org/apache/http/conn/ssl/TrustAllStrategy",
        "TrustAllStrategy",
        Checks::Off,
    ),
    (
        "org/apache/http/conn/ssl/TrustSelfSignedStrategy",
        "TrustSelfSignedStrategy",
        Checks::Off,
    ),
];

/// Whether a class turns it off in some way, for `import io.vertx.core.net.*`.
pub(super) fn is_known(class: &str) -> bool {
    let mut settings = SETTINGS.iter();
    open_class(class, None).is_some() || settings.any(|(start, ..)| class.starts_with(start))
}

/// A field of a class that has something like it, or an object of it.
pub(super) fn open_class(class: &str, field: Option<&str>) -> Option<(&'static str, Checks)> {
    if let Some("ALLOW_ALL_HOSTNAME_VERIFIER") = field {
        return Some(("ALLOW_ALL_HOSTNAME_VERIFIER", Checks::HostnameOff));
    }
    let known = OPEN.iter().find(|(known, ..)| *known == class);
    known.map(|(_, symbol, checks)| (*symbol, *checks))
}

/// How a call turns the check off.
#[derive(Clone, Copy, PartialEq, Debug)]
pub(super) enum When {
    Always,
    /// With `true` as its last argument.
    True,
    False,
}

/// Calls of libraries that do, by the start of the class.
const SETTINGS: &[(&str, &str, When, Checks)] = &[
    (
        "com/mongodb/",
        "SslSettings.invalidHostNameAllowed",
        When::True,
        Checks::HostnameOff,
    ),
    // It says so itself, and only where it isn't given what to trust.
    (
        "com/rabbitmq/client/ConnectionFactory",
        "ConnectionFactory.useSslProtocol",
        When::Always,
        Checks::Off,
    ),
    (
        "io/lettuce/core/RedisURI",
        "RedisURI.withVerifyPeer",
        When::False,
        Checks::Off,
    ),
    (
        "io/lettuce/core/RedisURI",
        "RedisURI.setVerifyPeer",
        When::False,
        Checks::Off,
    ),
    (
        "io/restassured/",
        "RestAssured.useRelaxedHTTPSValidation",
        When::Always,
        Checks::Off,
    ),
    (
        "io/restassured/",
        "RequestSpecification.relaxedHTTPSValidation",
        When::Always,
        Checks::Off,
    ),
    (
        "io/vertx/",
        "ClientOptions.setTrustAll",
        When::True,
        Checks::Off,
    ),
    (
        "io/vertx/",
        "ClientOptions.setVerifyHost",
        When::False,
        Checks::HostnameOff,
    ),
    (
        "kong/unirest/",
        "Config.verifySsl",
        When::False,
        Checks::Off,
    ),
    (
        "okhttp3/tls/HandshakeCertificates$Builder",
        "HandshakeCertificates.addInsecureHost",
        When::Always,
        Checks::Off,
    ),
    (
        "org/asynchttpclient/",
        "DefaultAsyncHttpClientConfig.setUseInsecureTrustManager",
        When::True,
        Checks::Off,
    ),
    (
        "org/asynchttpclient/",
        "DefaultAsyncHttpClientConfig.setDisableHttpsEndpointIdentificationAlgorithm",
        When::True,
        Checks::HostnameOff,
    ),
    (
        "org/eclipse/jetty/util/ssl/SslContextFactory",
        "SslContextFactory.setTrustAll",
        When::True,
        Checks::Off,
    ),
    (
        "org/jsoup/",
        "Connection.validateTLSCertificates",
        When::False,
        Checks::Off,
    ),
];

/// `owner` is `None` where source doesn't tell the type.
pub(super) fn setting(
    owner: Option<&str>,
    name: &str,
    arguments: usize,
) -> Option<(&'static str, When, Checks)> {
    let known = SETTINGS.iter().find(|(start, symbol, when, _)| {
        // One that is always so has a name that others could have too.
        owner.map_or(*when != When::Always, |owner| owner.starts_with(start))
            && symbol.rsplit('.').next() == Some(name)
    });
    let (_, symbol, when, checks) = known?;
    (*when == When::Always || arguments == 1).then_some((symbol, *when, *checks))
}

/// The same for a call in a class, unless that is of the library itself.
pub(super) fn setting_called(
    class: &str,
    owner: &str,
    call: &Call,
) -> Option<(&'static str, When, Checks)> {
    let (parameters, _) = call.kind.strip_prefix('(')?.split_once(')')?;
    let found = setting(Some(owner), call.name, 1)?;
    let is_right = match found.1 {
        // With a context of its own it isn't known what that trusts.
        When::Always => parameters.is_empty() || is_text(parameters),
        When::True | When::False => parameters == "Z",
    };
    let own =
        |(start, symbol, ..): &(&str, &str, _, _)| *symbol == found.0 && class.starts_with(start);
    (is_right && !SETTINGS.iter().any(own)).then_some(found)
}

/// Whether a value turns it off, and `None` if that isn't known.
pub(super) fn is_off(when: When, value: Option<&Value>) -> Option<bool> {
    let wanted = match when {
        When::Always => return Some(true),
        When::True => true,
        When::False => false,
    };
    let (mut can_be, mut is_other) = (false, false);
    for source in value?.sources() {
        let value = match source {
            Source::Number(number) => number != 0,
            Source::Nothing => false,
            _ => return None,
        };
        can_be |= value == wanted;
        is_other |= value != wanted;
    }
    match (can_be, is_other) {
        (true, true) => None,
        (can_be, _) => Some(can_be),
    }
}

/// The name of a system property that turns the check of the host name off in
/// Java's own client.
pub(super) const PROPERTY: &str = "jdk.internal.httpclient.disableHostnameVerification";
