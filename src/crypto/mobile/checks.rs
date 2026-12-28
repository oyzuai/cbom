//! Code in Dart and Swift that turns the check of certificates off. Dart asks a
//! function of the program about each certificate that it found to be wrong. Swift
//! hands every server to the program, which can take it without a look.

mod trust;

use super::{
    code::Kind,
    outline::{Outline, CONTROL, NONE},
};
use crate::{
    crypto::{
        checks::{
            body::{self, Check, Piece, Pieces},
            Checks, MAYBE,
        },
        Cryptography, Occurrence,
    },
    Budget,
};
pub(super) use trust::is_replaced;
use trust::{handed, Handed, Hands, Trust};

/// Something that turns it off, and whether that is certain.
pub(super) struct Off {
    pub at: u32,
    pub symbol: &'static str,
    checks: Checks,
    is_certain: bool,
    /// Only if the program has something of its own that is called like what asks the
    /// system.
    is_replaced: bool,
}

impl Off {
    pub fn tell(&self, into: &mut Cryptography, is_replaced: bool, place: Occurrence) {
        if self.is_replaced && !is_replaced {
            return;
        }
        if self.is_certain {
            into.found_checked(self.checks, place);
        } else {
            into.missed(&place.location, MAYBE);
        }
    }
}

/// The words of a file, for the walk that all languages share.
struct Written<'o, 'a>(&'o Outline<'a>);

impl Pieces for Written<'_, '_> {
    fn piece(&self, at: usize) -> Piece<'_> {
        let at = at as u32;
        let word = self.0.word(at);
        match (self.0.kind(at), word) {
            (Some(Kind::Word), word) => Piece::Word(word),
            (Some(Kind::Sign), "=>") => Piece::Arrow,
            (Some(Kind::Sign), "||" | "&&") => Piece::Or,
            (Some(Kind::Sign), "??") => Piece::Sign(b'?'),
            (Some(Kind::Sign | Kind::Open | Kind::Close), word) if word.len() == 1 => {
                Piece::Sign(word.as_bytes()[0])
            }
            _ => Piece::Other,
        }
    }

    fn close(&self, at: usize) -> usize {
        match self.0.other(at as u32) {
            NONE => at,
            other => (other as usize).max(at),
        }
    }
}

/// What Dart asks when a certificate is wrong.
const ASKED: &[(&str, &str)] = &[
    (
        "badCertificateCallback",
        "HttpClient.badCertificateCallback",
    ),
    ("onBadCertificate", "SecureSocket.onBadCertificate"),
    // Of the package `dio`, which asks about all of them.
    (
        "validateCertificate",
        "IOHttpClientAdapter.validateCertificate",
    ),
];

/// `None` if it is too much work.
pub(super) fn dart(outline: &Outline) -> Option<Vec<Off>> {
    let mut all = Vec::new();
    for at in 0..outline.count() {
        let word = outline.word(at);
        let Some((_, symbol)) = ASKED.iter().find(|row| row.0 == word) else {
            continue;
        };
        let is_set = matches!(outline.word(at + 1), "=" | ":" | "??=");
        if outline.kind(at) != Some(Kind::Word) || !is_set {
            continue;
        }
        if let Some(is_certain) = accepts(outline, at + 2)? {
            all.push(Off {
                at,
                symbol,
                checks: Checks::Off,
                is_certain,
                is_replaced: false,
            });
        }
    }
    Some(all)
}

/// Whether the function that starts here lets a wrong certificate through, and
/// whether that is certain.
fn accepts(outline: &Outline, start: u32) -> Option<Option<bool>> {
    let mut start = start;
    let mut end = outline.value_end(start)?;
    // One that is only in brackets.
    while outline.is(start, "(") && outline.other(start) + 1 == end {
        outline.budget.spend(1)?;
        (start, end) = (start + 1, end - 1);
    }
    if end == start + 1 {
        return Some(match outline.word(start) {
            "null" => None,
            // Of the package `grpc`.
            "allowBadCertificates" => Some(true),
            _ => Some(false),
        });
    }
    if !outline.is(start, "(") {
        return Some(Some(false));
    }
    let code = outline.other(start) + 1;
    let written = Written(outline);
    let budget: &Budget = outline.budget;
    let body = if outline.is(code, "=>") {
        let within = (code as usize + 1, end as usize);
        body::answer(Check::Calls, &written, within, budget)?
    } else if outline.is(code, "{") {
        let within = (code as usize + 1, outline.other(code) as usize);
        body::read(Check::Calls, &written, within, budget)?
    } else {
        return Some(Some(false));
    };
    Some(body.accepts())
}

/// Classes and cases that check nothing. Those with a point before them can be
/// anyone's, but nothing else is called like this.
const OPEN: &[(&str, &str)] = &[
    ("DisabledTrustEvaluator", "Alamofire.DisabledTrustEvaluator"),
    // As it was called before version 5.
    ("DisabledEvaluator", "Alamofire.DisabledTrustEvaluator"),
    ("disableEvaluation", "ServerTrustPolicy.disableEvaluation"),
];

/// Settings of libraries, and the value with which they turn it off.
const SETTINGS: &[(&str, &str, &str, Checks)] = &[
    (
        "allowInvalidCertificates",
        "AFSecurityPolicy.allowInvalidCertificates",
        "true",
        Checks::Off,
    ),
    (
        "disableSSLCertValidation",
        "WebSocket.disableSSLCertValidation",
        "true",
        Checks::Off,
    ),
    (
        "validateHost",
        "ServerTrustEvaluating.validateHost",
        "false",
        Checks::HostnameOff,
    ),
    (
        "validatesDomainName",
        "AFSecurityPolicy.validatesDomainName",
        "false",
        Checks::HostnameOff,
    ),
];

/// What only asks for the kind of question, and not who is at the other end.
const KIND_OF_QUESTION: &[&str] = &[
    "NSURLAuthenticationMethodServerTrust",
    "authenticationMethod",
    "case",
    "challenge",
    "guard",
    "if",
    "let",
    "nil",
    "protectionSpace",
    "serverTrust",
    "trust",
    "var",
];

/// Making a credential of what a server says of itself.
const CREDENTIAL: &str = "URLCredential.trust";
/// A file that answers for a server has one of these.
const HANDS_OVER: &[&str] = &[
    "AuthChallengeDisposition",
    "URLAuthenticationChallenge",
    "URLCredential",
    "didReceive",
    "useCredential",
];

/// `None` if it is too much work.
pub(super) fn swift(outline: &Outline) -> Option<Vec<Off>> {
    let mut all = Vec::new();
    // The function that was begun last, with where its code is.
    let mut function: Option<(u32, u32)> = None;
    let mut func = 0;
    // What is known of it, once that was asked.
    let mut known: Option<Taker> = None;
    // The functions that are open here.
    let mut open: Vec<((u32, u32), Hands)> = Vec::new();
    // What is handed over that isn't made there, with the function that does it.
    let mut handed_over = Vec::new();
    let hands_over = (0..outline.count()).any(|at| HANDS_OVER.contains(&outline.word(at)));
    for at in 0..outline.count() {
        outline.budget.spend(1)?;
        if outline.kind(at) != Some(Kind::Word) {
            continue;
        }
        let word = outline.word(at);
        while open.last().is_some_and(|((_, to), _)| *to <= at) {
            open.pop();
        }
        if word == "func" {
            function = code_of(outline, at)?;
            if let Some(within) = function.filter(|_| hands_over) {
                open.push((within, Hands::new(outline, at, within)?));
            }
            func = at;
            known = None;
            if let Some(verdict) = evaluates(outline, at, function)? {
                all.push(Off {
                    at: at + 1,
                    symbol: "ServerTrustEvaluating.evaluate",
                    checks: Checks::Off,
                    is_certain: verdict == Some(true),
                    is_replaced: verdict.is_none(),
                });
            }
            continue;
        }
        let hands = open.last().filter(|((from, _), _)| *from <= at);
        let is_handed = match hands_over {
            true => handed(outline, at, hands.map(|(_, hands)| hands))?,
            false => Handed::Nothing,
        };
        if is_handed != Handed::Nothing {
            let within = hands.map_or((at, at), |(within, _)| *within);
            handed_over.push((
                within,
                Off {
                    at,
                    symbol: CREDENTIAL,
                    checks: Checks::Off,
                    is_certain: false,
                    is_replaced: is_handed == Handed::Made,
                },
            ));
        }
        let mut off = |symbol, checks, is_certain| {
            all.push(Off {
                at,
                symbol,
                checks,
                is_certain,
                is_replaced: false,
            });
        };
        if let Some((_, symbol)) = OPEN.iter().find(|row| row.0 == word) {
            off(symbol, Checks::Off, true);
        } else if let Some((_, symbol, value, checks)) = SETTINGS.iter().find(|row| row.0 == word) {
            let is_set = outline.is(at + 1, "=") || outline.is(at + 1, ":");
            match outline.word(at + 2) {
                _ if !is_set => {}
                "true" | "false" if outline.word(at + 2) != *value => {}
                "true" | "false" => off(symbol, *checks, true),
                // `validateHost: Bool` only declares it.
                other if other.starts_with(char::is_uppercase) => {}
                _ => off(symbol, *checks, false),
            }
        } else if outline.is(at + 1, "(") && outline.is(at + 2, "trust") {
            let Some(is_known) = is_credential(outline, at)? else {
                continue;
            };
            let within = function.filter(|(from, to)| (*from..*to).contains(&at));
            let verdict = match within {
                Some(within) => {
                    if known.is_none() {
                        known = Some(Taker::new(outline, func, within)?);
                    }
                    match &known {
                        Some(taker) => taker.takes_all(at)?,
                        None => Some(false),
                    }
                }
                None => Some(false),
            };
            all.push(Off {
                at,
                symbol: CREDENTIAL,
                checks: Checks::Off,
                is_certain: verdict == Some(true) && is_known,
                is_replaced: verdict.is_none(),
            });
        }
    }
    // There is no doubt about a function that surely takes every server.
    let certain = all
        .iter()
        .filter(|off| off.is_certain && off.symbol == CREDENTIAL)
        .map(|off| off.at);
    let certain: Vec<u32> = certain.collect();
    for ((from, to), off) in handed_over {
        outline.budget.spend(32)?;
        let next = certain.partition_point(|at| *at < from);
        if certain.get(next).is_none_or(|at| *at >= to) {
            all.push(off);
        }
    }
    Some(all)
}

/// Whether a name with `(trust: …)` behind it makes the answer that a server is
/// trusted, and whether that is certain.
fn is_credential(outline: &Outline, at: u32) -> Option<Option<bool>> {
    let mut start = at;
    if outline.word(at) == "init" {
        // `.init(trust: …)` or `URLCredential.init(trust: …)`
        start = at.saturating_sub(1);
        let of = start.saturating_sub(1);
        // `return .init(trust: …)` has no name.
        if outline.kind(of) == Some(Kind::Word) && !CONTROL.contains(&outline.word(of)) {
            start = of;
        }
    }
    // `completionHandler(.useCredential, …)`
    let is_answer =
        start >= 2 && outline.is(start - 1, ",") && outline.is(start - 2, "useCredential");
    let mut name = outline.word(start);
    for _ in 0..8 {
        outline.budget.spend(1 + name.len() / 8)?;
        if name == "URLCredential" || is_answer {
            return Some(Some(true));
        }
        match outline.aliases(name) {
            [next, ..] => name = outline.word(*next),
            [] => break,
        }
    }
    // What it makes is only said where it goes.
    Some((name == ".").then_some(false))
}

/// Where the code of the function is whose `func` is here.
fn code_of(outline: &Outline, func: u32) -> Option<Option<(u32, u32)>> {
    let mut at = func + 1;
    while at < outline.count() {
        outline.budget.spend(1)?;
        match outline.word(at) {
            "{" => return Some(Some((at + 1, outline.other(at)))),
            // One that is only declared.
            "func" | "}" | "var" | "let" => return Some(None),
            "(" => at = outline.other(at).max(at) + 1,
            _ => at += 1,
        }
    }
    Some(None)
}

/// For Alamofire: whether `func evaluate(_ trust: SecTrust, forHost host: String)`
/// takes every server, and whether that is certain. `None` within if it isn't such a
/// function, and once more if it doesn't take them.
fn evaluates(
    outline: &Outline,
    func: u32,
    code: Option<(u32, u32)>,
) -> Option<Option<Option<bool>>> {
    let Some(code) = code.filter(|_| outline.is(func + 1, "evaluate") && outline.is(func + 2, "("))
    else {
        return Some(None);
    };
    let given = outline.given(func + 2);
    let has_host = given
        .iter()
        .any(|(_, (from, _))| outline.is(*from, "forHost"));
    let answer = outline.other(func + 2) + 1..code.0;
    outline.budget.spend(answer.len())?;
    let has = |word: &str| answer.clone().any(|at| outline.is(at, word));
    let throws = has("throws");
    if !has_host || !throws && !has("Bool") {
        return Some(None);
    }
    // `_ trust: SecTrust`
    let name = given.first().map_or(0, |(_, (from, _))| *from);
    let name = match outline.is(name + 1, ":") {
        true => name,
        false => name + 1,
    };
    let trust = Trust::new(outline, func, code)?;
    trust.answers_all(throws, name).map(Some)
}

/// A function that is asked about servers.
struct Taker<'o, 'a> {
    trust: Trust<'o, 'a>,
    /// What its words say if it doesn't ask the system.
    is_certain: bool,
}

/// How many names a credential can go through.
const MAX_NAMES: usize = 8;

impl<'o, 'a> Taker<'o, 'a> {
    fn new(outline: &'o Outline<'a>, func: u32, within: (u32, u32)) -> Option<Self> {
        let trust = Trust::new(outline, func, within)?;
        Some(Self {
            is_certain: !trust.asks && has_no_question(outline, within)?,
            trust,
        })
    }

    /// Whether it takes any server with what it makes here, and whether that is
    /// certain. `None` within if the system decides.
    fn takes_all(&self, at: u32) -> Option<Option<bool>> {
        let trust = &self.trust;
        // `URLCredential(trust: trust)`
        let given = (at + 4, trust.outline_end(at + 1));
        if trust.asks && trust.is_about(given)? && trust.is_safe(at, MAX_NAMES)? {
            return Some(None);
        }
        Some(Some(self.is_certain))
    }
}

/// Whether a function only asks what kind of question it was given.
fn has_no_question(outline: &Outline, (from, to): (u32, u32)) -> Option<bool> {
    let mut is_certain = true;
    let mut names: Vec<&str> = Vec::new();
    let mut is_asked = false;
    for at in from..to {
        outline.budget.spend(1 + names.len())?;
        let word = outline.word(at);
        match word {
            "if" | "guard" => is_asked = true,
            "?" if outline.is_joined(at) => {}
            "switch" | "?" | "catch" | "while" | "for" | "try" => is_certain = false,
            "{" | "else" => is_asked = false,
            // `if let trust = …`
            _ if is_asked && matches!(outline.word(at.saturating_sub(1)), "let" | "var") => {
                names.push(word);
            }
            _ if is_asked && outline.kind(at) == Some(Kind::Word) => {
                is_certain &= KIND_OF_QUESTION.contains(&word) || names.contains(&word);
            }
            _ => {}
        }
    }
    Some(is_certain)
}
