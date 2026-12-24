//! Programs that turn the check of certificates off. .NET tells a function of the
//! program what is wrong with a certificate, and that says whether to go on.

use super::{
    addresses::target,
    declare::{Body as Written, Code, Span},
    step, step_at,
    tokens::{
        What, Word, Words, ARROW, ASYNC, BOTH, CHANGES, DELEGATE, EITHER, OTHERWISE, SAME, STATIC,
    },
    u16_at, u32_at, Assembly, Method, Step,
};
use crate::{
    crypto::checks::{
        body::{self, looks, Body, Check, Piece, Pieces},
        Checks,
    },
    Budget,
};
use std::collections::HashSet;

/// What says it for such a function, in all of them.
pub(super) const CALLBACK: &str = "RemoteCertificateValidationCallback";
/// The one of the first .NET, with a number for what is wrong.
pub(super) const POLICY: &str = "CheckValidationResult";
/// The type of what is wrong, which comes last.
pub(super) const ERRORS: &str = "SslPolicyErrors";
/// It says yes to everything.
const ANY: &str = "DangerousAcceptAnyServerCertificateValidator";

/// Properties and arguments that get such a function.
const CALLBACKS: &[&str] = &[
    CALLBACK,
    "CertificateValidation",
    "CertificateValidationCallback",
    "ServerCertificateCustomValidationCallback",
    "ServerCertificateValidationCallback",
    "SslStream",
    "userCertificateValidationCallback",
];

#[derive(Clone, Copy, PartialEq)]
enum When {
    True,
    False,
    /// It is the number for no check at all.
    None,
    /// Each bit is something wrong that is let through.
    Errors,
    /// Each bit is something that a chain of certificates may lack. What asks for
    /// that chain can check more, or not be a connection at all.
    Flags,
}

/// Settings of libraries, by the start of the namespace.
const SETTINGS: &[(&str, &str, When)] = &[
    (
        "Confluent.Kafka",
        "EnableSslCertificateVerification",
        When::False,
    ),
    ("MQTTnet", "AllowUntrustedCertificates", When::True),
    (
        "Microsoft.Data.SqlClient",
        "TrustServerCertificate",
        When::True,
    ),
    ("MongoDB.Driver", "AllowInsecureTls", When::True),
    ("Npgsql", "TrustServerCertificate", When::True),
    ("RabbitMQ.Client", "AcceptablePolicyErrors", When::Errors),
    (
        "System.Data.SqlClient",
        "TrustServerCertificate",
        When::True,
    ),
    (
        "System.ServiceModel",
        "CertificateValidationMode",
        When::None,
    ),
    (
        "System.Security.Cryptography.X509Certificates",
        "VerificationFlags",
        When::Flags,
    ),
];

/// Whether source with this name in it can turn the check off.
pub(super) fn is_telling(name: &str) -> bool {
    matches!(name, ERRORS | POLICY | ANY)
        || CALLBACKS.contains(&name)
        || SETTINGS.iter().any(|(_, setting, _)| *setting == name)
}

/// A place that turns it off, or may do so.
pub(super) struct Found {
    pub symbol: &'static str,
    pub checks: Checks,
    pub is_certain: bool,
    pub line: Option<u32>,
}

impl When {
    /// What a number means, and `Unseen` where the check stays on. `None` if that
    /// isn't known.
    fn is(self, number: i32) -> Option<Checks> {
        // `AllowUnknownCertificateAuthority`
        if self == Self::Flags && number & 0x10 != 0 {
            return None;
        }
        Some(match (self, number) {
            (Self::True, 0) | (Self::False, 1..) => Checks::Unseen,
            (Self::True, _) | (Self::False | Self::None, 0) => Checks::Off,
            (Self::Errors, 2) => Checks::HostnameOff,
            (Self::Errors, 1..) => Checks::Off,
            _ => Checks::Unseen,
        })
    }
}

/// What a text in a program would be the setting of a connection with.
const TRUSTS: &str = "TrustServerCertificate";

/// All that is kept of a long one.
pub(super) const TRUSTING: &str = "TrustServerCertificate=True";

/// Whether it is, as in `Server=a;TrustServerCertificate=True`.
pub(super) fn trusts(text: &str) -> bool {
    text.split(';').any(|part| {
        part.split_once('=').is_some_and(|(name, value)| {
            let name = name.split_whitespace().flat_map(str::chars);
            let is_on = ["true", "yes"]
                .iter()
                .any(|on| value.trim().eq_ignore_ascii_case(on));
            is_on
                && name
                    .map(|c| c.to_ascii_lowercase())
                    .eq(TRUSTS.to_ascii_lowercase().chars())
        })
    })
}

/// What a method of an assembly turns off. `None` if it is too much work.
pub(super) fn found(assembly: &Assembly, method: &Method, budget: &Budget) -> Option<Vec<Found>> {
    let mut found = settings(assembly, method, budget)?;
    if let Some(symbol) = method.asked {
        if let Some((checks, is_certain)) = verdict(&asked(assembly, method, budget)?) {
            found.push(Found {
                symbol,
                checks,
                is_certain,
                line: None,
            });
        }
    }
    Some(found)
}

/// What such a function turns off, and whether that is certain.
fn verdict(body: &Body) -> Option<(Checks, bool)> {
    let all = body.accepts().map(|is_certain| (Checks::Off, is_certain));
    let name = body.takes_name.map(|is| (Checks::HostnameOff, is));
    all.or(name)
}

/// Settings that it changes. `None` if it is too much work.
fn settings(assembly: &Assembly, method: &Method, budget: &Budget) -> Option<Vec<Found>> {
    budget.spend(2 * method.code.len())?;
    let mut found = Vec::new();
    let mut number = None;
    let mut at = 0;
    while let Some((next, step)) =
        step(method.code, at).filter(|(next, _)| *next <= method.code.len())
    {
        at = next;
        match step {
            Step::Number(value) => number = Some(value),
            Step::Text(token) => {
                number = None;
                let text = assembly.whole(token);
                budget.spend(text.len())?;
                if text.contains(&b'=') && trusts(&utf16(text)) {
                    found.push(Found {
                        symbol: TRUSTS,
                        checks: Checks::Off,
                        is_certain: true,
                        line: None,
                    });
                }
            }
            Step::Member(token) => {
                let token = assembly.meant(token);
                let Some(member) = assembly.members.get(&token) else {
                    // `bool?` is made of one, and still says the same.
                    let shape = assembly.shapes.get(&token);
                    let is_wrapped = shape.is_some_and(|shape| shape.arguments == [0x13]);
                    number = number.filter(|_| is_wrapped);
                    continue;
                };
                let mut tell = |symbol, checks, is_certain| {
                    found.push(Found {
                        symbol,
                        checks,
                        is_certain,
                        line: None,
                    });
                };
                if member.name.strip_prefix("get_") == Some(ANY) {
                    tell(ANY, Checks::Off, true);
                }
                let setting = SETTINGS.iter().find(|(space, name, _)| {
                    member.namespace.starts_with(space)
                        && member.name.strip_prefix("set_") == Some(name)
                });
                if let Some((_, symbol, when)) = setting {
                    if number.is_none() && *when == When::Flags {
                        continue;
                    }
                    match number.and_then(|number| when.is(number)) {
                        Some(Checks::Unseen) => {}
                        Some(checks) => tell(symbol, checks, true),
                        None => tell(symbol, Checks::Off, false),
                    }
                }
                number = None;
            }
            _ => number = None,
        }
    }
    Some(found)
}

fn utf16(text: &[u8]) -> String {
    let units = text.as_chunks::<2>().0.iter();
    let units = units.map(|unit| u16::from_le_bytes(*unit));
    let letters = char::decode_utf16(units);
    letters.map(|letter| letter.unwrap_or('?')).collect()
}

/// What a value says.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Says {
    Yes,
    No,
    /// A field, which others set.
    Open,
    /// So is an argument, but it isn't for that.
    Given,
    /// What a call or a comparison gave.
    Other,
    /// What the platform found wrong.
    Errors,
    /// The number for a certificate with another name, which can also be a yes.
    Name,
    /// Whether these two are the same.
    IsName,
}

/// How many variables are remembered.
const VARIABLES: usize = 4;

/// What is known on one way through a method.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
struct State {
    at: usize,
    top: Says,
    under: Says,
    variables: [Says; VARIABLES],
    /// It has looked at what is wrong.
    has_looked: bool,
    /// A field said where it went last.
    by_open: bool,
    /// It got here because only the name is wrong, and whether nothing else was
    /// asked.
    by_name: Option<bool>,
}

impl State {
    fn push(&mut self, says: Says) {
        (self.under, self.top) = (self.top, says);
    }

    fn pop(&mut self) -> Says {
        std::mem::replace(
            &mut self.top,
            std::mem::replace(&mut self.under, Says::Other),
        )
    }
}

/// Follow every way through a method that is asked whether to go on. `None` if
/// that is too much work.
fn asked(assembly: &Assembly, method: &Method, budget: &Budget) -> Option<Body> {
    const MOST: usize = 1 << 14;
    /// What it costs to remember one, beside a byte.
    const STATE: usize = 64;
    let shape = assembly.shapes.get(&method.token)?;
    let errors = shape.arguments.len() + usize::from(shape.has_object) - 1;
    let code = method.code;
    let mut body = Body::default();
    let mut is_open_after = false;
    let start = State {
        at: 0,
        top: Says::Other,
        under: Says::Other,
        variables: [Says::Other; VARIABLES],
        has_looked: false,
        by_open: false,
        by_name: None,
    };
    let mut waiting = vec![start];
    let mut seen = HashSet::from([start]);
    while let Some(mut now) = waiting.pop() {
        budget.spend(STATE)?;
        let at = now.at;
        let next = step_at(code, at).filter(|next| *next <= code.len());
        // Whoever reads the calls says that this is no code.
        let Some(next) = next else { continue };
        let byte = |at: usize| code.get(at).map_or(0, |byte| usize::from(*byte));
        let mut ways = Vec::new();
        let mut goes_on = true;
        let wide = |at: usize| u16_at(code, at).unwrap_or(0);
        match code[at] {
            0x00 | 0x67..=0x6e | 0xd1..=0xd3 => {}
            0x02..=0x05 => load(&mut now, byte(at) - 2, errors),
            0x0e => load(&mut now, byte(at + 1), errors),
            0x0f => {
                load(&mut now, byte(at + 1), errors);
                now.top = Says::Other;
            }
            0x25 => now.push(now.top),
            0x26 => {
                now.pop();
            }
            0x2a => {
                goes_on = false;
                match now.top {
                    Says::Yes | Says::Name => {
                        body.takes_name = now.by_name.or(body.takes_name);
                        body.says_yes = true;
                        body.is_free |= !now.has_looked || now.by_open;
                    }
                    Says::No => body.says_no = true,
                    Says::Open if now.has_looked => is_open_after = true,
                    Says::Open | Says::Given => {
                        body.says_unknown = true;
                        body.is_free = true;
                    }
                    Says::Other | Says::Errors => body.says_other = true,
                    Says::IsName => {
                        body.takes_name = Some(now.by_name.is_none());
                        body.says_other = true;
                    }
                }
            }
            0x7a => {
                body.throws = true;
                goes_on = false;
            }
            0xdc => goes_on = false,
            0x2b | 0x38 | 0xdd | 0xde => {
                goes_on = false;
                ways.extend(target(code, at, next, matches!(code[at], 0x2b | 0xde)));
            }
            opcode @ (0x2c..=0x37 | 0x39..=0x44) => {
                let asked = now.pop();
                let is_one = matches!(opcode, 0x2c | 0x2d | 0x39 | 0x3a);
                let mut is_name = asked == Says::IsName;
                now.by_open = is_one && asked == Says::Open;
                if !is_one {
                    let other = now.pop();
                    now.by_open = is_open(asked, other);
                    is_name = names(asked, other);
                }
                let mut far = now;
                now.by_name = now.by_name.map(|_| false);
                far.by_name = now.by_name;
                match opcode {
                    // brtrue, beq
                    0x2d | 0x3a | 0x2e | 0x3b if is_name => far.by_name = Some(true),
                    // brfalse, bne.un
                    0x2c | 0x39 | 0x33 | 0x40 if is_name => now.by_name = Some(true),
                    _ => {}
                }
                if let Some(to) = target(code, at, next, opcode < 0x38) {
                    let far = State { at: to, ..far };
                    if to < code.len() && seen.insert(far) {
                        waiting.push(far);
                    }
                }
            }
            0x45 => {
                now.pop();
                // Most lead to a few places.
                budget.spend(4 * (next - at))?;
                for case in (at + 5..next).step_by(4) {
                    let to = u32_at(code, case)? as u32 as i32;
                    ways.extend(next.checked_add_signed(to as isize));
                }
                ways.sort_unstable();
                ways.dedup();
            }
            0x7b | 0x7c => {
                now.pop();
                now.push(Says::Open);
            }
            0x7e | 0x7f => now.push(Says::Open),
            // One that is set decides, whatever else is asked.
            0x60 => {
                let (one, other) = (now.pop(), now.pop());
                let is_open = one == Says::Open || other == Says::Open;
                now.push(if is_open { Says::Open } else { Says::Other });
            }
            0xfe => match byte(at + 1) {
                // `!all`
                0x01 => {
                    let (one, other) = (now.pop(), now.pop());
                    now.push(match () {
                        () if is_open(one, other) => Says::Open,
                        () if names(one, other) => Says::IsName,
                        () => Says::Other,
                    });
                }
                0x09 => load(&mut now, wide(at + 2), errors),
                0x0a => {
                    load(&mut now, wide(at + 2), errors);
                    now.top = Says::Other;
                }
                0x1a => goes_on = false,
                _ => (now.top, now.under) = other(code, at, &mut now),
            },
            _ => match step(code, at)?.1 {
                Step::Number(0) => now.push(Says::No),
                Step::Number(2) => now.push(Says::Name),
                Step::Number(_) => now.push(Says::Yes),
                Step::Load(variable) => {
                    let says = now.variables.get(variable).copied();
                    now.push(says.unwrap_or(Says::Other));
                }
                Step::Store(variable) => {
                    let says = now.pop();
                    if let Some(place) = now.variables.get_mut(variable) {
                        *place = says;
                    }
                }
                Step::Member(token) => {
                    let token = assembly.meant(token);
                    let name = match assembly.members.get(&token) {
                        Some(member) => &*member.name,
                        None => assembly.name_of(token),
                    };
                    let property = name.strip_prefix("get_");
                    let has_looked = looks(property.unwrap_or(name));
                    now.has_looked |= has_looked;
                    let is_open = property.is_some() && !has_looked;
                    now.under = Says::Other;
                    now.top = if is_open { Says::Open } else { Says::Other };
                }
                _ => (now.top, now.under) = (Says::Other, Says::Other),
            },
        }
        ways.extend(goes_on.then_some(next));
        for at in ways {
            let next = State { at, ..now };
            if at < code.len() && seen.insert(next) {
                waiting.push(next);
            }
        }
        if seen.len() > MOST {
            return Some(Body {
                says_unknown: true,
                ..Body::default()
            });
        }
    }
    // `errors == None || all`, and not `errors == None && all`.
    if is_open_after {
        body.says_unknown |= body.says_yes;
        body.says_other = true;
    }
    Some(body)
}

/// Something that this doesn't know. It is no yes.
fn other(code: &[u8], at: usize, now: &mut State) -> (Says, Says) {
    match step(code, at).map(|(_, step)| step) {
        Some(Step::Load(variable)) => {
            let says = now.variables.get(variable).copied();
            (says.unwrap_or(Says::Other), now.top)
        }
        _ => (Says::Other, Says::Other),
    }
}

fn load(now: &mut State, argument: usize, errors: usize) {
    if argument == errors {
        now.has_looked = true;
        now.push(Says::Errors);
    } else {
        now.push(Says::Given);
    }
}

/// Whether these two are a field and something it is compared with.
fn is_open(one: Says, other: Says) -> bool {
    let is_known = |says| matches!(says, Says::Yes | Says::No | Says::Name);
    one == Says::Open && is_known(other) || other == Says::Open && is_known(one)
}

/// Whether these two are what is wrong and the number for a wrong name.
fn names(one: Says, other: Says) -> bool {
    matches!(
        (one, other),
        (Says::Errors, Says::Name) | (Says::Name, Says::Errors)
    )
}

/// The words of a file as they are.
struct Source<'a> {
    code: &'a Code,
    words: &'a Words,
}

impl Pieces for Source<'_> {
    fn piece(&self, at: usize) -> Piece<'_> {
        match self.code.what(at) {
            What::Name(word) => Piece::Word(self.words.text(word)),
            What::Sign(ARROW) => Piece::Arrow,
            What::Sign(EITHER) => Piece::Or,
            What::Sign(BOTH) => Piece::And,
            What::Sign(SAME) => Piece::Same,
            What::Sign(sign) => Piece::Sign(sign),
            _ => Piece::Other,
        }
    }

    fn close(&self, at: usize) -> usize {
        self.code.close(at)
    }
}

/// The telling names that a checkout has, by their numbers.
pub(super) struct Names {
    callbacks: Vec<Word>,
    settings: Vec<(Word, &'static str, When)>,
    any: Option<Word>,
    /// The type of what is wrong, and what files call it.
    errors: Vec<Word>,
    policy: Option<Word>,
}

impl Names {
    /// `others` are the names that files give to other types.
    pub(super) fn new<'a>(
        words: &Words,
        others: impl Iterator<Item = (Word, &'a super::declare::Written)>,
    ) -> Self {
        let errors = words.find(ERRORS);
        let others = others.filter(|(_, of)| errors.is_some() && of.path.last() == errors.as_ref());
        let callbacks = CALLBACKS.iter().filter_map(|name| words.find(name));
        let settings = SETTINGS
            .iter()
            .filter_map(|(_, name, when)| Some((words.find(name)?, *name, *when)));
        Self {
            callbacks: callbacks.collect(),
            settings: settings.collect(),
            any: words.find(ANY),
            errors: errors
                .into_iter()
                .chain(others.map(|(name, _)| name))
                .collect(),
            policy: words.find(POLICY),
        }
    }

    fn is_empty(&self) -> bool {
        self.callbacks.is_empty()
            && self.settings.is_empty()
            && self.any.is_none()
            && self.errors.is_empty()
            && self.policy.is_none()
    }
}

/// What the code of one method turns off, in source. `None` if it is too much
/// work.
pub(super) fn written(
    names: &Names,
    body: &Written,
    code: &Code,
    words: &Words,
    budget: &Budget,
) -> Option<Vec<Found>> {
    let mut found = Vec::new();
    if names.is_empty() && !words.trusts {
        return Some(found);
    }
    let source = &Source { code, words };
    let (from, to) = (body.code.0 as usize, body.code.1 as usize);
    let mut tell = |symbol, body: &Body, at: usize, is_only: bool| {
        if let Some((checks, is_certain)) = verdict(body) {
            found.push(Found {
                symbol,
                checks,
                is_certain: is_certain && is_only,
                line: Some(code.line(at)),
            });
        }
    };
    if let [_, _, _, (errors, of)] = &body.takes[..] {
        let is_asked = of.path.last().is_some_and(|of| names.errors.contains(of));
        let is_policy = Some(body.name) == names.policy;
        if is_asked || is_policy {
            let check = Check::Argument(words.text(*errors));
            let read = match body.is_value {
                true => body::answer(check, source, (from, to), budget)?,
                false => body::read(check, source, (from, to), budget)?,
            };
            tell(if is_policy { POLICY } else { CALLBACK }, &read, from, true);
        }
    }
    // A field, whose type says what its value is.
    let is_kept = body.is_value && {
        let is_last = |of: &super::declare::Written, name: Word| of.path.last() == Some(&name);
        let is_callback = |name: &Word| is_last(&body.gives, *name);
        let mut takes = body.gives.arguments.iter();
        names.callbacks.iter().any(is_callback)
            || takes.any(|of| names.errors.iter().any(|name| is_last(of, *name)))
    };
    // Functions without a name that were seen.
    let mut last = from;
    for at in from..to {
        budget.spend(1)?;
        let all = match code.what(at) {
            _ if at == from && is_kept => given(code, at, to, budget)?,
            What::Name(word) if names.callbacks.contains(&word) => functions(code, at, to, budget)?,
            // `Func<…, SslPolicyErrors, bool> check = …`
            What::Name(word) if names.errors.contains(&word) && code.is(at + 3, b'>') => {
                functions(code, at + 3, to, budget)?
            }
            // `(object sender, …, SslPolicyErrors errors) => …`, or a function in
            // a method.
            What::Sign(b'(') if !names.errors.is_empty() => {
                told(names, code, at, to, budget)?.into_iter().collect()
            }
            _ => continue,
        };
        for function in all {
            if function.start < last {
                continue;
            }
            last = function.start + 1;
            let argument = function.errors.map_or("", |word| words.text(word));
            let check = Check::Argument(argument);
            let span = (function.code.0 as usize, function.code.1 as usize);
            let read = match function.is_value {
                true => body::answer(check, source, span, budget)?,
                false => body::read(check, source, span, budget)?,
            };
            tell(CALLBACK, &read, span.0, function.is_only);
        }
    }
    for at in from..to {
        if let What::Text(word) = code.what(at) {
            budget.spend(1)?;
            if words.is_telling(word) && trusts(words.text(word)) {
                found.push(Found {
                    symbol: TRUSTS,
                    checks: Checks::Off,
                    is_certain: true,
                    line: Some(code.line(at)),
                });
            }
        }
    }
    for at in from.max(1)..to {
        let What::Name(word) = code.what(at) else {
            continue;
        };
        let mut tell = |symbol, checks, is_certain| {
            found.push(Found {
                symbol,
                checks,
                is_certain,
                line: Some(code.line(at)),
            });
        };
        if Some(word) == names.any && code.is(at - 1, b'.') {
            tell(ANY, Checks::Off, true);
        }
        let setting = names.settings.iter().find(|(name, ..)| *name == word);
        let Some((_, symbol, when)) = setting else {
            continue;
        };
        let is_set =
            code.is(at + 1, b'=') && matches!(code.what(at - 1), What::Sign(b'.' | b'{' | b','));
        if !is_set {
            continue;
        }
        match value(source, *when, at + 2) {
            Some(Checks::Unseen) => {}
            Some(checks) => tell(symbol, checks, true),
            None => tell(symbol, Checks::Off, false),
        }
    }
    Some(found)
}

/// What a setting is set to, if that is written there.
fn value(source: &Source, when: When, from: usize) -> Option<Checks> {
    const MOST: usize = 32;
    let is_end = |at| matches!(source.piece(at), Piece::Sign(b';' | b',' | b'}' | b')'));
    let mut number = 0;
    let mut at = from;
    for _ in 0..MOST {
        // `SslPolicyErrors.RemoteCertificateNameMismatch | …`, with any names in
        // front of it.
        while source.piece(at + 1) == Piece::Sign(b'.') {
            at += 2;
            if at > from + MOST {
                return None;
            }
        }
        number |= match (source.piece(at), when) {
            (Piece::Word("true"), When::True | When::False) => 1,
            (Piece::Word("false"), When::True | When::False) => 0,
            (Piece::Word("None"), When::None | When::Errors) => 0,
            (Piece::Word("RemoteCertificateNotAvailable"), When::Errors) => 1,
            (Piece::Word("RemoteCertificateNameMismatch"), When::Errors) => 2,
            (Piece::Word("RemoteCertificateChainErrors"), When::Errors) => 4,
            (
                Piece::Word("ChainTrust" | "Custom" | "PeerOrChainTrust" | "PeerTrust"),
                When::None,
            ) => 1,
            (Piece::Word("AllFlags" | "AllowUnknownCertificateAuthority"), When::Flags) => 0x10,
            // Mostly others are added to those that are there.
            (_, When::Flags) => 0,
            _ => return None,
        };
        at += 1;
        if is_end(at) {
            return when.is(number);
        }
        if source.piece(at) != Piece::Sign(b'|') {
            return (when == When::Flags).then_some(Checks::Unseen);
        }
        at += 1;
    }
    None
}

struct Function {
    start: usize,
    /// The name of its last argument.
    errors: Option<Word>,
    code: Span,
    is_value: bool,
    /// It isn't one of several that could be used.
    is_only: bool,
}

/// The functions without a name that something by such a name gets.
fn functions(code: &Code, at: usize, to: usize, budget: &Budget) -> Option<Vec<Function>> {
    let mut found = Vec::new();
    // A variable with that type.
    let at = at + usize::from(matches!(code.what(at + 1), What::Name(_)));
    match code.what(at + 1) {
        What::Sign(b'=' | b':' | CHANGES) => {
            // `new RemoteCertificateValidationCallback(…)` comes by itself.
            found = given(code, at + 2, to, budget)?;
        }
        What::Sign(b'(') => {
            let end = code.close(at + 1).min(to);
            let mut start = at + 2;
            while start < end {
                budget.spend(1)?;
                match function(code, start, to, budget)? {
                    Some(one) => {
                        start = one.code.1 as usize + 1;
                        found.push(one);
                    }
                    None => {
                        start = match code.what(start) {
                            What::Sign(b'(' | b'[' | b'{') => code.close(start) + 1,
                            _ => start + 1,
                        };
                    }
                }
            }
        }
        _ => {}
    }
    Some(found)
}

/// Those in one value: `(Callback) delegate { … }`, `all ? ((a, b, c, d) => true) : null`.
fn given(code: &Code, from: usize, to: usize, budget: &Budget) -> Option<Vec<Function>> {
    let mut found = Vec::new();
    let mut is_only = true;
    // Brackets around it that are open.
    let mut open = 0_usize;
    let mut at = from;
    while at < to {
        budget.spend(1)?;
        if let Some(one) = function(code, at, to, budget)? {
            at = one.code.1 as usize + usize::from(!one.is_value);
            found.push(one);
            continue;
        }
        let is_call = at > from && matches!(code.what(at - 1), What::Name(_) | What::Sign(b'>'));
        match code.what(at) {
            What::Sign(b'(') if !is_call => open += 1,
            What::Sign(b'(' | b'[' | b'{') => at = code.close(at).max(at),
            What::Sign(b')') if open > 0 => open -= 1,
            What::Sign(b')' | b']' | b'}' | b';') => break,
            What::Sign(b',') if open == 0 => break,
            // `(Func<A?, bool>)` is no choice.
            What::Sign(b'?') => {
                is_only &= matches!(code.what(at + 1), What::Sign(b',' | b'>' | b')'));
            }
            What::Sign(OTHERWISE) => is_only = false,
            _ => {}
        }
        at += 1;
    }
    for one in &mut found {
        one.is_only &= is_only;
    }
    Some(found)
}

/// One whose arguments start here, and say what the last is.
fn told(
    names: &Names,
    code: &Code,
    at: usize,
    to: usize,
    budget: &Budget,
) -> Option<Option<Function>> {
    let close = code.close(at);
    let is_told = close > at + 8
        && matches!(code.what(close - 2), What::Name(of) if names.errors.contains(&of));
    if !is_told {
        return Some(None);
    }
    budget.spend(close - at)?;
    let takes = (at..close).filter(|at| code.is(*at, b',')).count();
    if takes < 3 {
        return Some(None);
    }
    if code.is(close + 1, ARROW) {
        return function(code, at, to, budget);
    }
    let What::Name(errors) = code.what(close - 1) else {
        return Some(None);
    };
    Some(code.is(close + 1, b'{').then(|| Function {
        start: at,
        errors: Some(errors),
        code: (close as u32 + 2, code.close(close + 1).min(to) as u32),
        is_value: false,
        is_only: true,
    }))
}

/// One that starts here. The outer `None` is for too much work.
fn function(code: &Code, start: usize, to: usize, budget: &Budget) -> Option<Option<Function>> {
    let mut at = start;
    // `static`, `async`
    while matches!(code.what(at), What::Name(STATIC | ASYNC)) {
        at += 1;
    }
    let is_delegate = code.is_word(at, DELEGATE);
    at += usize::from(is_delegate);
    let mut errors = None;
    if code.is(at, b'(') {
        let close = code.close(at);
        budget.spend(close - at)?;
        errors = match code.what(close - 1) {
            What::Name(word) => Some(word),
            _ => None,
        };
        at = close + 1;
    } else if let (What::Name(word), true) = (code.what(at), code.is(at + 1, ARROW)) {
        errors = Some(word);
        at += 1;
    } else if !is_delegate {
        return Some(None);
    }
    if !is_delegate {
        if !code.is(at, ARROW) {
            return Some(None);
        }
        at += 1;
    }
    let is_value = !code.is(at, b'{');
    let span = if is_value {
        if is_delegate {
            return Some(None);
        }
        let mut end = at;
        while end < to && !matches!(code.what(end), What::Sign(b',' | b';' | b')' | b'}' | b']')) {
            budget.spend(1)?;
            end = match code.what(end) {
                What::Sign(b'(' | b'[' | b'{') => code.close(end) + 1,
                _ => end + 1,
            };
        }
        (at, end)
    } else {
        (at + 1, code.close(at))
    };
    Some(Some(Function {
        start,
        errors,
        code: (span.0 as u32, span.1.min(to) as u32),
        is_value,
        is_only: true,
    }))
}
