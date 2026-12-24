//! Programs that turn the check of certificates off. .NET tells a function of the
//! program what is wrong with a certificate, and that says whether to go on.

use super::{
    addresses::target,
    declare::{Body as Written, Code, Span},
    step, step_at,
    tokens::{What, Word, Words, ARROW, ASYNC, BOTH, CHANGES, DELEGATE, EITHER, NEW, STATIC},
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
    /// What a number means, and `Unseen` where the check stays on.
    fn is(self, number: i32) -> Checks {
        match (self, number) {
            (Self::True, 0) | (Self::False, 1..) => Checks::Unseen,
            (Self::True, _) | (Self::False | Self::None, 0) => Checks::Off,
            (Self::Errors, 2) => Checks::HostnameOff,
            (Self::Errors, 1..) => Checks::Off,
            _ => Checks::Unseen,
        }
    }
}

/// What a method of an assembly turns off. `None` if it is too much work.
pub(super) fn found(assembly: &Assembly, method: &Method, budget: &Budget) -> Option<Vec<Found>> {
    let mut found = settings(assembly, method);
    if let Some(symbol) = method.asked {
        if let Some(is_certain) = asked(assembly, method, budget)?.accepts() {
            found.push(Found {
                symbol,
                checks: Checks::Off,
                is_certain,
                line: None,
            });
        }
    }
    Some(found)
}

/// Settings that it changes.
fn settings(assembly: &Assembly, method: &Method) -> Vec<Found> {
    let mut found = Vec::new();
    let mut number = None;
    let mut at = 0;
    while let Some((next, step)) =
        step(method.code, at).filter(|(next, _)| *next <= method.code.len())
    {
        at = next;
        match step {
            Step::Number(value) => number = Some(value),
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
                    match number.map(|number| when.is(number)) {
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
    found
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
    };
    let mut waiting = vec![start];
    let mut seen = HashSet::from([start]);
    while let Some(mut now) = waiting.pop() {
        budget.spend(8)?;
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
                    Says::Yes => {
                        body.says_yes = true;
                        body.is_free |= !now.has_looked || now.by_open;
                    }
                    Says::No => body.says_no = true,
                    Says::Open if now.has_looked => is_open_after = true,
                    Says::Open | Says::Given => {
                        body.says_unknown = true;
                        body.is_free = true;
                    }
                    Says::Other => body.says_other = true,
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
                now.by_open = match opcode {
                    0x2c | 0x2d | 0x39 | 0x3a => asked == Says::Open,
                    _ => is_open(asked, now.pop()),
                };
                ways.extend(target(code, at, next, opcode < 0x38));
            }
            0x45 => {
                now.pop();
                budget.spend((next - at) / 4)?;
                for case in (at + 5..next).step_by(4) {
                    let to = u32_at(code, case)? as u32 as i32;
                    ways.extend(next.checked_add_signed(to as isize));
                }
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
                    let is_open = is_open(now.pop(), now.pop());
                    now.push(if is_open { Says::Open } else { Says::Other });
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
        now.push(Says::Other);
    } else {
        now.push(Says::Given);
    }
}

/// Whether these two are a field and something it is compared with.
fn is_open(one: Says, other: Says) -> bool {
    let is_known = |says| matches!(says, Says::Yes | Says::No);
    one == Says::Open && is_known(other) || other == Says::Open && is_known(one)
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
    errors: Option<Word>,
    policy: Option<Word>,
}

impl Names {
    pub(super) fn new(words: &Words) -> Self {
        let callbacks = CALLBACKS.iter().filter_map(|name| words.find(name));
        let settings = SETTINGS
            .iter()
            .filter_map(|(_, name, when)| Some((words.find(name)?, *name, *when)));
        Self {
            callbacks: callbacks.collect(),
            settings: settings.collect(),
            any: words.find(ANY),
            errors: words.find(ERRORS),
            policy: words.find(POLICY),
        }
    }

    fn is_empty(&self) -> bool {
        self.callbacks.is_empty()
            && self.settings.is_empty()
            && self.any.is_none()
            && self.errors.is_none()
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
    if names.is_empty() {
        return Some(found);
    }
    let source = &Source { code, words };
    let (from, to) = (body.code.0 as usize, body.code.1 as usize);
    let mut tell = |symbol, body: &Body, at: usize| {
        if let Some(is_certain) = body.accepts() {
            found.push(Found {
                symbol,
                checks: Checks::Off,
                is_certain,
                line: Some(code.line(at)),
            });
        }
    };
    if let [_, _, _, (errors, of)] = &body.takes[..] {
        let is_asked = of.path.last().is_some_and(|of| Some(*of) == names.errors);
        let is_policy = Some(body.name) == names.policy;
        if is_asked || is_policy {
            let check = Check::Argument(words.text(*errors));
            let read = match body.is_value {
                true => body::answer(check, source, (from, to), budget)?,
                false => body::read(check, source, (from, to), budget)?,
            };
            tell(if is_policy { POLICY } else { CALLBACK }, &read, from);
        }
    }
    // A field, whose type says what its value is.
    let is_kept = body.is_value && {
        let is_last = |of: &super::declare::Written, name: Word| of.path.last() == Some(&name);
        let is_callback = |name: &Word| is_last(&body.gives, *name);
        let mut takes = body.gives.arguments.iter();
        names.callbacks.iter().any(is_callback)
            || takes.any(|of| names.errors.is_some_and(|name| is_last(of, name)))
    };
    // Functions without a name that were seen.
    let mut last = from;
    for at in from..to {
        budget.spend(1)?;
        let all = match code.what(at) {
            _ if at == from && is_kept => function(code, at, to, budget)?.into_iter().collect(),
            What::Name(word) if names.callbacks.contains(&word) => functions(code, at, to, budget)?,
            // `Func<…, SslPolicyErrors, bool> check = …`
            What::Name(word) if Some(word) == names.errors && code.is(at + 3, b'>') => {
                functions(code, at + 3, to, budget)?
            }
            // `(object sender, …, SslPolicyErrors errors) => …`, or a function in
            // a method.
            What::Sign(b'(') if names.errors.is_some() => {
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
            tell(CALLBACK, &read, span.0);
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
            _ => return None,
        };
        at += 1;
        if is_end(at) {
            return Some(when.is(number));
        }
        if source.piece(at) != Piece::Sign(b'|') {
            return None;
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
}

/// The functions without a name that something by such a name gets.
fn functions(code: &Code, at: usize, to: usize, budget: &Budget) -> Option<Vec<Function>> {
    let mut found = Vec::new();
    // A variable with that type.
    let at = at + usize::from(matches!(code.what(at + 1), What::Name(_)));
    match code.what(at + 1) {
        What::Sign(b'=' | b':' | CHANGES) => {
            let mut start = at + 2;
            // `new RemoteCertificateValidationCallback(…)` comes by itself.
            // `(RemoteCertificateValidationCallback) delegate { … }`
            if code.is(start, b'(') {
                let after = code.close(start) + 1;
                if !code.is(after, ARROW) && !code.is_word(start, NEW) {
                    start = after;
                }
            }
            found.extend(function(code, start, to, budget)?);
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
        && matches!(code.what(close - 2), What::Name(of) if Some(of) == names.errors);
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
    }))
}
