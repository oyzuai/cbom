//! Where code in Swift hands a credential to the system. It is only passed over in
//! silence if it is made right there: any other one can be for any server.

use super::{
    super::super::{
        code::Kind,
        outline::{Outline, CONTROL},
    },
    names::Names,
};

/// Taking a server with a credential.
const TAKES: &str = "useCredential";
/// The type that says what to do with a server.
const ANSWER: &str = "AuthChallengeDisposition";
/// What takes no server that the system wouldn't.
const REFUSES: &[&str] = &[
    "cancelAuthenticationChallenge",
    "performDefaultHandling",
    "rejectProtectionSpace",
];
/// What a credential can be made of. One of trust is looked at where it is made.
const MADE_OF: &[&str] = &["identity", "trust", "user"];
/// How many names a credential goes through.
const MAX_NAMES: usize = 8;

/// What is known of a credential that is handed over.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(in crate::crypto::mobile) enum Handed {
    /// There is none, or it is looked at where it is made.
    Nothing,
    /// It is made here of a name or a key, if that is what the initializer does.
    Made,
    /// It can be any.
    Unknown,
}

/// A function that can hand one over.
pub(in crate::crypto::mobile) struct Hands<'a> {
    names: Names<'a>,
    /// What it is given to call with an answer.
    handlers: Vec<&'a str>,
    /// What it is given that says what to do.
    answers: Vec<&'a str>,
    /// It gives back what to do.
    gives: bool,
    within: (u32, u32),
}

/// `None` is always too much work here.
impl<'a> Hands<'a> {
    /// `func` is where that word is, and `within` where the code is.
    pub fn new(outline: &Outline<'a>, func: u32, within: (u32, u32)) -> Option<Self> {
        let mut open = func + 1;
        while open < within.0 && !outline.is(open, "(") {
            outline.budget.spend(1)?;
            open += 1;
        }
        let (mut handlers, mut answers, mut others) = (Vec::new(), Vec::new(), Vec::new());
        let mut is_asked = false;
        for (label, (from, to)) in outline.given(open) {
            outline.budget.spend(1 + to.saturating_sub(from) as usize)?;
            let name = match label {
                Some(label) => label,
                None => outline.word(from + 1),
            };
            let has = |word: &str| (from..to).any(|at| outline.is(at, word));
            is_asked |= has("URLAuthenticationChallenge") || outline.is(from, "didReceive");
            match (has(ANSWER), has("->")) {
                (true, true) => handlers.push(name),
                (true, false) => answers.push(name),
                _ => others.push(name),
            }
        }
        let result = outline.other(open)..within.0;
        outline.budget.spend(result.len())?;
        let has = |word: &str| result.clone().any(|at| outline.is(at, word));
        let is_other = has("Void") || has("Bool") || has("String");
        let gives = has(ANSWER) || is_asked && has("->") && has("async") && !is_other;
        // Its type can have another name.
        if is_asked {
            handlers.append(&mut others);
        }
        Some(Self {
            names: Names::new(outline, within)?,
            handlers,
            answers,
            gives,
            within,
        })
    }

    /// Whether what is called here takes an answer: what the function was given for that,
    /// also by another name.
    fn is_handler(&self, outline: &Outline, at: u32) -> Option<bool> {
        if matches!(outline.word(at.saturating_sub(1)), "." | "?.") {
            return Some(false);
        }
        let is_given = |at: u32| self.handlers.contains(&outline.word(at));
        let values = self.names.sources(outline, at)?;
        let is_other = |all: &Vec<(u32, u32)>| all.iter().any(|(from, _)| is_given(*from));
        Some(is_given(at) || values.as_ref().is_some_and(is_other))
    }

    /// Whether a name says what to do with a server.
    fn is_answer(&self, outline: &Outline, at: u32) -> Option<bool> {
        if self.answers.contains(&outline.word(at)) {
            return Some(true);
        }
        let is_asked = self.gives || !self.handlers.is_empty();
        for (from, to) in self.names.sources(outline, at)?.unwrap_or_default() {
            outline.budget.spend(to.saturating_sub(from) as usize)?;
            for at in from..to {
                let word = outline.word(at);
                if word == TAKES || word == ANSWER || is_asked && word == "rawValue" {
                    return Some(true);
                }
            }
        }
        Some(false)
    }

    /// What a function gives back as an answer: `(.useCredential, credential)`.
    fn given_back(&self, outline: &Outline, value: (u32, u32), depth: usize) -> Option<Handed> {
        let Some(depth) = depth.checked_sub(1) else {
            return Some(Handed::Unknown);
        };
        let mut all = Handed::Nothing;
        for (from, to) in choices(outline, value)? {
            all = all.max(if outline.is(from, "(") && outline.other(from) + 1 == to {
                answered(outline, from, true, Some(self))?
            } else {
                let values = self.names.sources(outline, from)?;
                let Some(values) = values.filter(|_| to == from + 1) else {
                    return Some(Handed::Unknown);
                };
                let mut one = Handed::Nothing;
                for value in values {
                    one = one.max(self.given_back(outline, value, depth)?);
                }
                one
            });
        }
        Some(all)
    }
}

/// All that an expression can be: `isKnown ? one : other`, `one ?? other`.
fn choices(outline: &Outline, value: (u32, u32)) -> Option<Vec<(u32, u32)>> {
    let mut all = Vec::new();
    let mut open = vec![value];
    while let Some((from, to)) = open.pop() {
        outline.budget.spend(4)?;
        let (mut at, mut question) = (from, None);
        let mut parts = None;
        while at < to && parts.is_none() {
            outline.budget.spend(1)?;
            match (outline.word(at), question) {
                ("?", None) if !outline.is_joined(at) => question = Some(at),
                (":", Some(question)) => parts = Some([(question + 1, at), (at + 1, to)]),
                ("??", None) => parts = Some([(from, at), (at + 1, to)]),
                _ => {}
            }
            at = outline.next(at);
        }
        match parts {
            Some(parts) => open.extend(parts),
            None => all.push((from, to)),
        }
    }
    Some(all)
}

/// What is handed over by the word that is here, if it does that.
pub(in crate::crypto::mobile) fn handed(
    outline: &Outline,
    at: u32,
    hands: Option<&Hands>,
) -> Option<Handed> {
    if outline.kind(at) != Some(Kind::Word) {
        return Some(Handed::Nothing);
    }
    let word = outline.word(at);
    let is_joined = |at: u32| matches!(outline.word(at), "?" | "!") && outline.is_joined(at);
    let open = if is_joined(at + 1) { at + 2 } else { at + 1 };
    match word {
        TAKES => return takes(outline, at, hands),
        ANSWER if is_made_answer(outline, at) => return takes(outline, at, hands),
        ANSWER => {
            // `typealias Answer = URLSession.AuthChallengeDisposition`
            let equals = if outline.is(at.saturating_sub(1), ".") {
                at.saturating_sub(3)
            } else {
                at.saturating_sub(1)
            };
            let is_renamed =
                outline.is(equals, "=") && outline.keyword(equals.saturating_sub(2)) == "typealias";
            return Some(match is_renamed {
                true => Handed::Unknown,
                false => Handed::Nothing,
            });
        }
        // `challenge.sender?.use(credential, for: challenge)`
        "use" if matches!(outline.word(at.saturating_sub(1)), "." | "?.") => {
            // `sender.use(_:for:)`
            if outline.is(at + 2, "_") && outline.is(at + 3, ":") && outline.is(at + 4, "for") {
                return Some(Handed::Unknown);
            }
            return match outline.given(at + 1)[..] {
                [(None, value), (Some("for"), _)] => is_made(outline, value, hands, MAX_NAMES),
                _ => Some(Handed::Nothing),
            };
        }
        "return" => {
            let Some(hands) = hands.filter(|hands| hands.gives) else {
                return Some(Handed::Nothing);
            };
            return hands.given_back(outline, (at + 1, outline.value_end(at + 1)?), MAX_NAMES);
        }
        _ => {}
    }
    let Some(hands) = hands else {
        return match outline.is(open, "(") && !is_type(outline, at, open) {
            true => answered(outline, open, false, None),
            false => Some(Handed::Nothing),
        };
    };
    // A function that is only what it gives back.
    if hands.gives && at == hands.within.0 && outline.value_end(at)? == hands.within.1 {
        return hands.given_back(outline, hands.within, MAX_NAMES);
    }
    // `(completionHandler)(answer, credential)`
    if hands.handlers.contains(&word) && outline.is(at + 1, ")") && outline.is(at + 2, "(") {
        return Some(match outline.is_joined(at + 2) {
            true => Handed::Unknown,
            false => Handed::Nothing,
        });
    }
    if !outline.is(open, "(") || is_type(outline, at, open) {
        return Some(Handed::Nothing);
    }
    let is_handler = hands.is_handler(outline, at)?;
    answered(outline, open, is_handler, Some(hands))
}

/// `URLSession.AuthChallengeDisposition(rawValue: 0)`, also with `init`, and `….self`, which
/// others can make one of.
fn is_made_answer(outline: &Outline, at: u32) -> bool {
    let is_member = outline.is(at + 1, ".") && matches!(outline.word(at + 2), "init" | "self");
    outline.is(at, ANSWER) && (is_member || outline.is(at + 1, "("))
}

/// `completionHandler(.useCredential, …)`, or where else that is written.
fn takes(outline: &Outline, at: u32, hands: Option<&Hands>) -> Option<Handed> {
    let mut start = at;
    // `URLSession.AuthChallengeDisposition.useCredential`
    while start > 0 && outline.is(start - 1, ".") {
        outline.budget.spend(1)?;
        start -= 1;
        if outline.kind(start.saturating_sub(1)) == Some(Kind::Word)
            && outline.is_joined(start)
            && !CONTROL.contains(&outline.keyword(start - 1))
        {
            start -= 1;
        }
    }
    let before = outline.keyword(start.saturating_sub(1));
    let end = outline.value_end(at)?;
    if matches!(before, "==" | "!=" | "case") {
        return Some(Handed::Nothing);
    }
    if outline.is(end, ",") {
        return is_made(outline, part(outline, end + 1)?, hands, MAX_NAMES);
    }
    // `disposition = .useCredential` counts where that name is used.
    if let Some(hands) = hands.filter(|_| before == "=") {
        let equals = start - 1;
        let mut name = equals.saturating_sub(1);
        // `let disposition: URLSession.AuthChallengeDisposition = …`
        for _ in 0..4 {
            if outline.is(name.saturating_sub(1), ":") {
                name = name.saturating_sub(2);
                break;
            }
            if !outline.is(name.saturating_sub(1), ".") {
                break;
            }
            name = name.saturating_sub(2);
        }
        let is_new = matches!(outline.keyword(name.saturating_sub(1)), "let" | "var");
        let is_member = matches!(outline.word(equals.saturating_sub(2)), "." | "?.") && !is_new;
        if !is_member && (is_new || hands.names.is_seen(name)) {
            return Some(Handed::Nothing);
        }
    }
    Some(Handed::Unknown)
}

/// Whether what a word is before is no call, but a type or what a function takes:
/// `@escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void`.
fn is_type(outline: &Outline, at: u32, open: u32) -> bool {
    let before = outline.keyword(at.saturating_sub(1));
    let after = outline.other(open) + 1;
    matches!(before, "@" | "func" | "enum" | "case")
        || outline.keyword(at) == "init" && !matches!(before, "." | "?.")
        || matches!(outline.word(after), "->" | "throws" | "async")
}

/// A part of what a call is given, without its name.
fn part(outline: &Outline, mut from: u32) -> Option<(u32, u32)> {
    if outline.kind(from) == Some(Kind::Word) && outline.is(from + 1, ":") {
        from += 2;
    }
    Some((from, outline.value_end(from)?))
}

/// What is between brackets that can have an answer and a credential: `(answer, credential)`.
/// One that is written there is looked at by itself.
fn answered(outline: &Outline, open: u32, is_asked: bool, hands: Option<&Hands>) -> Option<Handed> {
    let given = outline.given(open);
    let [(_, answer), (_, credential), ..] = given[..] else {
        return Some(Handed::Nothing);
    };
    outline
        .budget
        .spend(1 + answer.1.saturating_sub(answer.0) as usize)?;
    if (answer.0..answer.1).any(|at| outline.is(at, TAKES) || is_made_answer(outline, at)) {
        return Some(Handed::Nothing);
    }
    let last = answer.1.saturating_sub(1);
    let is_plain =
        (answer.0..last).all(|at| matches!(outline.word(at), "." | "URLSession" | ANSWER));
    if is_plain && last > answer.0 && REFUSES.contains(&outline.word(last)) {
        return Some(Handed::Nothing);
    }
    // `.init(rawValue: 0)!`
    let is_raw = outline.is(answer.0, ".")
        && outline.is(answer.0 + 1, "init")
        && outline.is(answer.0 + 3, "rawValue");
    let is_name = match hands {
        Some(hands) if answer.1 == answer.0 + 1 => hands.is_answer(outline, answer.0)?,
        _ => false,
    };
    if !(is_asked || is_raw || is_name) {
        return Some(Handed::Nothing);
    }
    is_made(outline, credential, hands, MAX_NAMES)
}

/// Whether a credential is made where it is handed over.
fn is_made(
    outline: &Outline,
    (mut from, mut to): (u32, u32),
    hands: Option<&Hands>,
    depth: usize,
) -> Option<Handed> {
    outline.budget.spend(4)?;
    let Some(depth) = depth.checked_sub(1) else {
        return Some(Handed::Unknown);
    };
    while from < to && outline.is(from, "(") && outline.other(from) + 1 == to {
        outline.budget.spend(1)?;
        (from, to) = (from + 1, to - 1);
    }
    if from + 1 == to && outline.is(from, "nil") {
        return Some(Handed::Nothing);
    }
    let parts = choices(outline, (from, to))?;
    if parts.len() > 1 {
        let mut all = Handed::Nothing;
        for part in parts {
            all = all.max(is_made(outline, part, hands, depth)?);
        }
        return Some(all);
    }
    let open = match outline.word(from) {
        "URLCredential" if outline.is(from + 1, ".") && outline.is(from + 2, "init") => from + 3,
        "URLCredential" => from + 1,
        "." if outline.is(from + 1, "init") => from + 2,
        _ => to,
    };
    if outline.is(open, "(") && outline.other(open) + 1 == to && outline.is(open + 2, ":") {
        return Some(match outline.word(open + 1) {
            "trust" => Handed::Nothing,
            word if MADE_OF.contains(&word) => Handed::Made,
            _ => Handed::Unknown,
        });
    }
    // `Named(trust: trust)` is looked at by itself, if that is known to be one.
    if outline.is(from + 1, "(")
        && outline.is(from + 2, "trust")
        && outline.other(from + 1) + 1 == to
    {
        let is_known = super::super::is_credential(outline, from)?.is_some();
        return Some(if is_known {
            Handed::Nothing
        } else {
            Handed::Unknown
        });
    }
    while to > from + 1 && outline.is(to - 1, "!") {
        outline.budget.spend(1)?;
        to -= 1;
    }
    let (Some(hands), true) = (hands, to == from + 1) else {
        return Some(Handed::Unknown);
    };
    let Some(values) = hands.names.sources(outline, from)? else {
        return Some(Handed::Unknown);
    };
    let mut all = Handed::Nothing;
    for value in values {
        if all < Handed::Unknown {
            all = all.max(is_made(outline, value, Some(hands), depth)?);
        }
    }
    Some(all)
}
