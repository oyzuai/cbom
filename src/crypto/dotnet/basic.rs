//! Visual Basic statements and declarations, lowered to the .NET source reader's tokens.

use super::{
    api::API,
    declare::{Using, Written},
    libraries,
    tokens::*,
};
use crate::{Budget, SPENT};
use std::{collections::BTreeMap, sync::LazyLock};

const BROKEN: &str = "is not whole, so it could not be read as Visual Basic";
const BLOCK: &str = "has a Visual Basic block that is not read";
const OTHER: &str = "has a Visual Basic expression or declaration that is not read";
const INTEGER_RANGE: &str = "has a Visual Basic integer outside the range that is read";
pub(super) const CONDITIONAL: &str =
    "has Visual Basic code under conditional compilation that is not read";
pub(super) const PROJECT: &str = "has Visual Basic project settings or imports that are not read";
pub(super) const GENERIC_PARAMETER: &str = "<Visual Basic type parameter>";
const MAX_PARTS: usize = 1 << 18;
const MAX_DEPTH: usize = 96;
pub(super) const MAX_VARIANTS: usize = 16;

type Result<T> = std::result::Result<T, &'static str>;

/// Spelling alone never proves ownership. Use the spelling of the platform
/// metadata where it exists, then let the normal name resolver bind the name.
static PLATFORM: LazyLock<BTreeMap<String, &'static str>> = LazyLock::new(|| {
    let mut all = BTreeMap::new();
    let mut add = |word: &'static str| {
        all.entry(word.to_lowercase())
            .and_modify(|old: &mut &'static str| *old = (*old).min(word))
            .or_insert(word);
    };
    for of in &API.types {
        for part in of.path.split('.') {
            add(part);
        }
        for member in of.members.keys().chain(of.constants.keys()) {
            add(member
                .strip_prefix("get_")
                .or_else(|| member.strip_prefix("set_"))
                .unwrap_or(member));
        }
    }
    for path in libraries::spaces() {
        for part in path.split('.') {
            add(part);
        }
    }
    for word in [
        "System",
        "Diagnostics",
        "Process",
        "ProcessStartInfo",
        "Start",
        "ArgumentList",
        "FileName",
        "Arguments",
        "Dispose",
        "ToString",
        "GetType",
        "GetHashCode",
        "Equals",
        "ReferenceEquals",
        "Microsoft",
        "VisualBasic",
        "Interaction",
        "Shell",
        "CreateObject",
    ] {
        add(word);
    }
    all
});

#[derive(Default)]
pub(super) struct Names {
    local: BTreeMap<String, Word>,
    pub kept: usize,
}

impl Names {
    pub fn is_pristine(&self) -> bool {
        self.local.is_empty()
    }

    pub fn word(&mut self, words: &mut Words, text: &str) -> Word {
        let text = super::short(text);
        let folded = text.to_lowercase();
        if let Some(&word) = self.local.get(&folded) {
            return word;
        }
        let spelling = PLATFORM.get(&folded).copied().unwrap_or(&text);
        let mut word = words.number(spelling);
        if !is_free(word) {
            word = words.number(&format!("@{spelling}"));
        }
        if !PLATFORM.contains_key(&folded) {
            self.kept += folded.len() + 64;
            self.local.insert(folded, word);
        }
        word
    }
}

/// Any of these can start and end a text, whatever the other end is.
pub(in crate::crypto) const QUOTES: [char; 4] = ['"', '\u{201c}', '\u{201d}', '\u{ff02}'];
pub(in crate::crypto) const APOSTROPHES: [char; 4] = ['\'', '\u{2018}', '\u{2019}', '\u{ff07}'];

pub(in crate::crypto) fn quoted(text: &str) -> Option<(&str, &str)> {
    let body = &text[text.chars().next()?.len_utf8()..];
    let mut at = 0;
    loop {
        at += body[at..].find(QUOTES)?;
        let after = &body[at + body[at..].chars().next()?.len_utf8()..];
        if let Some(quote) = after.chars().next().filter(|quote| QUOTES.contains(quote)) {
            at = body.len() - after.len() + quote.len_utf8();
        } else {
            return Some((&body[..at], after));
        }
    }
}

fn name(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

fn identifier(text: &str) -> Option<&str> {
    let inside = text
        .strip_prefix('[')
        .and_then(|text| text.strip_suffix(']'))
        .unwrap_or(text);
    (inside.starts_with(|c: char| c.is_alphabetic() || c == '_') && inside.chars().all(name))
        .then_some(inside)
}

pub(super) fn path(
    text: &str,
    words: &mut Words,
    names: &mut Names,
    budget: &Budget,
) -> Result<Vec<Word>> {
    let mut out = Vec::new();
    for part in text.split('.') {
        budget.spend(part.len() + 16).ok_or(SPENT)?;
        let part = identifier(part.trim()).ok_or(OTHER)?;
        if out.is_empty() && part.eq_ignore_ascii_case("global") {
            continue;
        }
        out.push(names.word(words, part));
    }
    if out.is_empty() || out.len() > MAX_DEPTH {
        return Err(OTHER);
    }
    Ok(out)
}

pub(super) fn import(
    text: &str,
    words: &mut Words,
    names: &mut Names,
    budget: &Budget,
) -> Result<Option<Using>> {
    let text = text.trim();
    if text
        .get(..6)
        .is_some_and(|start| start.eq_ignore_ascii_case("<xmlns"))
        && text.ends_with('>')
    {
        return Ok(None);
    }
    let (alias, target) = text
        .split_once('=')
        .map_or((None, text), |(alias, target)| {
            (Some(alias.trim()), target.trim())
        });
    let written = Written {
        path: path(target, words, names, budget)?,
        ..Written::default()
    };
    Ok(Some(match alias {
        Some(alias) => Using::Alias(names.word(words, identifier(alias).ok_or(OTHER)?), written),
        None => Using::Basic(written),
    }))
}

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Word,
    Escaped,
    Text,
    Xml,
    Number,
    Sign,
    Break,
    LambdaBreak(&'static str),
    Broken,
}

#[derive(Clone, Copy)]
pub(super) struct Part<'a> {
    text: &'a str,
    kind: Kind,
    line: u32,
}

impl Part<'_> {
    fn is(self, word: &str) -> bool {
        self.kind != Kind::Escaped && self.text.eq_ignore_ascii_case(word)
    }

    fn named(self) -> bool {
        matches!(self.kind, Kind::Word | Kind::Escaped)
    }

    fn is_break(self) -> bool {
        matches!(self.kind, Kind::Break | Kind::LambdaBreak(_))
    }
}

fn lex<'a>(mut text: &'a str, mut line: u32, budget: &Budget) -> Result<(Vec<Part<'a>>, bool)> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut continued = None;
    while !text.is_empty() {
        if out.len() == MAX_PARTS {
            return Err(SPENT);
        }
        let first = text.chars().next().ok_or(BROKEN)?;
        let nd = |c: char| !name(c);
        let word_end = || text.find(nd).unwrap_or(text.len());
        let previous = out
            .last()
            .copied()
            .filter(|part: &Part<'_>| part.kind != Kind::Break)
            .or(continued);
        if starts_xml(text) && previous.is_some_and(|part| part.is("(") || part.is(",")) {
            budget.spend(out.len() - start).ok_or(SPENT)?;
        }
        let (kind, len) = match first {
            '\n' => (Kind::Break, 1),
            c if c.is_whitespace() => {
                text = &text[c.len_utf8()..];
                continue;
            }
            apostrophe if APOSTROPHES.contains(&apostrophe) => {
                text = &text[text.find('\n').unwrap_or(text.len())..];
                continue;
            }
            '<' if starts_xml(text)
                && previous.is_some_and(|part| {
                    part.is("=")
                        || part.is("return")
                        || (part.is("(") || part.is(","))
                            && !member_head(&out[start..])
                            && !out.get(start).is_some_and(|head| head.is("<"))
                }) =>
            {
                let Some(len) = xml_literal(text, budget)? else {
                    return Ok((out, true));
                };
                (Kind::Xml, len)
            }
            quote if QUOTES.contains(&quote) => {
                let Some((_, after)) = quoted(text) else {
                    return Ok((out, true));
                };
                (Kind::Text, text.len() - after.len())
            }
            '[' => {
                let end = text.find([']', '\n']).unwrap_or(text.len());
                let len = end + usize::from(text.as_bytes().get(end) == Some(&b']'));
                let kind = if identifier(&text[..len]).is_some() {
                    Kind::Escaped
                } else {
                    Kind::Broken
                };
                (kind, len)
            }
            c if c.is_ascii_digit()
                || c == '.' && text.as_bytes().get(1).is_some_and(u8::is_ascii_digit)
                || c == '&'
                    && radix(text) != 10
                    && text
                        .as_bytes()
                        .get(2)
                        .is_some_and(|c| c.is_ascii_hexdigit() || *c == b'_') =>
            {
                (Kind::Number, numeric_end(text))
            }
            c if name(c) => {
                let end = word_end();
                if text[..end].eq_ignore_ascii_case("rem")
                    && (text[end..].is_empty() || text[end..].starts_with(char::is_whitespace))
                    && !out.last().is_some_and(|part: &Part<'_>| part.is("."))
                {
                    text = &text[text.find('\n').unwrap_or(text.len())..];
                    continue;
                }
                (Kind::Word, end)
            }
            _ => {
                let len = ["?.", ":=", "<>", "<=", ">=", "&=", "+=", "-=", "<<", ">>"]
                    .iter()
                    .find(|sign| text.starts_with(**sign))
                    .map_or(first.len_utf8(), |sign| sign.len());
                (Kind::Sign, len)
            }
        };
        budget.spend(len + 8).ok_or(SPENT)?;
        out.push(Part {
            text: &text[..len],
            kind,
            line,
        });
        text = &text[len..];
        if kind == Kind::Break {
            let before = &out[..out.len() - 1];
            if before.last().is_some_and(|part| part.is("_")) {
                continued = before.iter().rev().nth(1).copied();
            } else {
                continued = None;
                start = out.len();
            }
        }
        line += out.last().map_or(0, |part| {
            part.text.bytes().filter(|&byte| byte == b'\n').count() as u32
        });
    }
    Ok((out, false))
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
struct Guard {
    yes: u64,
    no: u64,
}

impl Guard {
    fn possible(self) -> bool {
        self.yes & self.no == 0
    }

    fn matches(self, choices: u64) -> bool {
        choices & self.yes == self.yes && choices & self.no == 0
    }

    fn and(self, other: Self) -> Self {
        Self {
            yes: self.yes | other.yes,
            no: self.no | other.no,
        }
    }
}

struct Branch {
    outside: Guard,
    remaining: Option<Guard>,
}

#[derive(Clone, Copy, Default)]
pub(super) struct Configuration {
    pub symbols: u8,
    pub values: u8,
    pub open: bool,
}

impl Configuration {
    pub fn agrees(self, other: Self) -> bool {
        (self.values ^ other.values) & (self.symbols & other.symbols) == 0
            && !(self.open && (other.open || other.symbols != 0) || other.open && self.symbols != 0)
    }
}

pub(super) struct Variants<'a> {
    parts: Vec<Part<'a>>,
    lines: Vec<(std::ops::Range<usize>, Guard)>,
    choices: Vec<u64>,
    project_bits: [u64; 2],
    project_open: bool,
    pub opaque: bool,
    pub incomplete: bool,
    pub uncertain: bool,
    pub open_line: Option<u32>,
}

impl<'a> Variants<'a> {
    pub fn len(&self) -> usize {
        self.choices.len().max(1)
    }

    pub fn configuration(&self, index: usize) -> Configuration {
        let choice = self.choices.get(index).copied().unwrap_or(0);
        let mut configuration = Configuration {
            open: self.project_open,
            ..Configuration::default()
        };
        for (symbol, bit) in self.project_bits.into_iter().enumerate() {
            if bit != 0 {
                configuration.symbols |= 1 << symbol;
            }
            if bit & choice != 0 {
                configuration.values |= 1 << symbol;
            }
        }
        configuration
    }

    pub fn select<'b>(
        &'b self,
        index: usize,
        selected: &'b mut Vec<Part<'a>>,
        budget: &Budget,
    ) -> Result<&'b [Part<'a>]> {
        selected.clear();
        let Some(&choices) = self.choices.get(index) else {
            return Ok(&self.parts);
        };
        budget.spend(self.lines.len()).ok_or(SPENT)?;
        for (range, guard) in &self.lines {
            if guard.matches(choices) {
                let parts = &self.parts[range.clone()];
                budget.spend(std::mem::size_of_val(parts)).ok_or(SPENT)?;
                selected.extend_from_slice(parts);
            }
        }
        Ok(selected)
    }
}

/// Keep a predicate's value consistent throughout the file. First pack the
/// reachable arms into representative assignments, then try other combinations.
pub(super) fn variants<'a>(text: &'a str, budget: &Budget) -> Result<Variants<'a>> {
    let (parts, opaque) = lex(text.trim_start_matches('\u{feff}'), 1, budget)?;
    let mut result = Variants {
        parts,
        lines: Vec::new(),
        choices: Vec::new(),
        project_bits: [0; 2],
        project_open: false,
        opaque,
        incomplete: false,
        uncertain: false,
        open_line: None,
    };
    let mut predicates = BTreeMap::new();
    let mut blocks = Vec::<Branch>::new();
    let mut arms = Vec::new();
    let mut current = Guard::default();
    let mut start = 0;
    let mut constants = BTreeMap::new();
    for line in result
        .parts
        .split_inclusive(|part| part.kind == Kind::Break)
    {
        budget.spend(line.len() + 1).ok_or(SPENT)?;
        let head = without_break(line);
        let end = start + line.len();
        let is_if = directive(head, "if");
        let is_else_if = directive(head, "elseif");
        if is_if || is_else_if {
            let Some(condition) = head
                .get(2..head.len().saturating_sub(1))
                .filter(|condition| {
                    !condition.is_empty() && head.last().is_some_and(|p| p.is("then"))
                })
            else {
                result.incomplete = true;
                return Ok(result);
            };
            if is_if {
                if blocks.len() == MAX_DEPTH {
                    return Err(SPENT);
                }
                blocks.push(Branch {
                    outside: current,
                    remaining: Some(current),
                });
            }
            let Some(remaining) = blocks
                .last_mut()
                .and_then(|branch| branch.remaining.as_mut())
            else {
                result.incomplete = true;
                return Ok(result);
            };
            let (condition, negated) = condition_parts(condition, budget)?;
            let closed = Guard { yes: 1, no: 1 };
            let known = condition_value(condition, &constants, negated);
            let (yes, no) = if let Some(known) = known {
                if known.is_true() {
                    (Guard::default(), closed)
                } else {
                    (closed, Guard::default())
                }
            } else {
                let sdk = !negated && sdk_condition(condition, &constants);
                if !sdk {
                    result.open_line.get_or_insert(head[1].line);
                }
                let (yes, no) =
                    predicate(condition, negated, &mut predicates, &mut result.uncertain)
                        .unwrap_or_else(|| {
                            result.incomplete = true;
                            (closed, closed)
                        });
                if remaining.possible() {
                    match condition {
                        [name] if sdk && yes.possible() => {
                            result.project_bits[usize::from(name.is("trace"))] = yes.yes;
                        }
                        _ => result.project_open = true,
                    }
                }
                (yes, no)
            };
            current = remaining.and(yes);
            *remaining = remaining.and(no);
            arms.push(current);
        } else if directive(head, "else") {
            let Some(otherwise) = blocks
                .last_mut()
                .and_then(|branch| branch.remaining.take())
                .filter(|_| head.len() == 2)
            else {
                result.incomplete = true;
                return Ok(result);
            };
            current = otherwise;
            arms.push(current);
        } else if end_if(head) {
            let Some(branch) = blocks.pop().filter(|_| head.len() == 3) else {
                result.incomplete = true;
                return Ok(result);
            };
            arms.extend(branch.remaining);
            current = branch.outside;
        } else {
            if directive(head, "const") && current.possible() {
                if let [_, _, name, equal, value @ ..] = head {
                    if name.named() && equal.is("=") {
                        let (value, negated) = condition_parts(value, budget)?;
                        let known = (current == Guard::default())
                            .then(|| condition_value(value, &constants, negated))
                            .flatten();
                        constants.insert(conditional_name(*name), known);
                    }
                }
            }
            result.lines.push((start..end, current));
        }
        start = end;
    }
    if !blocks.is_empty() {
        result.incomplete = true;
        return Ok(result);
    }
    if arms.is_empty() {
        return Ok(result);
    }
    result.uncertain &= predicates.len() > 1;
    let mut groups = Vec::<Guard>::new();
    for arm in arms.into_iter().filter(|arm| arm.possible()) {
        budget.spend(groups.len() + 1).ok_or(SPENT)?;
        if let Some(group) = groups.iter_mut().find(|group| group.and(arm).possible()) {
            *group = group.and(arm);
        } else if groups.len() < MAX_VARIANTS {
            groups.push(arm);
        } else {
            result.incomplete = true;
        }
    }
    result
        .choices
        .extend(groups.into_iter().map(|group| group.yes));
    result.choices.sort_unstable();
    result.choices.dedup();
    for choice in 0.. {
        if predicates.len() < 64 && choice == 1 << predicates.len() {
            break;
        }
        if result.choices.contains(&choice) {
            continue;
        }
        if result.choices.len() == MAX_VARIANTS {
            result.incomplete = true;
            break;
        }
        result.choices.push(choice);
    }
    Ok(result)
}

fn condition_parts<'a, 'p>(
    mut parts: &'a [Part<'p>],
    budget: &Budget,
) -> Result<(&'a [Part<'p>], bool)> {
    let mut negated = false;
    while parts.len() > 1 {
        if parts[0].is("not") {
            negated = !negated;
            parts = &parts[1..];
        } else if parts[0].is("(") {
            budget.spend(parts.len()).ok_or(SPENT)?;
            if end_group(parts, 0) != Some(parts.len() - 1) {
                break;
            }
            parts = &parts[1..parts.len() - 1];
        } else {
            break;
        }
    }
    Ok((parts, negated))
}

#[derive(Clone, Copy)]
enum ConditionValue {
    Boolean(bool),
    Integer(i64),
    Unsigned(i64),
}

impl ConditionValue {
    fn is_true(self) -> bool {
        match self {
            Self::Boolean(value) => value,
            Self::Integer(value) | Self::Unsigned(value) => value != 0,
        }
    }
}

fn condition_value(
    parts: &[Part<'_>],
    constants: &BTreeMap<String, Option<ConditionValue>>,
    negated: bool,
) -> Option<ConditionValue> {
    let [part] = parts else { return None };
    let value = if part.is("true") || part.is("false") {
        ConditionValue::Boolean(part.is("true"))
    } else if part.kind == Kind::Number {
        let What::Number(value) = number(part.text).ok()? else {
            return None;
        };
        let end = numeric_core(part.text, radix(part.text));
        let suffix = &part.text[end..];
        if ["us", "ui", "ul"]
            .iter()
            .any(|kind| suffix.eq_ignore_ascii_case(kind))
        {
            ConditionValue::Unsigned(value)
        } else {
            ConditionValue::Integer(value)
        }
    } else {
        constants.get(&conditional_name(*part)).copied().flatten()?
    };
    if !negated {
        return Some(value);
    }
    match value {
        ConditionValue::Boolean(value) => Some(ConditionValue::Boolean(!value)),
        ConditionValue::Integer(value) => Some(ConditionValue::Integer(!value)),
        ConditionValue::Unsigned(_) => None,
    }
}

fn conditional_name(part: Part<'_>) -> String {
    identifier(part.text).unwrap_or(part.text).to_lowercase()
}

fn sdk_condition(parts: &[Part<'_>], constants: &BTreeMap<String, Option<ConditionValue>>) -> bool {
    match parts {
        [name] if name.is("debug") || name.is("trace") => {
            !constants.contains_key(&conditional_name(*name))
        }
        [name, ..] if project_type_test(parts).is_some() => {
            !constants.contains_key(&conditional_name(*name))
        }
        _ => false,
    }
}

fn project_type_test(parts: &[Part<'_>]) -> Option<bool> {
    let [name, sign, value] = parts else {
        return None;
    };
    if name.is("_mytype") && value.kind == Kind::Text {
        return match sign.text {
            "=" => Some(false),
            "<>" => Some(true),
            _ => None,
        };
    }
    None
}

fn predicate(
    parts: &[Part<'_>],
    negated: bool,
    predicates: &mut BTreeMap<(bool, Vec<String>), u64>,
    uncertain: &mut bool,
) -> Option<(Guard, Guard)> {
    *uncertain |= parts.len() != 1 || !parts[0].named();
    let project_type = project_type_test(parts);
    let key = parts
        .iter()
        .enumerate()
        .map(|(at, part)| {
            if at == 1 && project_type.is_some() {
                "=".to_owned()
            } else if part.named() {
                conditional_name(*part)
            } else {
                part.text.to_owned()
            }
        })
        .collect::<Vec<_>>();
    let key = (negated && project_type.is_none(), key);
    let next = 1_u64.checked_shl(predicates.len() as u32);
    let bit = match predicates.get(&key) {
        Some(&bit) => bit,
        None => {
            let bit = next?;
            predicates.insert(key, bit);
            bit
        }
    };
    let yes = Guard { yes: bit, no: 0 };
    let no = Guard { yes: 0, no: bit };
    Some(
        if project_type.is_some_and(|different| different != negated) {
            (no, yes)
        } else {
            (yes, no)
        },
    )
}

fn without_break<'a, 'p>(line: &'a [Part<'p>]) -> &'a [Part<'p>] {
    if line.last().is_some_and(|part| part.is_break()) {
        &line[..line.len() - 1]
    } else {
        line
    }
}

fn directive(line: &[Part<'_>], name: &str) -> bool {
    line.first().is_some_and(|part| part.is("#")) && line.get(1).is_some_and(|part| part.is(name))
}

fn end_if(line: &[Part<'_>]) -> bool {
    directive(line, "end") && line.get(2).is_some_and(|part| part.is("if"))
}

pub(in crate::crypto) fn starts_xml(text: &str) -> bool {
    text.strip_prefix('<').is_some_and(|after| {
        after.starts_with(|c: char| c == '_' || c.is_alphabetic())
            || after.starts_with("<%=")
            || after
                .strip_prefix("?xml")
                .is_some_and(|tail| tail.starts_with(char::is_whitespace))
    })
}

pub(in crate::crypto) fn xml_literal(text: &str, budget: &Budget) -> Result<Option<usize>> {
    use crate::crypto::settings::xml::{Event, Xml};
    let mut xml = Xml::basic(text);
    let mut open = 0_usize;
    let mut previous = text.len();
    while let Some(event) = xml.next() {
        let remaining = xml.remaining();
        budget.spend(previous - remaining + 8).ok_or(SPENT)?;
        previous = remaining;
        match event {
            Ok(Event::Open { .. }) => open += 1,
            Ok(Event::Text(..)) => {}
            Ok(Event::Close) => {
                open = open.checked_sub(1).ok_or(BROKEN)?;
                if open == 0 {
                    return Ok(Some(text.len() - remaining));
                }
            }
            Err(()) => return Ok(None),
        }
        if open > MAX_DEPTH {
            return Err(SPENT);
        }
    }
    Ok(None)
}

fn radix(text: &str) -> u32 {
    match text.as_bytes() {
        [b'&', b'h' | b'H', ..] => 16,
        [b'&', b'o' | b'O', ..] => 8,
        [b'&', b'b' | b'B', ..] => 2,
        _ => 10,
    }
}

fn numeric_core(text: &str, radix: u32) -> usize {
    let bytes = text.as_bytes();
    let span = |start: usize| {
        start
            + bytes[start..]
                .iter()
                .take_while(|&&byte| byte == b'_' || char::from(byte).is_digit(radix))
                .count()
    };
    let mut end = span(if radix == 10 { 0 } else { 2 });
    if radix == 10 {
        if bytes.get(end) == Some(&b'.') && bytes.get(end + 1).is_some_and(u8::is_ascii_digit) {
            end = span(end + 1);
        }
        if matches!(bytes.get(end), Some(b'e' | b'E')) {
            let signed = matches!(bytes.get(end + 1), Some(b'+' | b'-'));
            let start = end + 1 + usize::from(signed);
            if bytes.get(start).is_some_and(u8::is_ascii_digit) {
                end = span(start);
            }
        }
    }
    end
}

fn numeric_end(text: &str) -> usize {
    let radix = radix(text);
    let end = numeric_core(text, radix);
    let tail = &text[end..];
    let suffix = match tail.as_bytes() {
        [b'%', ..] => 1,
        [b'&', ..] if !tail.starts_with("&=") => 1,
        [b'!' | b'#' | b'@', ..] if radix == 10 => 1,
        _ => tail
            .chars()
            .take_while(|&c| name(c))
            .map(char::len_utf8)
            .sum(),
    };
    end + suffix
}

fn number(text: &str) -> Result<What> {
    let radix = radix(text);
    let end = numeric_core(text, radix);
    let suffix = text[end..].to_ascii_lowercase();
    let digits = &text[if radix == 10 { 0 } else { 2 }..end];
    let floating = radix == 10
        && (matches!(suffix.as_str(), "!" | "#" | "@" | "f" | "r" | "d")
            || digits.contains(['.', 'e', 'E']));
    if floating {
        if !matches!(suffix.as_str(), "" | "!" | "#" | "@" | "f" | "r" | "d") {
            return Err(OTHER);
        }
    } else if !matches!(
        suffix.as_str(),
        "" | "%" | "&" | "s" | "i" | "l" | "us" | "ui" | "ul"
    ) {
        return Err(OTHER);
    }
    if digits.len() > 96 {
        return if floating {
            Ok(What::Literal)
        } else {
            Err(INTEGER_RANGE)
        };
    }
    let digits = digits.replace('_', "");
    if floating {
        return digits
            .parse::<f64>()
            .map(|_| What::Literal)
            .map_err(|_| OTHER);
    }
    let value = u64::from_str_radix(&digits, radix).map_err(|error| {
        if *error.kind() == std::num::IntErrorKind::PosOverflow {
            INTEGER_RANGE
        } else {
            OTHER
        }
    })?;
    if radix != 10 {
        let signed = match suffix.as_str() {
            "s" => u16::try_from(value)
                .ok()
                .map(|value| i64::from(value.cast_signed())),
            "i" | "%" => u32::try_from(value)
                .ok()
                .map(|value| i64::from(value.cast_signed())),
            "l" | "&" => Some(value.cast_signed()),
            "" => Some(u32::try_from(value).map_or_else(
                |_| value.cast_signed(),
                |value| i64::from(value.cast_signed()),
            )),
            _ => i64::try_from(value).ok(),
        };
        return signed.map(What::Number).ok_or(INTEGER_RANGE);
    }
    i64::try_from(value)
        .map(What::Number)
        .map_err(|_| INTEGER_RANGE)
}

#[derive(Clone, Copy)]
enum Block {
    Space,
    Type(Word, &'static str, bool),
    Enum,
    Property(usize, &'static str),
    Method(usize, &'static str),
    Lambda(&'static str),
    Using,
    With(Word),
    Flow(&'static str),
}

pub(super) struct Lower<'a> {
    pub out: Vec<Token>,
    pub imports: Vec<Using>,
    pub gap: Option<&'static str>,
    pub words: &'a mut Words,
    pub names: &'a mut Names,
    budget: &'a Budget,
    depth: usize,
    blocks: Vec<Block>,
    generics: Vec<(usize, Word)>,
    rendering: bool,
    recovering: bool,
    recovered: bool,
    complete: usize,
    pending_property: Option<(usize, &'static str)>,
}

impl<'a> Lower<'a> {
    pub fn new(words: &'a mut Words, names: &'a mut Names, budget: &'a Budget) -> Self {
        Self {
            out: Vec::new(),
            imports: Vec::new(),
            gap: None,
            words,
            names,
            budget,
            depth: 0,
            blocks: Vec::new(),
            generics: Vec::new(),
            rendering: false,
            recovering: false,
            recovered: false,
            complete: 0,
            pending_property: None,
        }
    }

    pub fn push(&mut self, what: What, line: u32) {
        self.out.push(Token::new(what, line));
    }

    fn nested<T>(&mut self, read: impl FnOnce(&mut Self) -> Result<T>) -> Result<T> {
        if self.depth == MAX_DEPTH {
            return Err(SPENT);
        }
        self.depth += 1;
        let result = read(self);
        self.depth -= 1;
        result
    }

    fn sign(&mut self, sign: u8, line: u32) {
        self.push(What::Sign(sign), line);
    }

    fn word(&mut self, word: Word, line: u32) {
        self.push(What::Name(word), line);
    }

    fn intern(&mut self, part: Part<'_>) -> Word {
        let text = part.text;
        if part.kind == Kind::Escaped {
            return self.names.word(self.words, &text[1..text.len() - 1]);
        }
        self.names.word(self.words, text)
    }

    fn open(&mut self, what: Block, line: u32) -> Result<()> {
        if self.blocks.len() == MAX_DEPTH {
            return Err(SPENT);
        }
        self.blocks.push(what);
        self.sign(b'{', line);
        Ok(())
    }

    fn close(&mut self, keyword: &str, line: u32) -> Result<()> {
        if keyword == "select" && matches!(self.blocks.last(), Some(Block::Flow("case"))) {
            self.blocks.pop();
            self.sign(b'}', line);
        }
        let fits = match *self.blocks.last().ok_or(BROKEN)? {
            Block::Space => keyword == "namespace",
            Block::Type(_, end, _) => keyword == end,
            Block::Enum => keyword == "enum",
            Block::Property(_, end) | Block::Method(_, end) => keyword == end,
            Block::Lambda(end) => keyword == end,
            Block::Using => keyword == "using",
            Block::With(_) => keyword == "with",
            Block::Flow(flow) => keyword == flow,
        };
        if !fits {
            return Err(BROKEN);
        }
        let closed = self.blocks.pop();
        self.end_generics();
        if matches!(closed, Some(Block::Method(..))) {
            self.complete += 1;
        }
        self.sign(b'}', line);
        if matches!(closed, Some(Block::Lambda(_))) {
            self.sign(b';', line);
        }
        Ok(())
    }

    fn has_method(&self) -> bool {
        self.blocks
            .iter()
            .any(|block| matches!(block, Block::Method(..)))
    }

    fn recover(&mut self) {
        if let Some((index, start)) =
            self.blocks
                .iter()
                .enumerate()
                .find_map(|(index, block)| match block {
                    Block::Property(start, _) | Block::Method(start, _) => Some((index, *start)),
                    _ => None,
                })
        {
            self.out.truncate(start);
            self.blocks.truncate(index);
        }
        self.end_generics();
        self.pending_property = None;
        self.gap.get_or_insert(BLOCK);
        self.recovering = true;
        self.recovered = true;
    }

    fn read_statement(
        &mut self,
        parts: &[Part<'_>],
        expression: bool,
        can_recover: bool,
    ) -> Result<()> {
        let start = self.out.len();
        match self.statement(parts, expression) {
            Err(BROKEN) if can_recover => {
                self.out.truncate(start);
                self.recover();
                Ok(())
            }
            result => result,
        }
    }

    pub fn fragment(&mut self, text: &str, line: u32, expression: bool) -> Result<()> {
        let (parts, opaque_end) = lex(text.trim_start_matches('\u{feff}'), line, self.budget)?;
        self.parts(&parts, opaque_end, expression)
    }

    pub fn parts(&mut self, parts: &[Part<'_>], opaque_end: bool, expression: bool) -> Result<()> {
        let mut statement = Vec::new();
        let mut groups = Vec::new();
        let mut lambdas = Vec::<&str>::new();
        let mut lambda_at: Option<usize> = None;
        let mut single_if = false;
        let mut conditional = 0_u32;
        let can_recover =
            !self.rendering && !expression && !matches!(self.blocks.last(), Some(Block::Lambda(_)));
        'lines: for line in parts.split(|part| part.is_break()) {
            self.budget.spend(line.len() + 1).ok_or(SPENT)?;
            if line.first().is_some_and(|part| part.is("#")) {
                let mut words = line.iter().skip(1);
                match words
                    .next()
                    .map(|part| part.text.to_ascii_lowercase())
                    .as_deref()
                {
                    Some("if") => {
                        if conditional as usize == MAX_DEPTH {
                            return Err(SPENT);
                        }
                        conditional += 1;
                        self.gap.get_or_insert(CONDITIONAL);
                    }
                    Some("end") if words.next().is_some_and(|part| part.is("if")) => {
                        conditional = conditional.checked_sub(1).ok_or(BROKEN)?;
                    }
                    Some(
                        "else" | "elseif" | "const" | "region" | "end" | "externalsource"
                        | "externalchecksum",
                    ) => {}
                    _ => {
                        self.gap.get_or_insert(OTHER);
                    }
                }
                continue;
            }
            if conditional > 0 {
                continue;
            }
            let lambda_end = lambdas.last().is_some_and(|kind| {
                line.first().is_some_and(|part| part.is("end"))
                    && line.get(1).is_some_and(|part| part.is(kind))
            });
            let in_lambda = !lambdas.is_empty();
            if lambda_end {
                lambdas.pop();
            }
            if can_recover {
                self.budget.spend(self.blocks.len()).ok_or(SPENT)?;
                let head = member_head(line);
                let end = ending(line).filter(|_| !lambda_end);
                let closes_type = matches!(
                    end,
                    Some("namespace" | "class" | "module" | "structure" | "interface" | "enum")
                );
                // `<Serializable> _` goes on with what it is about.
                let waits = head && groups.is_empty() && {
                    self.budget.spend(statement.len()).ok_or(SPENT)?;
                    behind_attributes(&statement).is_empty()
                };
                if !statement.is_empty() && (head && !waits || end.is_some())
                    || (head || closes_type) && self.has_method()
                {
                    statement.clear();
                    lambda_at = None;
                    groups.clear();
                    lambdas.clear();
                    single_if = false;
                    self.recover();
                }
                if self.recovering {
                    match end {
                        Some(
                            "namespace" | "class" | "module" | "structure" | "interface" | "enum",
                        ) => {
                            self.recovering = false;
                        }
                        Some("sub" | "function" | "property" | "operator" | "event") => {
                            self.recovering = false;
                            continue;
                        }
                        _ if head => self.recovering = false,
                        _ => continue,
                    }
                }
            }
            let mut line = line;
            let explicit = line.last().is_some_and(|part| part.is("_"));
            if explicit {
                line = &line[..line.len() - 1];
            }
            for &part in line {
                let malformed = match part.text {
                    "(" => {
                        groups.push(")");
                        false
                    }
                    "{" => {
                        groups.push("}");
                        false
                    }
                    ")" | "}" => groups.pop() != Some(part.text),
                    _ => part.kind == Kind::Broken,
                };
                if groups.len() > MAX_DEPTH {
                    return Err(SPENT);
                }
                if malformed {
                    if !can_recover {
                        return Err(BROKEN);
                    }
                    statement.clear();
                    lambda_at = None;
                    groups.clear();
                    lambdas.clear();
                    single_if = false;
                    self.recover();
                    continue 'lines;
                }
                if part.is("then")
                    && groups.is_empty()
                    && statement
                        .first()
                        .is_some_and(|part: &Part<'_>| part.is("if"))
                {
                    single_if = true;
                }
                match part.text {
                    ":" if groups.is_empty()
                        && !single_if
                        && !statement
                            .first()
                            .is_some_and(|head: &Part<'_>| head.is("imports") || head.is("<")) =>
                    {
                        self.read_statement(&statement, expression, can_recover)?;
                        statement.clear();
                        lambda_at = None;
                        if self.recovering {
                            continue 'lines;
                        }
                        continue;
                    }
                    _ => {}
                }
                if part.is("sub") || part.is("function") {
                    lambda_at = Some(statement.len());
                }
                statement.push(part);
            }
            let lambda = if groups.is_empty() || explicit {
                None
            } else {
                match lambda_at {
                    Some(at) => lambda_head(&statement, at, self.budget)?,
                    None => None,
                }
            };
            if let Some(kind) = lambda {
                if lambdas.len() == MAX_DEPTH {
                    return Err(SPENT);
                }
                lambdas.push(kind);
            }
            if (in_lambda || !lambdas.is_empty()) && !groups.is_empty() && !explicit {
                statement.push(Part {
                    text: "\n",
                    kind: lambda.map_or(Kind::Break, Kind::LambdaBreak),
                    line: line.last().map_or(0, |part| part.line),
                });
            }
            let implicit = statement.last().is_some_and(|part| {
                matches!(
                    part.text,
                    "." | "?." | "," | "=" | "+" | "-" | "&" | "*" | "/" | "<>" | ">=" | "<="
                ) || [
                    "and", "or", "andalso", "orelse", "xor", "mod", "is", "isnot",
                ]
                .iter()
                .any(|word| part.is(word))
            });
            if !explicit && groups.is_empty() && !implicit {
                self.read_statement(&statement, expression, can_recover)?;
                statement.clear();
                lambda_at = None;
                single_if = false;
            }
        }
        if opaque_end
            || conditional != 0
            || !groups.is_empty()
            || !statement.is_empty()
            || !lambdas.is_empty()
        {
            if !can_recover {
                return Err(BROKEN);
            }
            self.recover();
        }
        Ok(())
    }

    pub fn whole(&mut self) -> Result<()> {
        if !self.blocks.is_empty() {
            if self.rendering || self.complete == 0 {
                return Err(BROKEN);
            }
            self.recover();
            while self.blocks.pop().is_some() {
                let line = self.out.last().map_or(1, |token| token.line);
                self.sign(b'}', line);
            }
        }
        if self.recovered && self.complete == 0 {
            return Err(BROKEN);
        }
        Ok(())
    }

    pub fn recovered(&self) -> bool {
        self.recovered
    }

    pub fn render(&mut self, text: &str, line: u32, expression: bool) -> Result<()> {
        self.rendering = true;
        self.fragment(text, line, expression)
    }

    fn statement(&mut self, parts: &[Part<'_>], expression: bool) -> Result<()> {
        let Some(first) = parts.first().copied() else {
            return Ok(());
        };
        let line = first.line;
        self.budget.spend(parts.len() * 12 + 8).ok_or(SPENT)?;
        if self.out.len() > MAX_PARTS * 4 {
            return Err(SPENT);
        }
        if expression {
            self.expression(parts, true)?;
            self.sign(b';', line);
            return Ok(());
        }
        let lower = first.text.to_ascii_lowercase();
        match lower.as_str() {
            "imports" => {
                for group in split(&parts[1..], ",") {
                    if group.first().is_some_and(|part| part.is("<")) {
                        let xml = group.get(1).is_some_and(|part| part.is("xmlns"))
                            && group.last().is_some_and(|part| part.is(">"));
                        if !xml {
                            self.gap.get_or_insert(OTHER);
                        }
                        continue;
                    }
                    let text: String = group.iter().map(|part| part.text).collect();
                    match import(&text, self.words, self.names, self.budget) {
                        Ok(Some(import)) => self.imports.push(import),
                        Ok(None) => {}
                        Err(SPENT) => return Err(SPENT),
                        Err(_) => {
                            self.gap.get_or_insert(OTHER);
                        }
                    }
                }
                return Ok(());
            }
            "option" => {
                if parts
                    .get(1)
                    .is_some_and(|part| part.is("infer") || part.is("explicit"))
                    && parts.get(2).is_some_and(|part| part.is("off"))
                {
                    self.gap.get_or_insert(OTHER);
                }
                return Ok(());
            }
            "end" if parts.len() == 2 => {
                return self.close(&parts[1].text.to_ascii_lowercase(), line);
            }
            "namespace" => {
                self.word(NAMESPACE, line);
                if parts.get(1).is_some_and(|part| part.is("global")) {
                    self.gap.get_or_insert(OTHER);
                }
                self.expression(&parts[1..], false)?;
                return self.open(Block::Space, line);
            }
            _ => {}
        }
        self.budget.spend(self.blocks.len()).ok_or(SPENT)?;
        let in_method = self.rendering
            || self
                .blocks
                .iter()
                .rev()
                .any(|block| matches!(block, Block::Method(..) | Block::Lambda(_)));
        if !in_method {
            return self.declaration(parts);
        }
        self.body(parts)
    }

    fn declaration(&mut self, parts: &[Part<'_>]) -> Result<()> {
        let start = self.out.len();
        let line = parts[0].line;
        let mut rest = self.attributes(parts)?;
        if rest.is_empty() {
            return Ok(());
        }
        if matches!(self.blocks.last(), Some(Block::Enum)) {
            return self.enum_member(rest);
        }
        let pending = self.pending_property.take();
        let mut declaration_only =
            matches!(self.blocks.last(), Some(Block::Type(_, "interface", _)));
        let before_modifiers = self.out.len();
        while let Some(first) = rest.first().copied().filter(|part| part.kind == Kind::Word) {
            let modifier = match first.text.to_ascii_lowercase().as_str() {
                "public" => PUBLIC,
                "friend" => INTERNAL,
                "private" => PRIVATE,
                "protected" => PROTECTED,
                "shared" => STATIC,
                "partial" => PARTIAL,
                "readonly" => READONLY,
                "overridable" => VIRTUAL,
                "overrides" => OVERRIDE,
                "async" => ASYNC,
                "mustinherit" => ABSTRACT,
                "notinheritable" => SEALED,
                "mustoverride" => {
                    declaration_only = true;
                    ABSTRACT
                }
                "shadows" | "overloads" | "notoverridable" | "iterator" | "default"
                | "writeonly" | "custom" | "widening" | "narrowing" | "withevents" => EMPTY,
                _ => break,
            };
            if modifier != EMPTY {
                self.word(modifier, first.line);
            }
            rest = &rest[1..];
        }
        let first = *rest.first().ok_or(BROKEN)?;
        let keyword = first.text.to_ascii_lowercase();
        let accessor = match keyword.as_str() {
            "get" => Some((GET, "get")),
            "set" => Some((SET, "set")),
            "addhandler" => Some((ADD, "addhandler")),
            "removehandler" => Some((REMOVE, "removehandler")),
            "raiseevent" => Some((RAISE, "raiseevent")),
            _ => None,
        };
        if let Some((accessor, kind)) = accessor {
            if let Some((property, end)) = pending {
                let modifiers = self.out.split_off(before_modifiers);
                if self
                    .out
                    .pop()
                    .is_none_or(|token| token.what != What::Sign(b';'))
                {
                    return Err(BROKEN);
                }
                self.open(Block::Property(property, end), line)?;
                self.out.extend(modifiers);
            } else if !matches!(self.blocks.last(), Some(Block::Property(..))) {
                return Err(BROKEN);
            }
            self.word(accessor, line);
            return self.open(Block::Method(start, kind), line);
        }
        match keyword.as_str() {
            "module" | "class" | "interface" | "structure" | "enum" => {
                let form = match first.text.to_ascii_lowercase().as_str() {
                    "interface" => INTERFACE,
                    "structure" => STRUCT,
                    "enum" => ENUM,
                    "module" => {
                        self.word(STATIC, line);
                        CLASS
                    }
                    _ => CLASS,
                };
                self.word(form, line);
                let next = *rest.get(1).filter(|part| part.named()).ok_or(BROKEN)?;
                let word = self.intern(next);
                self.word(word, next.line);
                if form == ENUM {
                    if rest.get(2).is_some_and(|part| part.is("as")) && integral_type(&rest[3..]) {
                        self.sign(b':', line);
                        self.type_tokens(&rest[3..])?;
                    } else if rest.len() > 2 {
                        self.gap.get_or_insert(OTHER);
                    }
                    return self.open(Block::Enum, line);
                }
                if let Some(end) = generic_head(rest, 2) {
                    self.generic_names(&rest[4..end])?;
                    if end + 1 != rest.len() {
                        self.gap.get_or_insert(OTHER);
                    }
                } else if rest.len() > 2 {
                    self.gap.get_or_insert(OTHER);
                }
                let end = match form {
                    INTERFACE => "interface",
                    STRUCT => "structure",
                    _ if first.is("module") => "module",
                    _ => "class",
                };
                self.open(Block::Type(word, end, false), line)
            }
            "sub" | "function" | "operator" => self.method(rest, declaration_only, start),
            "delegate"
                if rest
                    .get(1)
                    .is_some_and(|part| part.is("sub") || part.is("function")) =>
            {
                self.word(DELEGATE, line);
                self.method(&rest[1..], true, start)
            }
            "inherits" | "implements" => {
                let Some(Block::Type(_, _, has_bases)) = self.blocks.last_mut() else {
                    return Err(BROKEN);
                };
                if self
                    .out
                    .last()
                    .is_none_or(|token| token.what != What::Sign(b'{'))
                {
                    return Err(BROKEN);
                }
                let separator = if *has_bases { b',' } else { b':' };
                *has_bases = true;
                self.out.pop();
                self.sign(separator, line);
                for (index, of) in split(&rest[1..], ",").enumerate() {
                    if index > 0 {
                        self.sign(b',', line);
                    }
                    self.type_tokens(of)?;
                }
                self.sign(b'{', line);
                Ok(())
            }
            "declare" | "delegate" => {
                self.gap.get_or_insert(OTHER);
                Ok(())
            }
            "property" | "event" => {
                let property = *rest.get(1).filter(|part| part.named()).ok_or(BROKEN)?;
                let indexer = if rest.get(2).is_some_and(|part| part.is("(")) {
                    Some(end_group(rest, 2).ok_or(BROKEN)?)
                } else {
                    None
                };
                let type_at = indexer.map_or(2, |end| end + 1);
                let of = rest.get(type_at + 1..).filter(|_| rest[type_at].is("as"));
                if keyword == "event" {
                    self.word(EVENT, line);
                }
                let Some(of) = of else {
                    if keyword != "event" {
                        return Err(BROKEN);
                    }
                    self.word(OBJECT, line);
                    let name = self.intern(property);
                    self.word(name, property.line);
                    self.sign(b';', line);
                    return Ok(());
                };
                let is_new = of.first().is_some_and(|part| part.is("new"));
                let initializer = position(of, "=");
                let end = [initializer, position(of, "implements")]
                    .into_iter()
                    .flatten()
                    .min()
                    .unwrap_or(of.len());
                if is_new {
                    let limit = of.iter().position(|part| part.is("(")).unwrap_or(of.len());
                    self.type_tokens(&of[1..limit])?;
                } else {
                    self.type_tokens(&of[..end])?;
                }
                if let Some(end) = indexer.filter(|&end| keyword == "property" && end > 3) {
                    self.word(THIS, property.line);
                    self.sign(b'[', line);
                    self.parameters(&rest[3..end])?;
                    self.sign(b']', line);
                } else {
                    let name = self.intern(property);
                    self.word(name, property.line);
                }
                if is_new || initializer.is_some() {
                    self.sign(b'=', line);
                    let value = if is_new {
                        &of[..end]
                    } else {
                        &of[initializer.ok_or(BROKEN)? + 1..]
                    };
                    self.expression(value, true)?;
                    self.complete += 1;
                } else if !declaration_only {
                    self.pending_property = Some((
                        start,
                        if keyword == "event" {
                            "event"
                        } else {
                            "property"
                        },
                    ));
                }
                self.sign(b';', line);
                Ok(())
            }
            "dim" | "const" => {
                if first.is("const") {
                    self.word(CONST, line);
                }
                self.variable(&rest[1..], false)?;
                self.complete += 1;
                Ok(())
            }
            _ if first.named()
                && rest.get(1).is_some_and(|part| {
                    part.is("as")
                        || part.is("=")
                        || part.is("(")
                            && end_group(rest, 1)
                                .and_then(|end| rest.get(end + 1))
                                .is_some_and(|after| after.is("as") || after.is("="))
                }) =>
            {
                self.variable(rest, false)?;
                self.complete += 1;
                Ok(())
            }
            _ => {
                self.gap.get_or_insert(OTHER);
                Ok(())
            }
        }
    }

    fn enum_member(&mut self, parts: &[Part<'_>]) -> Result<()> {
        let name = parts[0];
        if !name.named() || parts.len() > 1 && (!parts[1].is("=") || parts.len() == 2) {
            self.gap.get_or_insert(OTHER);
            return Ok(());
        }
        let word = self.intern(name);
        self.word(word, name.line);
        if let Some(value) = parts.get(2..) {
            if value
                .windows(2)
                .any(|pair| pair[0].named() && pair[1].is("("))
            {
                self.gap.get_or_insert(OTHER);
            }
            self.sign(b'=', name.line);
            self.expression(value, true)?;
        }
        self.sign(b',', name.line);
        Ok(())
    }

    fn method(&mut self, parts: &[Part<'_>], declaration_only: bool, start: usize) -> Result<()> {
        let line = parts[0].line;
        let operator = parts[0].is("operator");
        let method = *parts
            .get(1)
            .filter(|part| part.named() || operator)
            .ok_or(BROKEN)?;
        let generic = generic_head(parts, 2);
        let before_generic = self.out.len();
        if let Some(end) = generic {
            self.generic_names(&parts[4..end])?;
        }
        let generic_tokens = self.out.split_off(before_generic);
        let params_at = generic.map_or(2, |end| end + 1);
        let (parameters, mut after) = match parts.get(params_at).filter(|part| part.is("(")) {
            Some(_) => {
                let end = end_group(parts, params_at).ok_or(BROKEN)?;
                (&parts[params_at + 1..end], &parts[end + 1..])
            }
            None => (&parts[0..0], &parts[params_at..]),
        };
        let is_constructor = parts[0].is("sub") && method.is("new");
        if is_constructor {
            let owner = self
                .blocks
                .iter()
                .rev()
                .find_map(|block| match block {
                    Block::Type(name, ..) => Some(*name),
                    _ => None,
                })
                .ok_or(BROKEN)?;
            self.word(owner, line);
        } else {
            if (parts[0].is("function") || operator)
                && after.first().is_some_and(|part| part.is("as"))
            {
                let end = after
                    .iter()
                    .position(|part| part.is("handles") || part.is("implements"))
                    .unwrap_or(after.len());
                let start = self.out.len();
                let returns = self.attributes(&after[1..end])?;
                self.out.truncate(start);
                self.type_tokens(returns)?;
                after = &after[end..];
            } else {
                self.word(
                    if parts[0].is("function") {
                        OBJECT
                    } else {
                        VOID
                    },
                    line,
                );
            }
            if operator {
                self.word(OPERATOR, line);
                self.sign(b'+', line);
            } else {
                let name = self.intern(method);
                self.word(name, method.line);
            }
        }
        self.out.extend(generic_tokens);
        self.sign(b'(', line);
        self.parameters(parameters)?;
        self.sign(b')', line);
        if after
            .first()
            .is_some_and(|part| !part.is("handles") && !part.is("implements"))
        {
            self.gap.get_or_insert(OTHER);
        }
        if declaration_only {
            self.sign(b';', line);
            self.end_generics();
            Ok(())
        } else {
            let end = if operator {
                "operator"
            } else if parts[0].is("function") {
                "function"
            } else {
                "sub"
            };
            self.open(Block::Method(start, end), line)
        }
    }

    fn parameters(&mut self, parameters: &[Part<'_>]) -> Result<()> {
        for (index, mut parameter) in parameter_groups(parameters)
            .filter(|part| !part.is_empty())
            .enumerate()
        {
            let line = parameter[0].line;
            if index > 0 {
                self.sign(b',', line);
            }
            parameter = self.attributes(parameter)?;
            while let Some(first) = parameter.first() {
                let prefix = if first.is("byref") {
                    Some(REF)
                } else if first.is("paramarray") {
                    Some(PARAMS)
                } else {
                    None
                };
                if let Some(word) = prefix {
                    self.word(word, first.line);
                } else if !first.is("byval") && !first.is("optional") {
                    break;
                }
                parameter = &parameter[1..];
            }
            let name = *parameter
                .first()
                .filter(|part| part.named())
                .ok_or(BROKEN)?;
            let ty = position(parameter, "as");
            let default = position(parameter, "=").unwrap_or(parameter.len());
            if let Some(ty) = ty.filter(|ty| *ty < default) {
                self.type_tokens(&parameter[ty + 1..default])?;
            } else {
                self.word(OBJECT, line);
            }
            if parameter.get(1).is_some_and(|part| part.is("(")) {
                self.sign(b'[', line);
                self.sign(b']', line);
            }
            let name_word = self.intern(name);
            self.word(name_word, name.line);
            if default < parameter.len() {
                self.sign(b'=', line);
                self.expression(&parameter[default + 1..], true)?;
            }
        }
        Ok(())
    }

    fn attributes<'b, 'p>(&mut self, mut parts: &'b [Part<'p>]) -> Result<&'b [Part<'p>]> {
        while parts.first().is_some_and(|part| part.is("<")) {
            let end = attribute_end(parts).ok_or(BROKEN)?;
            let line = parts[0].line;
            self.sign(b'[', line);
            for (index, mut attribute) in split(&parts[1..end], ",").enumerate() {
                if index > 0 {
                    self.sign(b',', line);
                }
                if let [target, colon, rest @ ..] = attribute {
                    if colon.is(":") && (target.is("assembly") || target.is("module")) {
                        let word = if target.is("assembly") {
                            ASSEMBLY
                        } else {
                            self.words.number("module")
                        };
                        self.word(word, target.line);
                        self.sign(b':', colon.line);
                        attribute = rest;
                    }
                }
                self.expression(attribute, true)?;
            }
            self.sign(b']', line);
            parts = &parts[end + 1..];
        }
        Ok(parts)
    }

    fn generic_names(&mut self, parts: &[Part<'_>]) -> Result<()> {
        let line = parts.first().ok_or(BROKEN)?.line;
        self.sign(b'<', line);
        for (index, parameter) in split(parts, ",").enumerate() {
            if index > 0 {
                self.sign(b',', line);
            }
            let mut parameter = parameter;
            if parameter
                .first()
                .is_some_and(|part| part.is("in") || part.is("out"))
            {
                parameter = &parameter[1..];
            }
            let name = self.intern(
                *parameter
                    .first()
                    .filter(|part| part.named())
                    .ok_or(BROKEN)?,
            );
            self.word(name, line);
            self.generics.push((self.blocks.len() + 1, name));
            if parameter.len() > 1 {
                let Some(mut limits) = parameter.get(2..).filter(|_| parameter[1].is("as")) else {
                    self.gap.get_or_insert(OTHER);
                    continue;
                };
                if limits.first().is_some_and(|part| part.is("{"))
                    && limits.last().is_some_and(|part| part.is("}"))
                {
                    limits = &limits[1..limits.len() - 1];
                }
                let start = self.out.len();
                for limit in split(limits, ",") {
                    self.type_tokens(limit)?;
                }
                self.out.truncate(start);
            }
        }
        self.sign(b'>', line);
        Ok(())
    }

    fn end_generics(&mut self) {
        while self
            .generics
            .last()
            .is_some_and(|&(depth, _)| depth > self.blocks.len())
        {
            self.generics.pop();
        }
    }

    fn generic_parameter(&self, word: Word) -> Result<bool> {
        self.budget.spend(self.generics.len()).ok_or(SPENT)?;
        Ok(self.generics.iter().any(|&(_, name)| name == word))
    }

    fn type_tokens(&mut self, parts: &[Part<'_>]) -> Result<()> {
        if parts.is_empty() {
            return Err(BROKEN);
        }
        let mut at = 0;
        let mut generics = 0;
        while let Some(&part) = parts.get(at) {
            let line = part.line;
            if part.is("(") && parts.get(at + 1).is_some_and(|part| part.is("of")) {
                self.sign(b'<', line);
                generics += 1;
                at += 2;
                continue;
            }
            match part.text {
                ")" if generics > 0 => {
                    self.sign(b'>', line);
                    generics -= 1;
                }
                "(" => {
                    let end = end_group(parts, at).ok_or(BROKEN)?;
                    if parts[at + 1..end].iter().any(|part| !part.is(",")) {
                        self.gap.get_or_insert(OTHER);
                    }
                    self.sign(b'[', line);
                    for _ in parts[at + 1..end].iter().filter(|part| part.is(",")) {
                        self.sign(b',', line);
                    }
                    self.sign(b']', line);
                    at = end;
                }
                "." | "," | "?" => self.sign(part.text.as_bytes()[0], line),
                _ if part.named() => {
                    let mut word = builtin(part).unwrap_or_else(|| self.intern(part));
                    if self.generic_parameter(word)?
                        && !at
                            .checked_sub(1)
                            .is_some_and(|before| parts[before].is("."))
                        && !parts.get(at + 1).is_some_and(|part| part.is("."))
                        && !(parts.get(at + 1).is_some_and(|part| part.is("("))
                            && parts.get(at + 2).is_some_and(|part| part.is("of")))
                    {
                        word = self.words.number(GENERIC_PARAMETER);
                    }
                    if part.is("global") && parts.get(at + 1).is_some_and(|part| part.is(".")) {
                        self.word(GLOBAL, line);
                        self.sign(SCOPE, line);
                        at += 1;
                    } else {
                        self.word(word, line);
                    }
                }
                _ => {
                    self.gap.get_or_insert(OTHER);
                }
            }
            at += 1;
        }
        Ok(())
    }

    fn variable(&mut self, parts: &[Part<'_>], local: bool) -> Result<()> {
        for declaration in split(parts, ",") {
            let first = *declaration
                .first()
                .filter(|part| part.named())
                .ok_or(BROKEN)?;
            let line = first.line;
            let assigns = position(declaration, "=");
            let typed =
                position(declaration, "as").filter(|at| assigns.is_none_or(|end| *at < end));
            let construct = typed.filter(|index| {
                declaration
                    .get(index + 1)
                    .is_some_and(|part| part.is("new"))
            });
            let written = typed
                .filter(|_| construct.is_none())
                .map(|as_at| &declaration[as_at + 1..assigns.unwrap_or(declaration.len())]);
            if let Some(written) = written {
                self.type_tokens(written)?;
            } else {
                self.word(
                    if local && (construct.is_some() || assigns.is_some()) {
                        VAR
                    } else {
                        OBJECT
                    },
                    line,
                );
            }
            let after_name = typed.or(assigns).unwrap_or(declaration.len());
            let mut bounds = if declaration.get(1).is_some_and(|part| part.is("(")) {
                let end = end_group(declaration, 1).ok_or(BROKEN)?;
                let sizes = &declaration[2..end];
                self.sign(b'[', line);
                for _ in split(sizes, ",").skip(1) {
                    self.sign(b',', line);
                }
                self.sign(b']', line);
                (end + 1, sizes)
            } else {
                (1, &declaration[0..0])
            };
            while declaration.get(bounds.0).is_some_and(|part| part.is("(")) {
                let end = end_group(declaration, bounds.0).ok_or(BROKEN)?;
                let rank = &declaration[bounds.0 + 1..end];
                if rank.iter().any(|part| !part.is(",")) {
                    self.gap.get_or_insert(OTHER);
                }
                self.sign(b'[', line);
                for _ in rank.iter().filter(|part| part.is(",")) {
                    self.sign(b',', line);
                }
                self.sign(b']', line);
                bounds.0 = end + 1;
            }
            if declaration.get(bounds.0).is_some_and(|part| part.is("?")) {
                self.sign(b'?', line);
                bounds.0 += 1;
            }
            if bounds.0 != after_name {
                self.gap.get_or_insert(OTHER);
            }
            let word = self.intern(first);
            self.word(word, line);
            let sized = bounds.1.iter().any(|part| !part.is(","));
            if sized {
                self.sign(b'=', line);
                self.word(NEW, line);
                if let Some(written) = written {
                    self.type_tokens(written)?;
                } else {
                    self.word(OBJECT, line);
                }
                self.sign(b'[', line);
                if !self.bounds(bounds.1, line)? {
                    self.gap.get_or_insert(OTHER);
                }
                self.sign(b']', line);
            }
            if let Some(start) = construct
                .map(|at| at + 1)
                .or_else(|| assigns.map(|at| at + 1))
            {
                if sized {
                    self.gap.get_or_insert(OTHER);
                    self.sign(b';', line);
                } else {
                    self.sign(b'=', line);
                }
                self.expression(&declaration[start..], true)?;
            }
            self.sign(b';', line);
        }
        Ok(())
    }

    fn bounds(&mut self, parts: &[Part<'_>], line: u32) -> Result<bool> {
        let mut complete = true;
        for (index, bound) in split(parts, ",").enumerate() {
            if index > 0 {
                self.sign(b',', line);
            }
            let mut range = split(bound, "to");
            let lower = range.next().ok_or(BROKEN)?;
            complete &= !lower.is_empty();
            self.expression(lower, true)?;
            for (index, upper) in range.enumerate() {
                complete &= index == 0 && !upper.is_empty();
                self.sign(b',', line);
                self.expression(upper, true)?;
            }
        }
        Ok(complete)
    }

    fn body(&mut self, parts: &[Part<'_>]) -> Result<()> {
        self.nested(|lower| lower.body_at(parts))
    }

    fn body_at(&mut self, parts: &[Part<'_>]) -> Result<()> {
        let first = parts[0];
        let line = first.line;
        let keyword = first.text.to_ascii_lowercase();
        match keyword.as_str() {
            "dim" | "const" | "static" => return self.variable(&parts[1..], true),
            "using" => {
                self.open(Block::Using, line)?;
                if position(parts, "=").is_some() || position(parts, "as").is_some() {
                    return self.variable(&parts[1..], true);
                }
            }
            "with" => {
                let name = self.words.number(&format!("<With{}>", self.blocks.len()));
                self.open(Block::With(name), line)?;
                self.word(VAR, line);
                self.word(name, line);
                self.sign(b'=', line);
            }
            "if" | "elseif" | "else"
                if keyword != "else" || parts.get(1).is_some_and(|part| part.is("if")) =>
            {
                let then = position(parts, "then").ok_or(BROKEN)?;
                if keyword != "if" {
                    self.close("if", line)?;
                    self.word(ELSE, line);
                }
                let start = if keyword == "else" { 2 } else { 1 };
                if start >= then {
                    return Err(BROKEN);
                }
                self.word(IF, line);
                self.sign(b'(', line);
                self.expression(&parts[start..then], true)?;
                self.sign(b')', line);
                self.open(Block::Flow("if"), line)?;
                if then + 1 < parts.len() {
                    let tail = &parts[then + 1..];
                    'branches: for (index, branch) in split(tail, "else").enumerate() {
                        if index > 0 {
                            if index > 1 {
                                self.gap.get_or_insert(OTHER);
                            }
                            self.close("if", line)?;
                            self.word(ELSE, line);
                            self.open(Block::Flow("if"), line)?;
                        }
                        for statement in split(branch, ":") {
                            if statement.first().is_some_and(|part| part.is("if")) {
                                self.gap.get_or_insert(OTHER);
                                break 'branches;
                            }
                            if statement.is_empty() {
                                self.gap.get_or_insert(OTHER);
                            } else {
                                self.body(statement)?;
                            }
                        }
                    }
                    if keyword == "if" {
                        self.close("if", line)?;
                    }
                }
                return Ok(());
            }
            "else" | "catch" | "finally" => {
                let closes = if keyword == "else" { "if" } else { "try" };
                self.close(closes, line)?;
                self.word(
                    match keyword.as_str() {
                        "else" => ELSE,
                        "catch" => CATCH,
                        _ => FINALLY,
                    },
                    line,
                );
                if keyword == "catch" && parts.len() > 1 {
                    let when = position(parts, "when").unwrap_or(parts.len());
                    if when > 1 {
                        let name = *parts.get(1).filter(|part| part.named()).ok_or(BROKEN)?;
                        self.sign(b'(', line);
                        if parts.get(2).is_some_and(|part| part.is("as")) {
                            self.type_tokens(&parts[3..when])?;
                        } else {
                            self.word(OBJECT, line);
                        }
                        let name = self.intern(name);
                        self.word(name, line);
                        self.sign(b')', line);
                    }
                    if when < parts.len() {
                        self.word(WHEN, line);
                        self.sign(b'(', line);
                        self.expression(&parts[when + 1..], true)?;
                        self.sign(b')', line);
                    }
                }
                self.open(Block::Flow(closes), line)?;
                if keyword == "else" && parts.len() > 1 {
                    self.body(&parts[1..])?;
                }
                return Ok(());
            }
            "try" => {
                self.word(TRY, line);
                return self.open(Block::Flow("try"), line);
            }
            "while" => {
                self.word(WHILE, line);
                self.sign(b'(', line);
                self.expression(&parts[1..], true)?;
                self.sign(b')', line);
                return self.open(Block::Flow("while"), line);
            }
            "for" if parts.get(1).is_some_and(|part| part.is("each")) => {
                let in_at = position(parts, "in").ok_or(BROKEN)?;
                let name = *parts.get(2).filter(|part| part.named()).ok_or(BROKEN)?;
                self.word(FOREACH, line);
                self.sign(b'(', line);
                if parts.get(3).is_some_and(|part| part.is("as")) && in_at > 4 {
                    self.type_tokens(&parts[4..in_at])?;
                } else {
                    self.word(VAR, line);
                }
                let name = self.intern(name);
                self.word(name, line);
                self.word(IN, line);
                self.expression(&parts[in_at + 1..], true)?;
                self.sign(b')', line);
                return self.open(Block::Flow("next"), line);
            }
            "for" => {
                let to = position(parts, "to").filter(|to| *to > 1).ok_or(BROKEN)?;
                let step = position(parts, "step").unwrap_or(parts.len());
                if step <= to {
                    return Err(BROKEN);
                }
                self.open(Block::Flow("next"), line)?;
                self.variable(&parts[1..to], true)?;
                self.expression(&parts[to + 1..step], true)?;
                self.sign(b';', line);
                if step < parts.len() {
                    self.expression(&parts[step + 1..], true)?;
                    self.sign(b';', line);
                }
                return Ok(());
            }
            "select" | "synclock" | "do" => {
                let (word, closing, start) = match keyword.as_str() {
                    "select" if parts.get(1).is_some_and(|part| part.is("case")) => {
                        (SWITCH, "select", 2)
                    }
                    "select" => return Err(BROKEN),
                    "synclock" => (LOCK, "synclock", 1),
                    _ => (
                        DO,
                        "loop",
                        if parts
                            .get(1)
                            .is_some_and(|part| part.is("while") || part.is("until"))
                        {
                            2
                        } else {
                            1
                        },
                    ),
                };
                self.word(word, line);
                if parts.len() > start {
                    self.sign(b'(', line);
                    self.expression(&parts[start..], true)?;
                    self.sign(b')', line);
                }
                return self.open(Block::Flow(closing), line);
            }
            "next" => {
                for _ in split(&parts[1..], ",") {
                    self.close("next", line)?;
                }
                return Ok(());
            }
            "loop" => {
                self.close("loop", line)?;
                if parts
                    .get(1)
                    .is_some_and(|part| part.is("while") || part.is("until"))
                {
                    self.expression(&parts[2..], true)?;
                    self.sign(b';', line);
                }
                return Ok(());
            }
            "case" => {
                if matches!(self.blocks.last(), Some(Block::Flow("case"))) {
                    self.close("case", line)?;
                }
                if !matches!(self.blocks.last(), Some(Block::Flow("select"))) {
                    return Err(BROKEN);
                }
                self.open(Block::Flow("case"), line)?;
                for piece in split(&parts[1..], ",") {
                    if piece.first().is_some_and(|part| part.is("else")) {
                        continue;
                    }
                    for bound in split(piece, "to") {
                        let expr = if bound.first().is_some_and(|part| part.is("is")) {
                            bound.get(2..).ok_or(BROKEN)?
                        } else {
                            bound
                        };
                        self.expression(expr, true)?;
                        self.sign(b';', line);
                    }
                }
                return Ok(());
            }
            "redim" | "erase" => {
                let resize = first.is("redim");
                let preserve = resize && parts.get(1).is_some_and(|part| part.is("preserve"));
                let start = if preserve { 2 } else { 1 };
                for target in split(&parts[start..], ",") {
                    let mut place = target;
                    let mut keeps = None;
                    if resize {
                        if let Some(open) = last_group(target).filter(|&open| open > 0) {
                            let sizes = &target[open + 1..target.len() - 1];
                            if preserve {
                                keeps = preserved_bound(sizes);
                            }
                            if keeps.is_none() {
                                self.sign(b'(', line);
                                if !self.bounds(sizes, line)? {
                                    self.gap.get_or_insert(OTHER);
                                }
                                self.sign(b')', line);
                                self.sign(b';', line);
                            }
                            place = &target[..open];
                        } else {
                            self.gap.get_or_insert(OTHER);
                        }
                    }
                    if place.is_empty() {
                        self.gap.get_or_insert(OTHER);
                        continue;
                    }
                    self.expression(place, true)?;
                    self.sign(if preserve { PRESERVES } else { RESIZES }, line);
                    match keeps {
                        Some(bound) => self.expression(bound, true)?,
                        None => self.word(NULL, line),
                    }
                    self.sign(b';', line);
                }
                return Ok(());
            }
            "on" | "resume" | "error" => {
                self.gap.get_or_insert(OTHER);
                return Ok(());
            }
            "addhandler" | "removehandler" | "raiseevent" => {}
            "return" | "throw" => self.word(if first.is("return") { RETURN } else { THROW }, line),
            "yield" => {
                self.word(YIELD, line);
                self.word(RETURN, line);
            }
            "end" if parts.len() == 1 => {
                self.sign(b';', line);
                return Ok(());
            }
            "exit" | "continue" | "goto" => {
                self.sign(b';', line);
                return Ok(());
            }
            "call" => {}
            _ => {
                let assignment = position(parts, "=");
                self.expression(parts, assignment.is_none())?;
                if assignment.is_none() && simple_name(parts) {
                    self.empty_call(line);
                }
                self.sign(b';', line);
                return Ok(());
            }
        }
        self.expression(&parts[1..], true)?;
        if keyword == "call" && simple_name(&parts[1..]) {
            self.empty_call(line);
        }
        self.sign(b';', line);
        Ok(())
    }

    fn empty_call(&mut self, line: u32) {
        self.sign(b'(', line);
        self.sign(b')', line);
    }

    fn expression(&mut self, parts: &[Part<'_>], value: bool) -> Result<()> {
        self.nested(|lower| lower.expression_at(parts, value))
    }

    fn expression_at(&mut self, parts: &[Part<'_>], value: bool) -> Result<()> {
        self.budget.spend(parts.len() + 4).ok_or(SPENT)?;
        if parts.windows(7).any(|path| {
            path.iter()
                .zip(["my", ".", "computer", ".", "network", ".", "downloadfile"])
                .all(|(part, word)| part.is(word))
        }) {
            self.gap
                .get_or_insert("has a Visual Basic project service call that is not read");
        }
        // An XML literal can contain VB expressions of its own.
        if parts.windows(2).enumerate().any(|(at, pair)| {
            pair[0].is("<")
                && (pair[1].named() || pair[1].is("?") || pair[1].is("!"))
                && (at == 0
                    || parts[at - 1].is("=")
                    || parts[at - 1].is("(")
                    || parts[at - 1].is(","))
        }) {
            self.gap.get_or_insert(OTHER);
            self.word(NULL, parts[0].line);
            return Ok(());
        }
        let mut generic = Vec::new();
        let mut parens = 0_u32;
        let mut constructing = false;
        let mut assigned = false;
        let mut resume = 0;
        let mut initializer = false;
        let mut braces = Vec::new();
        for (at, &part) in parts.iter().enumerate() {
            if at < resume {
                continue;
            }
            let line = part.line;
            let previous = at.checked_sub(1).and_then(|at| parts.get(at));
            let next = parts.get(at + 1);
            let member = previous.is_some_and(|part| part.is(".") || part.is("?."));
            match part.kind {
                Kind::Word | Kind::Escaped => {
                    if previous.is_some_and(|part| part.is("(")) && part.is("of") {
                        continue;
                    }
                    if !member && part.kind == Kind::Word {
                        let keyword = part.text.to_ascii_lowercase();
                        if next.is_some_and(|part| part.is("(")) {
                            match keyword.as_str() {
                                "ctype" | "directcast" | "trycast" | "if" => {
                                    let end = end_group(parts, at + 1).ok_or(BROKEN)?;
                                    let mut args = split(&parts[at + 2..end], ",");
                                    let first = args
                                        .next()
                                        .filter(|part| !part.is_empty())
                                        .ok_or(BROKEN)?;
                                    let second = args
                                        .next()
                                        .filter(|part| !part.is_empty())
                                        .ok_or(BROKEN)?;
                                    let third = args.next();
                                    if args.next().is_some() || keyword != "if" && third.is_some() {
                                        return Err(BROKEN);
                                    }
                                    self.sign(b'(', line);
                                    if keyword == "if" {
                                        self.expression(first, true)?;
                                        self.sign(
                                            if third.is_some() { b'?' } else { OTHERWISE },
                                            line,
                                        );
                                        self.expression(second, true)?;
                                        if let Some(third) = third {
                                            self.sign(b':', line);
                                            self.expression(third, true)?;
                                        }
                                    } else {
                                        self.sign(b'(', line);
                                        self.type_tokens(second)?;
                                        self.sign(b')', line);
                                        self.sign(b'(', line);
                                        self.expression(first, true)?;
                                        self.sign(b')', line);
                                    }
                                    self.sign(b')', line);
                                    resume = end + 1;
                                    continue;
                                }
                                "function" | "sub" => {
                                    let header = lambda_header(&parts[at..]).ok_or(BROKEN)?;
                                    let end = at + header.end;
                                    self.sign(b'(', line);
                                    let params: Vec<_> = parts[at + 2..at + header.parameters]
                                        .iter()
                                        .copied()
                                        .filter(|part| !part.is_break())
                                        .collect();
                                    for (index, param) in split(&params, ",")
                                        .filter(|part| !part.is_empty())
                                        .enumerate()
                                    {
                                        if index > 0 {
                                            self.sign(b',', line);
                                        }
                                        if position(param, "as").is_some() {
                                            self.parameters(param)?;
                                        } else {
                                            let name = *param
                                                .iter()
                                                .find(|part| {
                                                    part.named()
                                                        && !part.is("byval")
                                                        && !part.is("byref")
                                                })
                                                .ok_or(BROKEN)?;
                                            let name = self.intern(name);
                                            self.word(name, line);
                                        }
                                    }
                                    if header.parameters < header.end {
                                        let start = self.out.len();
                                        let returns: Vec<_> = parts
                                            [at + header.parameters + 2..=end]
                                            .iter()
                                            .copied()
                                            .filter(|part| !part.is_break())
                                            .collect();
                                        self.type_tokens(&returns)?;
                                        self.out.truncate(start);
                                    }
                                    self.sign(b')', line);
                                    self.sign(ARROW, line);
                                    let kind = header.kind;
                                    let tail = &parts[end + 1..];
                                    if tail.first().is_some_and(|part| part.is_break()) {
                                        let close =
                                            lambda_close(&tail[1..], kind, self.budget)? + 1;
                                        self.open(Block::Lambda(kind), line)?;
                                        self.parts(&tail[1..close], false, false)?;
                                        if !matches!(self.blocks.pop(), Some(Block::Lambda(_))) {
                                            return Err(BROKEN);
                                        }
                                        self.sign(b'}', tail[close].line);
                                        resume = end + 1 + close + 2;
                                        continue;
                                    }
                                    let length = expression_tail(tail);
                                    if length > 0 {
                                        self.expression(&tail[..length], keyword == "function")?;
                                    } else if tail.is_empty() && parens == 0 {
                                        self.open(Block::Lambda(kind), line)?;
                                    } else {
                                        return Err(BROKEN);
                                    }
                                    resume = end + 1 + length;
                                    continue;
                                }
                                _ => {}
                            }
                        }
                        let language = match keyword.as_str() {
                            "new" => {
                                constructing = true;
                                Some(NEW)
                            }
                            "nothing" => Some(NULL),
                            "me" | "myclass" => Some(THIS),
                            "mybase" => Some(BASE),
                            "true" => Some(TRUE),
                            "false" => Some(FALSE),
                            "await" => Some(AWAIT),
                            "async" | "iterator"
                                if next
                                    .is_some_and(|part| part.is("function") || part.is("sub")) =>
                            {
                                continue
                            }
                            "nameof" => Some(NAMEOF),
                            "gettype" => Some(TYPEOF),
                            "global" if next.is_some_and(|part| part.is(".")) => Some(GLOBAL),
                            "with" if next.is_some_and(|part| part.is("{")) => {
                                initializer = true;
                                continue;
                            }
                            "addressof" => continue,
                            "and" | "or" | "andalso" | "orelse" | "xor" | "not" | "mod" | "is"
                            | "isnot" => {
                                let sign = match part.text.to_ascii_lowercase().as_str() {
                                    "and" => b'&',
                                    "or" => b'|',
                                    "andalso" => BOTH,
                                    "orelse" => EITHER,
                                    "xor" => b'^',
                                    "not" => b'!',
                                    "mod" => BASIC_MOD,
                                    "is" => SAME,
                                    _ => OTHER_SIGN,
                                };
                                self.sign(sign, line);
                                continue;
                            }
                            "ctype" | "directcast" | "trycast" | "if" | "function" | "sub"
                            | "as" | "from" | "select" | "by" | "handles" | "then" | "to" => {
                                self.gap.get_or_insert(OTHER);
                                None
                            }
                            _ => builtin(part),
                        };
                        if let Some(word) = language {
                            self.word(word, line);
                            continue;
                        }
                    }
                    let mut word = self.intern(part);
                    if constructing
                        && !member
                        && generic.is_empty()
                        && self.generic_parameter(word)?
                    {
                        self.gap.get_or_insert(OTHER);
                        word = self.words.number(GENERIC_PARAMETER);
                    }
                    self.word(word, line);
                    if constructing && !next.is_some_and(|part| part.is(".") || part.is("(")) {
                        self.empty_call(line);
                        constructing = false;
                    }
                }
                Kind::Text => {
                    self.budget.spend(part.text.len()).ok_or(SPENT)?;
                    let inner = &part.text[part.text.chars().next().ok_or(BROKEN)?.len_utf8()
                        ..part.text.len()
                            - part.text.chars().next_back().ok_or(BROKEN)?.len_utf8()];
                    let word = if inner.len() <= 4096 {
                        self.words
                            .number(&inner.replace(QUOTES, "\"").replace("\"\"", "\""))
                    } else {
                        self.gap.get_or_insert(OTHER);
                        LONG
                    };
                    self.push(What::Text(word), line);
                }
                Kind::Number => match number(part.text) {
                    Ok(value) => self.push(value, line),
                    Err(reason) => {
                        self.gap.get_or_insert(reason);
                        self.push(What::Literal, line);
                    }
                },
                Kind::Xml => {
                    self.gap
                        .get_or_insert("has a Visual Basic XML literal that is not read");
                    self.word(NULL, line);
                }
                Kind::Sign => {
                    let sign = match part.text {
                        "(" if next.is_some_and(|part| part.is("of")) => {
                            parens += 1;
                            generic.push(parens);
                            b'<'
                        }
                        "(" => {
                            parens += 1;
                            constructing = false;
                            b'('
                        }
                        ")" => {
                            let closes = generic.last() == Some(&parens);
                            parens = parens.checked_sub(1).ok_or(BROKEN)?;
                            if closes {
                                generic.pop();
                                b'>'
                            } else {
                                b')'
                            }
                        }
                        "{" => {
                            braces.push(initializer.then_some(parens));
                            initializer = false;
                            b'{'
                        }
                        "}" => {
                            braces.pop();
                            b'}'
                        }
                        "." if braces.last() == Some(&Some(parens))
                            && previous.is_some_and(|part| part.is("{") || part.is(",")) =>
                        {
                            continue;
                        }
                        "." if previous.is_some_and(|part| part.is("global")) => SCOPE,
                        "." if at == 0
                            || previous.is_some_and(|part| {
                                part.is("(") || part.is(",") || part.is("=")
                            }) =>
                        {
                            let receiver = self.blocks.iter().rev().find_map(|block| match block {
                                Block::With(name) => Some(*name),
                                _ => None,
                            });
                            if let Some(receiver) = receiver {
                                self.word(receiver, line);
                            } else {
                                self.gap.get_or_insert(OTHER);
                            }
                            b'.'
                        }
                        "&" => b'+',
                        "/" => FLOAT_DIV,
                        "\\" => INT_DIV,
                        "^" => OTHER_SIGN,
                        "&=" | "+=" | "-=" => CHANGES,
                        "=" if braces.last() == Some(&Some(parens))
                            && at >= 2
                            && parts[at - 2].is(".") =>
                        {
                            b'='
                        }
                        "=" if !value && parens == 0 && !assigned => {
                            assigned = true;
                            b'='
                        }
                        "=" => SAME,
                        ":=" => b':',
                        "<>" => OTHER_SIGN,
                        "<=" => LESS,
                        ">=" => MORE,
                        "?." => MAYBE,
                        "<<" | ">>" => SHIFT,
                        s if s.len() == 1 && b".,+-*/(){}<>=?".contains(&s.as_bytes()[0]) => {
                            s.as_bytes()[0]
                        }
                        _ => {
                            self.gap.get_or_insert(OTHER);
                            continue;
                        }
                    };
                    self.sign(sign, line);
                }
                Kind::Break | Kind::LambdaBreak(_) => {}
                Kind::Broken => return Err(BROKEN),
            }
        }
        Ok(())
    }
}

// Keep the name of the token distinct from the reason for incomplete syntax.
const OTHER_SIGN: u8 = super::tokens::OTHER;

fn member_head(parts: &[Part<'_>]) -> bool {
    const MODIFIERS: &[&str] = &[
        "public",
        "private",
        "protected",
        "friend",
        "shared",
        "partial",
        "overloads",
        "overrides",
        "overridable",
        "mustoverride",
        "async",
        "iterator",
        "default",
        "readonly",
        "writeonly",
        "shadows",
        "mustinherit",
        "notinheritable",
    ];
    const HEADS: &[&str] = &[
        "sub",
        "function",
        "property",
        "operator",
        "class",
        "structure",
        "interface",
        "module",
        "enum",
    ];
    let mut head = behind_attributes(parts)
        .iter()
        .skip_while(|part| MODIFIERS.iter().any(|modifier| part.is(modifier)));
    head.next()
        .is_some_and(|part| HEADS.iter().any(|word| part.is(word)))
        && head.next().is_some_and(|part| part.named())
}

fn behind_attributes<'a, 'b>(mut parts: &'a [Part<'b>]) -> &'a [Part<'b>] {
    while let Some(end) = attribute_end(parts) {
        parts = &parts[end + 1..];
    }
    parts
}

fn attribute_end(parts: &[Part<'_>]) -> Option<usize> {
    if !parts.first().is_some_and(|part| part.is("<")) {
        return None;
    }
    position(parts, ">")
}

fn parameter_groups<'a, 'p>(mut parts: &'a [Part<'p>]) -> impl Iterator<Item = &'a [Part<'p>]> {
    std::iter::from_fn(move || {
        if parts.is_empty() {
            return None;
        }
        let tail = behind_attributes(parts);
        let end = parts.len() - tail.len() + position(tail, ",").unwrap_or(tail.len());
        let parameter = &parts[..end];
        parts = parts.get(end + 1..).unwrap_or_default();
        Some(parameter)
    })
}

fn generic_head(parts: &[Part<'_>], at: usize) -> Option<usize> {
    if parts.get(at).is_some_and(|part| part.is("("))
        && parts.get(at + 1).is_some_and(|part| part.is("of"))
    {
        end_group(parts, at)
    } else {
        None
    }
}

fn ending(parts: &[Part<'_>]) -> Option<&'static str> {
    let [end, what, ..] = parts else { return None };
    if !end.is("end") {
        return None;
    }
    [
        "sub",
        "function",
        "property",
        "class",
        "structure",
        "interface",
        "module",
        "enum",
        "operator",
        "event",
        "namespace",
    ]
    .into_iter()
    .find(|word| what.is(word))
}

fn lambda_head(parts: &[Part<'_>], at: usize, budget: &Budget) -> Result<Option<&'static str>> {
    budget.spend(parts.len() - at).ok_or(SPENT)?;
    if at > 0 && (parts[at - 1].is(".") || parts[at - 1].is("?.")) {
        return Ok(None);
    }
    Ok(lambda_header(&parts[at..])
        .filter(|head| at + head.end + 1 == parts.len())
        .map(|head| head.kind))
}

struct LambdaHeader {
    kind: &'static str,
    parameters: usize,
    end: usize,
}

fn lambda_header(parts: &[Part<'_>]) -> Option<LambdaHeader> {
    let kind = ["sub", "function"]
        .into_iter()
        .find(|kind| parts.first().is_some_and(|part| part.is(kind)))?;
    parts.get(1).filter(|part| part.is("("))?;
    let parameters = end_group(parts, 1)?;
    let mut end = parameters;
    if kind == "function" && parts.get(parameters + 1).is_some_and(|part| part.is("as")) {
        let returns = &parts[parameters + 2..];
        let len = returns
            .iter()
            .position(|part| matches!(part.kind, Kind::LambdaBreak(_)))
            .unwrap_or(returns.len());
        if len == 0 {
            return None;
        }
        let mut depth = 0_usize;
        for part in &returns[..len] {
            match part.text {
                "(" => depth += 1,
                ")" => depth = depth.checked_sub(1)?,
                "." | "," | "?" => {}
                _ if part.named() || part.is_break() => {}
                _ => return None,
            }
        }
        if depth != 0 {
            return None;
        }
        end += len + 1;
    }
    Some(LambdaHeader {
        kind,
        parameters,
        end,
    })
}

fn lambda_close(parts: &[Part<'_>], kind: &str, budget: &Budget) -> Result<usize> {
    let mut open = vec![kind];
    let mut at = 0;
    for line in parts.split_inclusive(|part| part.is_break()) {
        budget.spend(line.len()).ok_or(SPENT)?;
        if line.first().is_some_and(|part| part.is("end"))
            && line
                .get(1)
                .is_some_and(|part| part.is("sub") || part.is("function"))
        {
            if !open.pop().is_some_and(|kind| line[1].is(kind)) {
                return Err(BROKEN);
            }
            if open.is_empty() {
                return Ok(at);
            }
        }
        if let Some(Kind::LambdaBreak(kind)) = line.last().map(|part| part.kind) {
            if open.len() == MAX_DEPTH {
                return Err(SPENT);
            }
            open.push(kind);
        }
        at += line.len();
    }
    Err(BROKEN)
}

fn builtin(part: Part<'_>) -> Option<Word> {
    if part.kind != Kind::Word {
        return None;
    }
    match part.text.to_ascii_lowercase().as_str() {
        "boolean" => Some(BOOL),
        "byte" => Some(BYTE),
        "char" => Some(CHAR),
        "integer" => Some(INT),
        "long" => Some(LONG_TYPE),
        "object" => Some(OBJECT),
        "string" => Some(STRING),
        _ => None,
    }
}

fn integral_type(parts: &[Part<'_>]) -> bool {
    let name = match parts {
        [name] => {
            return [
                "byte", "sbyte", "short", "ushort", "integer", "uinteger", "long", "ulong",
            ]
            .iter()
            .any(|word| name.is(word))
        }
        [system, dot, name] if system.is("system") && dot.is(".") => name,
        [global, first, system, second, name]
            if global.is("global") && first.is(".") && system.is("system") && second.is(".") =>
        {
            name
        }
        _ => return false,
    };
    [
        "byte", "sbyte", "int16", "uint16", "int32", "uint32", "int64", "uint64",
    ]
    .iter()
    .any(|word| name.is(word))
}

fn simple_name(parts: &[Part<'_>]) -> bool {
    let parts = if parts.first().is_some_and(|part| part.is(".")) {
        &parts[1..]
    } else {
        parts
    };
    !parts.is_empty()
        && parts.last().is_some_and(|part| part.named())
        && parts.iter().enumerate().all(|(at, part)| {
            if at % 2 == 0 {
                part.named()
            } else {
                part.is(".") || part.is("?.")
            }
        })
}

fn end_group(parts: &[Part<'_>], at: usize) -> Option<usize> {
    let mut depth = 0;
    parts.iter().enumerate().skip(at).find_map(|(at, part)| {
        if part.is("(") {
            depth += 1;
        }
        if part.is(")") {
            depth -= 1;
            if depth == 0 {
                return Some(at);
            }
        }
        None
    })
}

fn last_group(parts: &[Part<'_>]) -> Option<usize> {
    if !parts.last().is_some_and(|part| part.is(")")) {
        return None;
    }
    let mut depth = 0;
    parts.iter().enumerate().rev().find_map(|(at, part)| {
        if part.is(")") {
            depth += 1;
        }
        if part.is("(") {
            depth -= 1;
            if depth == 0 {
                return Some(at);
            }
        }
        None
    })
}

fn preserved_bound<'a, 'b>(parts: &'a [Part<'b>]) -> Option<&'a [Part<'b>]> {
    let mut dimensions = split(parts, ",");
    let dimension = dimensions.next()?;
    if dimensions.next().is_some() {
        return None;
    }
    let mut limits = split(dimension, "to");
    let first = limits.next()?;
    let bound = match limits.next() {
        None => first,
        Some(upper)
            if matches!(first, [zero] if zero.kind == Kind::Number
                && number(zero.text) == Ok(What::Number(0)))
                && limits.next().is_none() =>
        {
            upper
        }
        Some(_) => return None,
    };
    (!bound.is_empty()).then_some(bound)
}

fn expression_tail(parts: &[Part<'_>]) -> usize {
    let mut depth = 0;
    for (at, part) in parts.iter().enumerate() {
        match part.text {
            "(" | "{" => depth += 1,
            ")" | "}" | "," if depth == 0 => return at,
            ")" | "}" => depth -= 1,
            _ => {}
        }
    }
    parts.len()
}

fn split<'a, 'b>(
    parts: &'a [Part<'b>],
    delimiter: &'a str,
) -> impl Iterator<Item = &'a [Part<'b>]> {
    let mut depth = 0;
    parts.split(move |part| match part.text {
        "(" | "{" => {
            depth += 1;
            false
        }
        ")" | "}" => {
            depth -= 1;
            false
        }
        _ => depth == 0 && part.is(delimiter),
    })
}

fn position(parts: &[Part<'_>], delimiter: &str) -> Option<usize> {
    let first = split(parts, delimiter).next()?;
    (first.len() < parts.len()).then_some(first.len())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standalone_end_is_a_statement() {
        let mut words = Words::default();
        let mut names = Names::default();
        let budget = Budget::of(4096);
        let mut lower = Lower::new(&mut words, &mut names, &budget);
        lower
            .fragment(
                "Module Sample\nSub Run()\nEnd\nEnd Sub\nEnd Module",
                1,
                false,
            )
            .unwrap();
        lower.whole().unwrap();
        assert!(lower.gap.is_none());
        assert!(!lower.out.iter().any(|token| {
            matches!(token.what, What::Name(word) if lower.words.text(word).eq_ignore_ascii_case("end"))
        }));
    }
}
