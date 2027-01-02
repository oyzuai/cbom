//! PHP, Ruby, Perl and Lua, which ship as their own source. The four are read
//! the same way: [`code`] tells words, texts and brackets apart, [`shape`] finds
//! functions and classes, [`program`] follows what each name stands for, and
//! [`table`] says what the functions of the languages and of their libraries do.
//! Nothing is run, and what an algorithm's name is made of when the program runs
//! is reported as not known.

mod checks;
mod code;
mod connections;
mod lua;
mod names;
mod perl;
mod php;
mod program;
mod ruby;
mod shape;
mod table;

use super::{
    address::{Address, ADDRESS, HANDED},
    algorithms::{size, ssh, tls, Algorithm, MT19937},
    checks::{Checks, MAYBE},
    ended,
    material::Marks,
    node, settings, Cryptography, Evidence, File, Occurrence, SourceCall, WorkParameters,
    WorkValue, LIBRARY,
};
use crate::{contains, phar, Look, SPENT};
use code::{Kind, HOLE};
use names::Meaning;
use program::{Program, Use, Value, Values};
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet, HashMap},
};
use table::{Ask, Given, Row};

#[derive(
    Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, serde::Serialize, serde::Deserialize,
)]
pub(super) enum Language {
    Php,
    Ruby,
    Perl,
    Lua,
}

impl Language {
    fn damaged(self) -> &'static str {
        match self {
            Self::Php => "is PHP that could not be read",
            Self::Ruby => "is Ruby that could not be read",
            Self::Perl => "is Perl that could not be read",
            Self::Lua => "is Lua that could not be read",
        }
    }
}

/// How the code is written in a file.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Form {
    Code,
    /// A page with code in it.
    Page,
    /// Laravel's templates, which become PHP before they run.
    Blade,
}

const CHOSEN: &str = "an algorithm is chosen when it runs";
/// What it takes to look for a name in one more module.
const LOOK: usize = 256;
const KEY_DECIDES: &str = "uses a key whose kind is not told";
const SETTINGS: &str = "uses cryptography that its settings choose";
const RUNS: &str = "puts code together and runs it, and what that does is not known";
const COMMAND: &str = "runs a command that is only known when it runs";
const LOADS: &str = "runs another file, and which one is only known when it runs";
const COMPILED: &str = "calls compiled code of another language, and what that does is not known";
const HIDDEN: &str = "is encoded PHP, which is not read";

/// Which of the languages a file is in, by the end of its name in small letters
/// or by its first line.
pub(super) fn language(bytes: &[u8], name: &str, extension: &str) -> Option<(Language, Form)> {
    use Language::*;
    if name.ends_with(".blade.php") {
        return Some((Php, Form::Blade));
    }
    let first = bytes.split(|byte| *byte == b'\n').next().unwrap_or(bytes);
    let first = &first[..first.len().min(200)];
    let runs = |program: &[u8]| first.starts_with(b"#!") && contains(first, program);
    let is_php = bytes.trim_ascii_start().starts_with(b"<?php") || runs(b"php");
    match extension {
        "php" | "phtml" | "php3" | "php4" | "php5" | "php7" | "php8" | "phps" => {
            return Some((Php, Form::Page));
        }
        "erb" | "rhtml" => return Some((Ruby, Form::Page)),
        "rb" | "rbw" | "rake" | "gemspec" | "ru" | "podspec" | "jbuilder" | "rabl" => {
            return Some((Ruby, Form::Code));
        }
        "pm" | "psgi" | "al" => return Some((Perl, Form::Code)),
        // Prolog has the first of these too, and others the second.
        "pl" | "t" | "cgi" | "fcgi" => {
            let words: [&[u8]; 6] = [
                b"use ",
                b"my ",
                b"sub ",
                b"#!perl",
                b"require ",
                b"package ",
            ];
            let is_perl = !is_php
                && !runs(b"python")
                && !runs(b"sh")
                && words.iter().any(|word| contains(bytes, word));
            if is_perl {
                return Some((Perl, Form::Code));
            }
        }
        "lua" | "wlua" | "rockspec" | "luau" => return Some((Lua, Form::Code)),
        _ => {}
    }
    if is_php {
        return Some((Php, Form::Page));
    }
    let named = match name {
        "rakefile" | "gemfile" | "guardfile" | "capfile" | "vagrantfile" | "podfile"
        | "fastfile" | "brewfile" | "berksfile" | "dangerfile" | "appraisals" => Some(Ruby),
        "cpanfile" => Some(Perl),
        _ if runs(b"ruby") => Some(Ruby),
        _ if runs(b"perl") => Some(Perl),
        _ if runs(b"lua") => Some(Lua),
        _ => None,
    };
    named.map(|language| (language, Form::Code))
}

/// What these languages are compiled to, which has none of the names above.
pub(super) fn compiled(bytes: &[u8]) -> Option<&'static str> {
    const MARKS: &[(&[u8], &str)] = &[
        (b"\x1bLua", "is compiled Lua, which is not read yet"),
        (b"\x1bLJ", "is compiled Lua, which is not read yet"),
        (b"RITE", "is compiled Ruby, which is not read yet"),
        (b"YARB", "is compiled Ruby, which is not read yet"),
        (b"\x04\x08", "holds Ruby objects, which are not read"),
    ];
    let known = MARKS.iter().find(|(mark, _)| bytes.starts_with(mark))?;
    // Two bytes are not much to go by.
    (known.0.len() > 2 || !settings::is_text(bytes)).then_some(known.1)
}

/// What is asked for by a text.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, serde::Serialize)]
enum What {
    Digest,
    Mac,
    Cipher,
    Token,
    Key,
    Curve,
    Password,
    Padding,
    Bare,
    /// A cipher in this mode.
    In(&'static str),
    /// What the sessions of PHP took: a name, or a number for the two oldest.
    Session,
    /// The mode of this cipher, and its number of bits.
    Mode(&'static str, Option<&'static str>),
    /// This with a digest.
    With(&'static str, Option<WorkValue>),
    /// The same, where both are found by themselves.
    And(&'static str),
    /// This with so many bits.
    Bits(&'static str),
}

impl<'de> serde::Deserialize<'de> for What {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        use crate::wire::Label;
        #[derive(serde::Deserialize)]
        enum Saved {
            Digest,
            Mac,
            Cipher,
            Token,
            Key,
            Curve,
            Password,
            Padding,
            Bare,
            In(Label),
            Session,
            Mode(Label, Option<Label>),
            With(Label, Option<WorkValue>),
            And(Label),
            Bits(Label),
        }
        let saved: Saved = serde::Deserialize::deserialize(deserializer)?;
        Ok(match saved {
            Saved::Digest => Self::Digest,
            Saved::Mac => Self::Mac,
            Saved::Cipher => Self::Cipher,
            Saved::Token => Self::Token,
            Saved::Key => Self::Key,
            Saved::Curve => Self::Curve,
            Saved::Password => Self::Password,
            Saved::Padding => Self::Padding,
            Saved::Bare => Self::Bare,
            Saved::In(mode) => Self::In(mode.0),
            Saved::Session => Self::Session,
            Saved::Mode(mode, bits) => Self::Mode(mode.0, bits.map(|one| one.0)),
            Saved::With(digest, work) => Self::With(digest.0, work),
            Saved::And(digest) => Self::And(digest.0),
            Saved::Bits(bits) => Self::Bits(bits.0),
        })
    }
}

impl What {
    fn meaning(self, name: &str) -> Meaning {
        match self {
            Self::Digest => names::digest(name),
            Self::Session => names::digest(match name {
                "0" => "md5",
                "1" => "sha1",
                name => name,
            }),
            Self::Mac => names::mac(name),
            Self::Cipher => names::cipher(name),
            Self::Token => names::token(name),
            Self::Key => names::key(name),
            Self::Curve => names::on_curve(name),
            Self::Password => names::password(name),
            Self::Padding => names::padding(name),
            Self::Bare => names::bare_cipher(name).or_else(|| names::cipher(name)),
            Self::In(mode) => names::bare_cipher(name).map(|all| {
                let all = all.into_iter();
                all.map(|cipher| cipher.in_mode(mode)).collect()
            }),
            Self::Mode(cipher, bits) => {
                let mode = names::mode(name)?;
                let all = names::bare_cipher(cipher)?.into_iter();
                Some(all.map(|cipher| cipher.in_mode(mode).with(bits)).collect())
            }
            Self::With(of, _) => {
                let known = names::digest(name)?;
                let digest = known.first().map(|digest| digest.name);
                Some(vec![one(of).with(digest)])
            }
            Self::And(of) => {
                let mut known = names::digest(name)?;
                known.insert(0, one(of));
                Some(known)
            }
            Self::Bits(of) => {
                let bits = name.parse().ok().and_then(size)?;
                Some(vec![one(of).with(Some(bits))])
            }
        }
    }

    /// What is certain when the text isn't known.
    fn at_least(self) -> Option<Algorithm> {
        match self {
            Self::With(of, _) | Self::And(of) | Self::Bits(of) => Some(one(of)),
            Self::Mode(of, bits) => Some(names::bare_cipher(of)?.into_iter().next()?.with(bits)),
            Self::Mac => Some(one("HMAC")),
            _ => None,
        }
    }
}

fn one(name: &str) -> Algorithm {
    super::algorithms::named(name).expect("the table names known algorithms")
}

/// What waits until all files are known: the constants of each, and who asks for
/// one of another file.
#[derive(Default, serde::Serialize, serde::Deserialize)]
pub(super) struct Later {
    /// By language and whole name, and whether it can be something else.
    #[serde(with = "crate::wire::pairs")]
    constants: BTreeMap<(Language, String), (BTreeSet<String>, bool)>,
    waiting: Vec<Waiting>,
    /// What known libraries have and the tables don't, by language and library,
    /// and the first file that uses any of it.
    #[serde(with = "strange_paths")]
    strange: BTreeMap<(Language, String), (BTreeSet<String>, String)>,
}

impl Later {
    pub(super) fn absorb(&mut self, other: Self) {
        let Self {
            constants,
            waiting,
            strange,
        } = other;
        for (name, (texts, open)) in constants {
            let known = self.constants.entry(name).or_default();
            known.0.extend(texts);
            known.1 |= open;
        }
        self.waiting.extend(waiting);
        for (name, (symbols, path)) in strange {
            self.strange
                .entry(name)
                .or_insert_with(|| (BTreeSet::new(), path))
                .0
                .extend(symbols);
        }
    }
}

#[derive(serde::Serialize)]
struct Waiting {
    language: Language,
    what: What,
    name: String,
    function: Option<&'static str>,
    place: Occurrence,
}

impl<'de> serde::Deserialize<'de> for Waiting {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        #[derive(serde::Deserialize)]
        struct Saved {
            language: Language,
            what: What,
            name: String,
            function: Option<crate::wire::Label>,
            place: Occurrence,
        }
        let Saved {
            language,
            what,
            name,
            function,
            place,
        } = serde::Deserialize::deserialize(deserializer)?;
        Ok(Self {
            language,
            what,
            name,
            function: function.map(|one| one.0),
            place,
        })
    }
}

mod strange_paths {
    use super::Language;
    use crate::wire::{Path, Relative};
    use serde::{Deserialize, Deserializer, Serializer};
    use std::collections::{BTreeMap, BTreeSet};

    type Strange = BTreeMap<(Language, String), (BTreeSet<String>, String)>;
    type Entry = ((Language, String), (BTreeSet<String>, Path));

    pub(super) fn serialize<S: Serializer>(
        strange: &Strange,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(
            strange
                .iter()
                .map(|(kind, (symbols, path))| (kind, (symbols, Relative(path)))),
        )
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Strange, D::Error> {
        Ok(Vec::<Entry>::deserialize(deserializer)?
            .into_iter()
            .map(|(kind, (symbols, path))| (kind, (symbols, path.0)))
            .collect())
    }
}

pub(super) fn finish(into: &mut Cryptography) {
    let later = std::mem::take(&mut into.shared);
    for (names, path) in later.strange.values() {
        const SHOWN: usize = 6;
        let more = names.len().saturating_sub(SHOWN);
        let shown: Vec<_> = names.iter().take(SHOWN).map(String::as_str).collect();
        let mut shown = shown.join(", ");
        if more > 0 {
            shown = format!("{shown} and {more} more");
        }
        into.missed(
            path,
            format!("uses {shown}, and what that does is not known"),
        );
    }
    // Ruby and Perl name a constant without what is around it.
    let mut short: HashMap<(Language, &str), Option<&String>> = HashMap::new();
    let last = |name: &'_ str| -> usize { name.rfind([':', '\\', '.']).map_or(0, |at| at + 1) };
    for (language, name) in later.constants.keys() {
        let entry = short.entry((*language, &name[last(name)..]));
        entry.and_modify(|one| *one = None).or_insert(Some(name));
    }
    for waiting in later.waiting {
        let Waiting {
            language,
            what,
            name,
            function,
            place,
        } = waiting;
        let exact = later.constants.get(&(language, name.clone()));
        let found = exact.or_else(|| {
            let whole = (*short.get(&(language, &name[last(&name)..]))?)?;
            later.constants.get(&(language, whole.clone()))
        });
        let Some((texts, is_open)) = found else {
            unknown(into, what, function, place);
            continue;
        };
        if *is_open || texts.is_empty() {
            unknown(into, what, function, place.clone());
        }
        for text in texts {
            told(into, what, text, function, place.clone());
        }
    }
}

/// Reports what a text asks for.
fn told(
    into: &mut Cryptography,
    what: What,
    text: &str,
    function: Option<&'static str>,
    place: Occurrence,
) {
    match what.meaning(text) {
        // Nothing at all is what the caller takes for the usual one.
        _ if text.is_empty() => unknown(into, what, function, place),
        Some(all) => {
            for algorithm in all {
                report_derived(into, what, algorithm, function, place.clone());
            }
        }
        None if text.contains(HOLE) => unknown(into, what, function, place),
        None => {
            into.missed(
                &place.location,
                format!("asks for {text}, which is not a known algorithm"),
            );
            least(into, what, function, place);
        }
    }
}

fn unknown(into: &mut Cryptography, what: What, function: Option<&'static str>, place: Occurrence) {
    // Its padding or size alone changes little, and isn't one more algorithm.
    if !matches!(what, What::Bits(_)) {
        into.missed(&place.location, CHOSEN);
    }
    least(into, what, function, place);
}

fn least(into: &mut Cryptography, what: What, function: Option<&'static str>, place: Occurrence) {
    if let Some(algorithm) = what.at_least() {
        report_derived(into, what, algorithm, function, place);
    }
}

fn report_derived(
    into: &mut Cryptography,
    what: What,
    algorithm: Algorithm,
    function: Option<&'static str>,
    place: Occurrence,
) {
    if let What::With(_, Some(iterations)) = what {
        let own = algorithm.only_function();
        into.found_with_work(
            algorithm,
            own.or(function),
            place,
            Box::new([("iterations", iterations)]),
        );
    } else {
        report(into, algorithm, function, place);
    }
}

fn report(
    into: &mut Cryptography,
    algorithm: Algorithm,
    function: Option<&'static str>,
    place: Occurrence,
) {
    let algorithm = if matches!(function, Some("sign" | "verify")) {
        algorithm.for_signature()
    } else {
        algorithm
    };
    let own = if matches!(function, Some("sign" | "verify")) {
        function
    } else {
        algorithm.only_function()
    };
    into.found(algorithm, own.or(function), place);
}

/// Where the packages of others are kept in finished apps.
fn is_dependency(path: &str) -> bool {
    const FOLDERS: &[&str] = &[
        "/vendor/",
        "/gems/",
        "/node_modules/",
        "/local/lib/perl5/",
        "/share/perl5/",
        "/share/perl/",
        "/lib/perl5/",
        "/lua_modules/",
        "/share/lua/",
        "/lualib/",
    ];
    FOLDERS.iter().any(|folder| path.contains(folder))
}

pub(super) fn read(
    into: &mut Cryptography,
    file: &File,
    marks: &Marks,
    language: Language,
    form: Form,
) -> Look {
    if language == Language::Php && is_encoded(file.bytes) {
        return Err(HIDDEN.into());
    }
    if form == Form::Blade {
        file.budget.spend(file.bytes.len()).ok_or(SPENT)?;
        page(into, file, marks, &around_blade(file.bytes));
    }
    let bytes = match form {
        Form::Blade => Cow::Owned(blade(file.bytes)),
        _ if language == Language::Php => Cow::Borrowed(phar::program(file.bytes)),
        _ => Cow::Borrowed(file.bytes),
    };
    code(into, file, marks, &bytes, language, form == Form::Page)
}

/// Reads the JavaScript of a page that has other code in it, for which there is
/// a value in its place: `var a = <?= b() ?>;`
fn page(into: &mut Cryptography, file: &File, marks: &Marks, around: &[(usize, usize)]) {
    let mut bytes = Vec::with_capacity(file.bytes.len());
    for (start, end) in around {
        let code = &file.bytes[bytes.len().min(*start)..*start];
        let blank = code.iter().enumerate().map(|(at, byte)| match (at, byte) {
            (_, b'\n') => b'\n',
            (0, _) => b'0',
            _ => b' ',
        });
        bytes.extend(blank);
        bytes.extend(&file.bytes[*start..*end]);
    }
    let around = File {
        bytes: &bytes,
        ..*file
    };
    if let Err(reason) = node::page(into, &around, marks) {
        into.missed(file.path, reason);
    }
}

/// What is outside of `{{ a }}`, `{!! a !!}`, `@php … @endphp` and `<?php … ?>`.
fn around_blade(bytes: &[u8]) -> Vec<(usize, usize)> {
    let mut around = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let pairs: [(&[u8], &[u8]); 5] = [
            (b"{{", b"}}"),
            (b"{!!", b"!!}"),
            (b"@php", b"@endphp"),
            (b"<?php", b"?>"),
            (b"<?=", b"?>"),
        ];
        let begins = |at: usize| {
            let mut pairs = pairs.iter();
            pairs.find(|(open, _)| match *open {
                b"@php" => is_php_block(&bytes[at..]),
                open => bytes[at..].starts_with(open),
            })
        };
        let found = (at..bytes.len()).find_map(|at| Some((at, begins(at)?)));
        let Some((open, (_, close))) = found else {
            around.push((at, bytes.len()));
            break;
        };
        around.push((at, open));
        let inside = bytes[open..].windows(close.len());
        let end = inside.into_iter().position(|part| part == *close);
        at = end.map_or(bytes.len(), |end| open + end + close.len());
    }
    around
}

/// Whether something is kept behind the code. The files of a phar are shown by
/// themselves, and what is wrong with their list is said there.
fn has_data(bytes: &[u8], code: &code::Code) -> bool {
    let Some(last) = code.tokens.last() else {
        return false;
    };
    let last = last.start as usize..last.end as usize;
    let mut rest = &bytes[last.end..];
    for part in [&b"("[..], b")", b";", b"?>"] {
        let start = rest.trim_ascii_start();
        rest = start.strip_prefix(part).unwrap_or(start);
    }
    bytes[last].eq_ignore_ascii_case(b"__halt_compiler")
        && !rest.trim_ascii().is_empty()
        && matches!(phar::files(bytes), (files, None) if files.is_empty())
}

/// Programs that hide PHP begin with a call to what can read it.
fn is_encoded(bytes: &[u8]) -> bool {
    let start = &bytes[..bytes.len().min(4096)];
    let marks: [&[u8]; 4] = [b"ionCube Loader", b"_il_exec", b"@Zend;", b"sg_load("];
    marks.iter().any(|mark| contains(start, mark))
}

/// Whether `@php` begins here, and not `@php(…)` or a longer name.
fn is_php_block(rest: &[u8]) -> bool {
    rest.strip_prefix(b"@php").is_some_and(|rest| {
        let spaces = rest.iter().take_while(|byte| **byte == b' ').count();
        !rest.first().is_some_and(u8::is_ascii_alphanumeric) && rest.get(spaces) != Some(&b'(')
    })
}

/// The brackets of each `@name(…)`. There can be many others.
fn brackets(bytes: &[u8]) -> Vec<(u32, u32)> {
    let mut pairs: Vec<(u32, u32)> = Vec::new();
    // Those that are still open, and how many were open around each.
    let mut open: Vec<(u32, u32)> = Vec::new();
    let mut depth = 0_u32;
    for (at, byte) in (0_u32..).zip(bytes) {
        match byte {
            b'(' => {
                let before = bytes[..at as usize].trim_ascii_end();
                let letters = before.iter().rev();
                let word = letters.take_while(|b| b.is_ascii_alphabetic()).count();
                if word > 0 && before[..before.len() - word].last() == Some(&b'@') {
                    open.push((pairs.len() as u32, depth));
                    pairs.push((at, 0));
                }
                depth += 1;
            }
            b')' => {
                depth = depth.saturating_sub(1);
                if let Some((pair, _)) = open.pop_if(|(_, around)| *around == depth) {
                    pairs[pair as usize].1 = at;
                }
            }
            _ => {}
        }
    }
    pairs
}

/// The PHP in a template, at the lines where it is: `{{ a }}`, `{!! a !!}`,
/// `@if (a)`, `@php … @endphp` and `<x-name :b="a">`.
fn blade(bytes: &[u8]) -> Vec<u8> {
    let mut out: Vec<u8> = b"<?php ".to_vec();
    let blank = |from: usize, to: usize, out: &mut Vec<u8>| {
        out.extend(bytes[from..to].iter().map(|byte| match byte {
            b'\n' => b'\n',
            _ => b' ',
        }));
    };
    let find = |from: usize, end: &[u8]| {
        let rest = &bytes[from..];
        rest.windows(end.len()).position(|part| part == end)
    };
    let pairs = brackets(bytes);
    let mut is_component = false;
    let mut at = 0;
    while at < bytes.len() {
        let rest = &bytes[at..];
        const PAIRS: &[(&[u8], &[u8], bool)] = &[
            (b"{{--", b"--}}", false),
            (b"{{{", b"}}}", true),
            (b"{{", b"}}", true),
            (b"{!!", b"!!}", true),
            (b"@php", b"@endphp", true),
            (b"<?php", b"?>", true),
            (b"<?=", b"?>", true),
        ];
        let pair = PAIRS.iter().find(|(begin, ..)| match *begin {
            b"@php" => is_php_block(rest),
            begin => rest.starts_with(begin),
        });
        if let Some((begin, end, is_code)) = pair {
            let from = at + begin.len();
            let length = find(from, end);
            let to = length.map_or(bytes.len(), |length| from + length);
            out.push(b';');
            if *is_code && length.is_some() {
                out.extend(&bytes[from..to]);
            } else {
                blank(from, to, &mut out);
            }
            out.push(b';');
            at = (to + end.len()).min(bytes.len());
            continue;
        }
        // The brackets of `@name(…)`, as far as they fit together.
        let word = rest[1..]
            .iter()
            .take_while(|b| b.is_ascii_alphabetic())
            .count();
        if rest[0] == b'@' && word > 0 {
            let space = rest[1 + word..].iter().take_while(|b| **b == b' ').count();
            let open = at + 1 + word + space;
            let pair = pairs.binary_search_by_key(&(open as u32), |pair| pair.0);
            let end = pair.map_or(0, |pair| pairs[pair].1) as usize;
            if end > open {
                // `@foreach ($a as $b)` is no value by itself.
                out.extend(match &rest[1..1 + word] {
                    b"foreach" | b"forelse" => &b";foreach"[..],
                    b"for" => b";for",
                    _ => b";a",
                });
                out.extend(&bytes[open..=end]);
                out.push(b';');
                at = end + 1;
                continue;
            }
        }
        // Components take values of PHP, and other elements those of JavaScript.
        match rest[0] {
            b'<' => {
                let begins: [&[u8]; 3] = [b"<x-", b"<x:", b"<livewire:"];
                is_component = begins.iter().any(|begin| rest.starts_with(begin));
            }
            b'>' => is_component = false,
            b':' if is_component && at > 0 && bytes[at - 1].is_ascii_whitespace() => {
                let is_name = |b: &&u8| b.is_ascii_alphanumeric() || b"-_.".contains(b);
                let equals = 1 + rest[1..].iter().take_while(is_name).count();
                let quote = rest.get(equals + 1).copied();
                let quote = quote.filter(|b| rest[equals] == b'=' && b"\"'".contains(b));
                let from = at + equals + 2;
                if let Some(length) = quote.and_then(|quote| find(from, &[quote])) {
                    out.push(b';');
                    out.extend(&bytes[from..from + length]);
                    out.push(b';');
                    at = from + length + 1;
                    continue;
                }
            }
            _ => {}
        }
        blank(at, at + 1, &mut out);
        at += 1;
    }
    out
}

fn code(
    into: &mut Cryptography,
    file: &File,
    marks: &Marks,
    bytes: &[u8],
    language: Language,
    is_page: bool,
) -> Look {
    let (path, budget) = (file.path, file.budget);
    // Ruby and Perl have no other end of a line than `\n`.
    let ended = match language {
        Language::Php | Language::Lua => ended(bytes),
        Language::Ruby | Language::Perl => bytes.into(),
    };
    let bytes = &*ended;
    let code = code::read(bytes, language, is_page, budget)?;
    use super::linux_kernel::source_code as kernel;
    if kernel::interested(bytes) {
        let tokens = code.tokens.iter().map(|token| {
            let Some(raw) = bytes
                .get(token.start as usize..token.end as usize)
                .and_then(|raw| std::str::from_utf8(raw).ok())
            else {
                return kernel::Token::Other;
            };
            match token.kind {
                code::Kind::Name | code::Kind::Variable => kernel::Token::Word(raw),
                code::Kind::Number => kernel::number(raw),
                code::Kind::Sign | code::Kind::Open | code::Kind::Close => kernel::Token::Sign(raw),
                code::Kind::End => kernel::Token::End,
                code::Kind::Text => kernel::Token::Text(raw),
                _ => kernel::Token::Other,
            }
        });
        kernel::look(into, file, tokens, usize::from(language == Language::Perl))?;
    }
    for &reason in &code.missed {
        into.missed(path, reason);
    }
    if is_page {
        page(into, file, marks, &code.page);
    }
    if language == Language::Php && has_data(bytes, &code) {
        into.missed(path, "has data behind its code that was not read");
    }
    let program = Program::new(bytes, &code, language, budget, table::is_library).ok_or(SPENT)?;
    let evidence = match is_dependency(path) {
        true => Evidence::DependencyCall,
        false => Evidence::OwnCall,
    };
    let mut reader = Reader {
        into,
        file,
        path,
        program: &program,
        lines: bytes
            .iter()
            .enumerate()
            .filter(|(_, byte)| **byte == b'\n')
            .map(|(at, _)| at)
            .collect(),
        // A line in front was added to a template, but no more lines.
        evidence,
        imported: HashMap::new(),
        used: BTreeSet::new(),
        has_clients: checks::has_clients(language, bytes),
    };
    reader.imports();
    let mut contexts = program::ruby_context::Contexts::default();
    for index in 0..program.count() {
        if budget.spend(1).is_none() {
            break;
        }
        let mut uses = Vec::new();
        program.visit(index, &mut |found| uses.push(found));
        for found in uses {
            reader.used(&found);
        }
        if program.reads_generators() {
            if let Some((api, call)) = program.named_generator(index) {
                reader.generator(api, call);
            }
        }
        if language == Language::Ruby {
            use program::ruby_context::CONTEXT;
            match contexts.read(&program, index, |root| reader.is_own(CONTEXT, "new", root)) {
                SourceCall::Resolved(groups) => {
                    let place = reader.place(index + 2, reader.symbol(CONTEXT, "ecdh_curves="));
                    for group in groups {
                        reader.into.found(group, Some("tls-offer"), place.clone());
                    }
                }
                SourceCall::Unresolved(reason) => reader.into.missed(path, reason),
                SourceCall::Unrelated => {}
            }
        }
        reader.word(index);
        reader.checks(index);
        reader.quoted(index);
        reader.loads(index);
    }
    if language == Language::Ruby {
        for index in 0..program.shape.functions.len() as u32 {
            if budget.spend(1).is_none() {
                break;
            }
            if let Some((api, call)) = program.ruby_returned_generator(index) {
                reader.generator(api, call);
            }
        }
    }
    reader.modules();
    reader.constants();
    if budget.is_spent() {
        reader.into.missed(path, SPENT);
    }
    Ok(())
}

struct PhpKeyOptions {
    kind: &'static str,
    bits: Option<(u32, u32)>,
    curve: Option<(u32, u32)>,
}

struct Reader<'a, 'b> {
    into: &'a mut Cryptography,
    file: &'a File<'a>,
    path: &'a str,
    program: &'a Program<'b>,
    /// Where each line ends.
    lines: Vec<usize>,
    evidence: Evidence,
    /// The functions that Perl takes from its modules by name.
    imported: HashMap<&'a str, &'a str>,
    /// The modules of which something was seen.
    used: BTreeSet<String>,
    /// The file names what `verify` can be a setting of.
    has_clients: bool,
}

impl Reader<'_, '_> {
    fn generator(&mut self, api: &str, call: u32) {
        let place = self.place(call, api.to_owned());
        self.into.found(MT19937, None, place);
    }

    fn place(&self, token: u32, symbol: String) -> Occurrence {
        let line = self
            .lines
            .partition_point(|end| *end < self.program.start(token));
        Occurrence {
            evidence: self.evidence,
            location: self.path.to_owned(),
            line: Some(line as u32 + 1),
            symbol,
            caller: self.program.caller(token),
            source: None,
        }
    }

    /// `use Digest::MD5 qw(md5_hex);`
    fn imports(&mut self) {
        let program = self.program;
        if program.language != Language::Perl {
            return;
        }
        for (index, module) in &program.shape.modules {
            let end = program.value_end(*index).max(index + 2);
            let mut at = index + 2;
            while at < end + 200 && at < program.count() && program.text(at) != b";" {
                if program.budget.spend(1).is_none() {
                    return;
                }
                if let Some(name) = program.fixed(at) {
                    self.imported.insert(name, module);
                }
                at += 1;
            }
        }
    }

    /// Whether the file has a function or class of this name itself.
    fn is_own(&self, class: &str, name: &str, token: u32) -> bool {
        let program = self.program;
        let shape = &program.shape;
        match (class, program.language) {
            ("", Language::Php) => program.php_owns_call(name, token),
            ("", _) => program.has_function(name),
            (class, Language::Ruby) => {
                let first = class.split("::").next().unwrap_or(class);
                // `::Digest` is the one outside of all.
                let is_outer = program.before(token) == b"::";
                let mut around = program.class(token).filter(|_| !is_outer);
                while let Some(outer) = around {
                    if shape.has_class(Language::Ruby, &format!("{outer}::{first}")) {
                        return true;
                    }
                    around = outer.rsplit_once("::").map(|(outer, _)| outer);
                }
                // One that only adds to a library is not another.
                shape.has_class(Language::Ruby, class) && !table::is_library(Language::Ruby, class)
            }
            (class, language) => shape.has_class(language, class),
        }
    }

    /// The row for something that is called.
    fn row(&mut self, found: &Use) -> Option<(String, &'static Row)> {
        let language = self.program.language;
        let name = &*found.name;
        // Every object of Ruby has these.
        if language == Language::Ruby && name.ends_with("_eval") {
            let is_own = self.program.has_function(name);
            let row = table::find(language, "", name).filter(|_| !is_own);
            return Some((String::new(), row?));
        }
        let Some(class) = &found.class else {
            return Some((String::new(), table::find(language, "?", name)?));
        };
        if self.is_own(class, name, found.token) {
            return None;
        }
        let budget = self.program.budget;
        if !class.is_empty() {
            // What is included is used without its name.
            let included = (language == Language::Ruby).then(|| {
                let modules = self.program.shape.modules.iter();
                let modules = modules.take_while(|_| budget.spend(LOOK).is_some());
                let names = modules.filter(|(_, name)| name.starts_with(char::is_uppercase));
                names.map(|(_, module)| format!("{module}::{class}"))
            });
            let included = included.into_iter().flatten();
            // `Digest` is another one behind `include OpenSSL`, but not every class
            // is one of what is included.
            let is_known = table::is_library(language, class);
            let included = included.filter(|class| {
                let row = table::find(language, class, name);
                row.is_some_and(|row| !is_known || !row.0.contains('*'))
            });
            for class in included.chain([class.clone()]) {
                let is_one = match class == *found.class.as_deref().unwrap_or_default() {
                    true => table::is_library(language, &class),
                    // Much that has nothing to do with it is asked for beside it.
                    false => table::find(language, &class, name).is_some(),
                };
                if is_one {
                    self.used.insert(class.clone());
                    let row = table::find(language, &class, name);
                    // What it does was said when it was made.
                    if row.is_none() && !found.is_made && !name.is_empty() {
                        self.strange(&class, name);
                    }
                    return Some((class, row?));
                }
            }
            return None;
        }
        if let Some(row) = table::find(language, "", name) {
            return Some((String::new(), row));
        }
        match language {
            Language::Perl => {
                let row = match self.imported.get(name) {
                    Some(module) => table::find(language, module, name).map(|row| (*module, row)),
                    None => None,
                };
                let (module, row) = row.or_else(|| {
                    let modules = self.program.shape.modules.iter();
                    let mut modules = modules.take_while(|_| budget.spend(LOOK).is_some());
                    modules.find_map(|(_, module)| {
                        let row = table::find(language, module, name)?;
                        let is_sure = !row.1.is_empty() || table::is_exported(module, name);
                        is_sure.then_some((&**module, row))
                    })
                })?;
                self.used.insert(module.to_owned());
                Some((module.to_owned(), row))
            }
            Language::Php if is_start(name, "openssl_") => {
                self.strange("", name);
                None
            }
            _ => None,
        }
    }

    /// Something of a known library that has no row.
    fn strange(&mut self, class: &str, name: &str) {
        let language = self.program.language;
        if !class.is_empty() && !table::is_strange(language, class, name) {
            return;
        }
        let symbol = self.symbol(class, name);
        let library = class.split(['\\', ':', '.']).next().unwrap_or_default();
        if !self.into.keep(symbol.len() + self.path.len()) {
            return self
                .into
                .missed(self.path, "uses more of a library than is kept");
        }
        let all = &mut self.into.shared.strange;
        let entry = all.entry((language, library.to_owned()));
        let (names, _) = entry.or_insert_with(|| (BTreeSet::new(), self.path.to_owned()));
        names.insert(symbol);
    }

    fn symbol(&self, class: &str, name: &str) -> String {
        match (class, self.program.language) {
            ("", _) => name.to_owned(),
            (class, _) if name.is_empty() => class.to_owned(),
            (class, Language::Php) if name == "new" => format!("new {class}"),
            (class, Language::Php | Language::Perl) => format!("{class}::{name}"),
            (class, _) => format!("{class}.{name}"),
        }
    }

    fn used(&mut self, found: &Use) {
        if self.program.budget.spend(64).is_none() {
            return;
        }
        if let Some(found) = self.sent(found) {
            return self.used(&found);
        }
        self.connects(found);
        let Some((class, row)) = self.row(found) else {
            // `kong.md5(a)`
            let is_shared = self.program.language == Language::Lua
                && found.class.as_ref().is_some_and(|class| !class.is_empty())
                && self.program.is_shared(found.token);
            if is_shared && table::is_digest(&found.name) {
                self.nobody(&found.name);
            }
            return;
        };
        let inputs: &[Given] = match (self.program.language, class.as_str(), found.name.as_str()) {
            (Language::Php, "", "openssl_encrypt" | "openssl_decrypt") => &[
                Given::At(2),
                Given::At(4),
                Given::Key("passphrase"),
                Given::Key("iv"),
            ],
            (Language::Php, "", "hash_hmac" | "hash_hmac_file") => {
                &[Given::At(2), Given::Key("key")]
            }
            (Language::Php, "", "hash_pbkdf2") => &[
                Given::At(1),
                Given::At(2),
                Given::Key("password"),
                Given::Key("salt"),
            ],
            (Language::Ruby, "OpenSSL::HMAC", "digest" | "hexdigest" | "new") => &[Given::At(1)],
            (Language::Ruby, "OpenSSL::PKCS5", "pbkdf2_hmac" | "pbkdf2_hmac_sha1") => {
                &[Given::At(0), Given::At(1)]
            }
            (Language::Ruby, "OpenSSL::KDF", "pbkdf2_hmac" | "scrypt") => {
                &[Given::At(0), Given::Key("salt")]
            }
            _ => &[],
        };
        for input in inputs {
            if let Some((from, to)) = self.argument(*input, found, 0) {
                if let Some((api, call)) = self
                    .program
                    .generator_reaches(self.program.value_of(from, to), found.token)
                {
                    self.generator(api, call);
                }
            }
        }
        // A class that is only named says no more than its name.
        let is_told = matches!(
            row.2,
            Ask::Is(_) | Ask::All(_) | Ask::DigestByName | Ask::CipherByName | Ask::TokenByName
        );
        if found.name.is_empty() && !(is_told && row.1.is_empty()) {
            return;
        }
        if table::reflects(&found.name) {
            return;
        }
        // It was reported when it was made: `OpenSSL::Digest.new("SHA256").digest(a)`.
        let is_same = match row.2 {
            Ask::Is(_) | Ask::All(_) | Ask::Tls | Ask::Ssh | Ask::DigestByName => row.1.is_empty(),
            Ask::Hash(..) | Ask::Hmac(..) | Ask::Cipher(..) => {
                self.program.language != Language::Php
            }
            _ => false,
        };
        if found.is_made && is_same {
            return;
        }
        let place = self.place(found.last, self.symbol(&class, &found.name));
        // The last part of the name of a class can be that of an algorithm.
        let by_name = match row.2 {
            Ask::DigestByName => What::Digest,
            Ask::CipherByName => What::Bare,
            Ask::TokenByName => What::Token,
            _ => return self.ask(row.2, row.3, found, 0, place),
        };
        let name = class.rsplit([':', '\\']).next().unwrap_or(&class);
        // `rescue OpenSSL::Digest::DigestError`
        if found.name.is_empty() && by_name.meaning(name).is_none() {
            return;
        }
        told(self.into, by_name, name, row.3, place);
    }

    /// Something that opens a connection to an address, or that isn't known.
    fn connects(&mut self, found: &Use) {
        let (language, name) = (self.program.language, &*found.name);
        let class = found.class.as_deref();
        // `get("https://…")`, which Perl takes from its module.
        let class = match (class, language) {
            (Some(""), Language::Perl) => {
                let modules = self.program.shape.modules.iter().take(200);
                let mut modules = modules.map(|(_, module)| &**module);
                let module = modules.find(|of| {
                    connections::has_functions(of)
                        && connections::opens(language, of, name).is_some()
                });
                module.or(class)
            }
            _ => class,
        };
        if let Some(class) = class {
            if self.is_own(class, name, found.token) {
                return;
            }
            if let Some(how) = connections::opens(language, class, name) {
                for address in self.program.addresses(how, found) {
                    match address {
                        Address::Plain => {}
                        Address::Tls => {
                            let place = self.place(found.last, self.symbol(class, name));
                            self.into.found(tls(), None, place);
                        }
                        Address::Open => self.into.missed(self.path, ADDRESS),
                    }
                }
                return;
            }
        }
        // A function of the file, or a class that does something else.
        let is_unknown =
            class.is_none_or(|class| !class.is_empty() && !table::is_library(language, class));
        if is_unknown && connections::is_asking(name) && !found.arguments.is_empty() {
            let addresses = self.program.addresses(connections::How::First, found);
            if addresses.contains(&Address::Tls) {
                self.into.missed(self.path, HANDED);
            }
        }
    }

    /// What `a.send(:b, c)` and `a.method(:b)` of Ruby call.
    fn sent(&mut self, found: &Use) -> Option<Use> {
        const SENDS: &[&str] = &["send", "public_send", "__send__", "method"];
        if self.program.language != Language::Ruby || !SENDS.contains(&&*found.name) {
            return None;
        }
        let (from, to) = *found.arguments.first()?;
        let name = self.program.fixed(from).filter(|_| to == from + 1)?;
        if SENDS.contains(&name) {
            return None;
        }
        let sent = Use {
            class: found.class.clone(),
            name: name.to_owned(),
            token: found.token,
            last: found.last,
            arguments: found.arguments[1..].to_vec(),
            is_made: found.is_made,
        };
        let is_known = self.program.has_function(name) || self.row(&sent).is_some();
        if !is_known && table::is_digest(name) {
            self.nobody(name);
        }
        Some(sent)
    }

    /// Something that digests, of which it isn't known what has it.
    fn nobody(&mut self, name: &str) {
        let reason = format!("calls {name}, and what that is was not found");
        self.into.missed(self.path, reason);
    }

    /// What is given at one place, or by one name.
    fn argument(&self, given: Given, found: &Use, skip: usize) -> Option<(u32, u32)> {
        let program = self.program;
        let own = |(from, to): (u32, u32)| {
            // `hash(algo: "md5", data: $a)`
            let has_name = matches!(program.language, Language::Php | Language::Ruby)
                && program.kind(from) == Some(Kind::Name)
                && program.text(from + 1) == b":"
                && from + 2 < to;
            has_name.then(|| (program.text(from), (from + 2, to)))
        };
        match given {
            Given::At(at) => {
                let positional = found.arguments.get(at + skip).copied();
                if let Some(range) = positional.filter(|range| own(*range).is_none()) {
                    return Some(range);
                }
                if program.language != Language::Php {
                    return None;
                }
                const NAMES: &[&[u8]] = &[
                    b"algo",
                    b"algorithm",
                    b"cipher_algo",
                    b"digest_algo",
                    b"alg",
                    b"options",
                    b"padding",
                    b"url",
                    b"filename",
                ];
                let mut all = found.arguments.iter().filter_map(|range| own(*range));
                all.find(|(name, _)| NAMES.contains(name))
                    .map(|(_, range)| range)
            }
            Given::Key(key) => {
                let (key, plural) = match key.strip_suffix('*') {
                    Some(key) => (key, Some(format!("{key}s"))),
                    None => (key, None),
                };
                let (from, to) = (found.arguments.first()?.0, found.arguments.last()?.1);
                let keys = [Some(key.to_owned()), plural];
                for key in keys.into_iter().flatten() {
                    if let Some(range) = self.option(from, to, &key) {
                        return Some(range);
                    }
                }
                // All in one list: `new({ a = b })`.
                for (from, to) in &found.arguments {
                    for value in program.value_of(*from, *to).known {
                        let Value::List(from, to) = value else {
                            continue;
                        };
                        if let Some(range) = self.option(from, to, key) {
                            return Some(range);
                        }
                    }
                }
                None
            }
        }
    }

    /// Whether what is looked for by a name could be in options that the file
    /// doesn't show: `JWT.decode(token, key, true, options)`, `new(**given)`.
    fn has_options(&self, given: Given, found: &Use) -> bool {
        let (Given::Key(_), Some((from, to))) = (given, found.arguments.last()) else {
            return false;
        };
        let first = self.program.text(*from);
        if matches!(first, b"**" | b"%" | b"@_") || first.starts_with(b"%") {
            return true;
        }
        let names = (*from..*to).take(20).map(|at| self.program.text(at));
        let is_like = |name: &[u8]| {
            let small = name.to_ascii_lowercase();
            let words: [&[u8]; 6] = [b"opt", b"param", b"arg", b"conf", b"setting", b"header"];
            words.iter().any(|word| contains(&small, word))
        };
        let mut names = names;
        names.any(is_like) && self.program.value_of(*from, *to).open
    }

    /// Keys of Perl can have a line in front.
    fn option(&self, from: u32, to: u32, key: &str) -> Option<(u32, u32)> {
        let found = self.program.option(from, to, key).0;
        found.or_else(|| self.program.option(from, to, &format!("-{key}")).0)
    }

    fn ask(
        &mut self,
        ask: Ask,
        function: Option<&'static str>,
        found: &Use,
        skip: usize,
        place: Occurrence,
    ) {
        let iterations = match (self.program.language, place.symbol.as_str()) {
            (Language::Php, "hash_pbkdf2" | "openssl_pbkdf2") => Some(Given::At(3)),
            (Language::Ruby, "OpenSSL::PKCS5.pbkdf2_hmac" | "OpenSSL::PKCS5.pbkdf2_hmac_sha1") => {
                Some(Given::At(2))
            }
            (Language::Ruby, "OpenSSL::KDF.pbkdf2_hmac") => Some(Given::Key("iterations")),
            _ => None,
        }
        .map(|given| {
            if self.has_spread(found) {
                WorkValue::AtRuntime
            } else {
                let range = if self.program.language == Language::Php {
                    self.argument(Given::Key("iterations"), found, skip)
                        .or_else(|| {
                            found
                                .arguments
                                .get(3 + skip)
                                .copied()
                                .filter(|(from, _)| self.program.text(from + 1) != b":")
                        })
                } else {
                    self.argument(given, found, skip)
                };
                self.work_number(range)
            }
        });
        let mut look = |what: What, given: Given, usual: Option<&str>| {
            let range = self.argument(given, found, skip);
            // One in options that come from elsewhere isn't the usual one.
            let is_hidden = range.is_none() && self.has_options(given, found);
            let usual = usual.filter(|usual| usual.is_empty() || !is_hidden);
            self.text(what, range, usual, function, place.clone());
        };
        match ask {
            Ask::Nothing => {}
            Ask::Is(name) => {
                let work = self.ruby_work(&place.symbol, found, skip);
                let algorithm = one(name);
                self.into.found_with_work(
                    algorithm,
                    algorithm.only_function().or(function),
                    place,
                    work,
                );
            }
            Ask::All(names) => {
                for name in names {
                    report_derived(
                        self.into,
                        What::With(name, iterations.filter(|_| *name == "PBKDF2")),
                        one(name),
                        function,
                        place.clone(),
                    );
                }
            }
            Ask::Hash(given, usual) => look(What::Digest, given, usual),
            Ask::Hmac(given, usual) => look(What::Mac, given, usual),
            Ask::Cipher(given, usual) => look(What::Cipher, given, usual),
            Ask::Derive(name, given, usual) => look(What::With(name, iterations), given, usual),
            Ask::SignedBy(name, given, usual) => look(What::And(name), given, usual),
            Ask::Signature(given, usual) => {
                look(What::Digest, given, usual);
                self.into.missed(self.path, KEY_DECIDES);
            }
            Ask::Token(given, usual) => look(What::Token, given, usual),
            Ask::Kind(given) => self.kind(given, found, skip, function, place),
            Ask::Curve(given) => {
                // Without one it only holds a key that comes from elsewhere.
                match self.argument(given, found, skip) {
                    Some(range) if self.is_named(range) => {
                        self.text(What::Curve, Some(range), None, function, place);
                    }
                    _ => report(self.into, one("EC"), function, place),
                }
            }
            Ask::Sized(name, given) => look(What::Bits(name), given, Some("")),
            Ask::Bytes(name, given) => {
                let range = self.argument(given, found, skip);
                let bits = range.and_then(|(from, _)| self.program.number(from));
                let bits = bits.and_then(|bytes| i32::try_from(bytes.checked_mul(8)?).ok());
                report(
                    self.into,
                    one(name).with(bits.and_then(size)),
                    function,
                    place,
                );
            }
            Ask::Padding(given, usual) => {
                let range = self.argument(given, found, skip);
                if range.is_none() {
                    report(self.into, one(usual), function, place);
                } else {
                    self.text(What::Padding, range, None, function, place);
                }
            }
            Ask::Mode(cipher, given, usual) => {
                let first = found.arguments.get(skip).copied();
                let bits = first.and_then(|(from, _)| {
                    let bits = self
                        .program
                        .number(from)
                        .and_then(|n| i32::try_from(n).ok())?;
                    size(bits)
                });
                let range = self.argument(given, found, skip);
                self.text(What::Mode(cipher, bits), range, usual, function, place);
            }
            Ask::Bare(given, mode) => {
                let mode = mode.map(|mode| self.argument(mode, found, skip));
                let what = match mode {
                    None => What::Bare,
                    Some(range) => {
                        let known = range.map(|(from, to)| self.program.value_of(from, to));
                        let mut modes = known.iter().flat_map(|values| &values.known);
                        let mode = modes.find_map(|value| match value {
                            Value::Text(name) | Value::Name(name) => names::mode(name),
                            _ => None,
                        });
                        mode.map_or(What::Bare, What::In)
                    }
                };
                let range = self.argument(given, found, skip);
                self.text(what, range, None, function, place);
            }
            Ask::In(given, mode) => {
                let range = self.argument(given, found, skip);
                self.text(What::In(mode), range, None, function, place);
            }
            Ask::DigestByName | Ask::TokenByName | Ask::CipherByName => {}
            Ask::Password(given) => self.password(given, found, skip, place),
            Ask::KeyOptions(given) => self.key_options(given, found, skip, function, place),
            Ask::Tls => {
                self.into.found(tls(), None, place);
            }
            Ask::Ssh => {
                self.into.found(ssh(), None, place);
            }
            Ask::Call(given) => self.call(given, found, skip, place),
            Ask::Sodium => {
                let name = found.name.to_ascii_lowercase();
                let name = name.strip_prefix("sodium_").unwrap_or(&name);
                let name = name.strip_prefix("crypto_").unwrap_or(name);
                match table::sodium(name) {
                    Some((ask, function)) => self.ask(ask, function, found, skip, place),
                    None => self.strange("", &found.name),
                }
            }
            Ask::Later => self.into.missed(self.path, SETTINGS),
            Ask::ByKey => {
                // An empty one gets its key later.
                if found.name != "new" || !found.arguments.is_empty() {
                    self.into.missed(self.path, KEY_DECIDES);
                }
            }
            Ask::Hidden => self.into.missed(self.path, HIDDEN),
            Ask::Compiled => {
                if self.program.language == Language::Php && found.name.eq_ignore_ascii_case("cdef")
                {
                    self.php_openssl(found);
                }
                self.into.missed(self.path, COMPILED)
            }
            Ask::CompiledByName => {
                if table::is_compiled(&found.name) {
                    self.into.missed(self.path, COMPILED);
                }
            }
            Ask::Setting => {
                let first = self.argument(Given::At(0), found, skip);
                let name = first.and_then(|(from, _)| self.program.fixed(from));
                if name == Some("session.hash_function") {
                    let given = self.argument(Given::At(1), found, skip);
                    self.text(What::Session, given, None, function, place);
                }
            }
            Ask::Loads => {
                if let Some(range) = self.argument(Given::At(0), found, skip) {
                    self.other_file(range);
                }
            }
            Ask::Command(at) => {
                let all = found.arguments.get(at.saturating_add(skip)..);
                let one = all.map_or(&[][..], |all| &all[..all.len().min(1)]);
                self.command(one, found.last, &place);
            }
            Ask::Words(at) => {
                let all = found.arguments.get(at + skip..).unwrap_or_default();
                self.command(all, found.last, &place);
            }
            Ask::Pipe => self.pipe(found, &place),
            Ask::Runs => {
                // `eval { … }` of Perl only catches what goes wrong.
                let first = self.argument(Given::At(0), found, skip);
                // The code that stands behind it was read.
                let is_ruby = self.program.language == Language::Ruby;
                let is_given =
                    first.is_none_or(|(from, _)| matches!(self.program.text(from), b"&" | b"**"));
                if is_ruby && is_given {
                    return;
                }
                let is_block = first.is_some_and(|(from, _)| self.program.is_open(from, b"{"))
                    || self.program.is_open(found.last + 1, b"{");
                let program = self.program;
                let values = first.map(|(from, to)| program.value_of(from, to));
                let is_plain = values.is_some_and(|values| {
                    !values.open
                        && values.known.iter().all(|value| {
                            matches!(value, Value::Text(text)
                                if program.budget.spend(text.len()).is_some() && is_harmless(text))
                        })
                });
                if !is_block && !is_plain {
                    self.into.missed(self.path, RUNS);
                }
            }
        }
    }

    fn php_openssl(&mut self, found: &Use) {
        // Only an immediate FFI::cdef(..., "libcrypto.so.3")->EVP_*_fetch(...)
        // identifies both the provider and the operation in this expression.
        let program = &self.program;
        let Some(&(library, end)) = found.arguments.get(1) else {
            return;
        };
        if program.next(library) != end
            || !matches!(
                program.fixed(library),
                Some(
                    "libcrypto.so.3" | "libcrypto.so" | "libcrypto.3.dylib" | "libcrypto-3-x64.dll"
                )
            )
        {
            return;
        }
        let open = found.last + 1;
        if !program.is_open(open, b"(") {
            return;
        }
        let arrow = program.next(open);
        if program.text(arrow) != b"->" || !program.is_open(arrow + 2, b"(") {
            return;
        }
        let api = match program.text(arrow + 1) {
            b"EVP_KEM_fetch" => "EVP_KEM_fetch",
            b"EVP_SIGNATURE_fetch" => "EVP_SIGNATURE_fetch",
            b"EVP_KEYMGMT_fetch" => "EVP_KEYMGMT_fetch",
            b"EVP_PKEY_CTX_new_from_name" => "EVP_PKEY_CTX_new_from_name",
            _ => return,
        };
        let args = program.parts(arrow + 3, program.pair(arrow + 2));
        let Some(&(at, end)) = args.get(1) else {
            return;
        };
        if program.next(at) != end {
            return;
        }
        let Some(name) = program.fixed(at).filter(|name| name.len() <= 48) else {
            return;
        };
        let Some(algorithm) = super::algorithms::newer_name(name) else {
            return;
        };
        if !matches!(algorithm.family, Some("ML-KEM" | "ML-DSA" | "SLH-DSA"))
            || api == "EVP_KEM_fetch" && algorithm.family != Some("ML-KEM")
            || api == "EVP_SIGNATURE_fetch" && algorithm.family == Some("ML-KEM")
        {
            return;
        }
        let place = self.place(arrow + 1, api.to_owned());
        self.into.found(algorithm, None, place);
    }

    /// A program that is run, by its whole command or by its words.
    fn command(&mut self, given: &[(u32, u32)], token: u32, place: &Occurrence) {
        let program = self.program;
        let mut words: Vec<(u32, u32)> = Vec::new();
        for (from, to) in given {
            // `chdir: a`, and what else says how it is run.
            let is_option = program.language != Language::Php
                && (program.find_sign(*from, *to, b"=>").is_some()
                    || program.text(from + 1) == b":" && program.kind(*from) == Some(Kind::Name));
            let values = program.value_of(*from, *to);
            match values.known.first() {
                _ if is_option => {}
                Some(Value::List(from, to)) if !values.open && values.known.len() == 1 => {
                    let parts = program.parts(*from, *to);
                    // The settings of the program: `{"A" => "b"}`
                    let mut parts_of = parts.iter();
                    if !parts_of.any(|(from, to)| program.find_sign(*from, *to, b"=>").is_some()) {
                        words.extend(parts.into_iter().take(1_000));
                    }
                }
                _ => words.push((*from, *to)),
            }
        }
        let is_whole = words.len() == 1 && given.len() == 1;
        let mut commands = Vec::new();
        if let ([(from, to)], true) = (&*words, is_whole) {
            let values = program.value_of(*from, *to);
            commands = self.texts(values);
        } else if !words.is_empty() {
            let mut whole = String::new();
            for (from, to) in words {
                let values = program.value_of(from, to);
                let word = match values.known.first() {
                    Some(Value::Text(text)) if !values.open && values.known.len() == 1 => {
                        text.replace('\'', "'\\''")
                    }
                    _ => HOLE.to_string(),
                };
                whole.push_str(&format!("'{word}' "));
            }
            commands.push(whole);
        }
        if commands.is_empty() {
            self.into.missed(self.path, COMMAND);
        }
        self.run(&commands, token, place.caller.clone());
    }

    /// The texts that a command can be. It is said if there can be others.
    fn texts(&mut self, values: Values) -> Vec<String> {
        let mut is_open = values.open;
        let mut texts = Vec::new();
        for value in values.known {
            match value {
                Value::Text(text) => texts.push(text),
                _ => is_open = true,
            }
        }
        if is_open && !texts.is_empty() {
            self.into.missed(self.path, COMMAND);
        }
        texts
    }

    fn run(&mut self, commands: &[String], token: u32, caller: Option<String>) {
        let place = self.place(token, String::new());
        let line = place.line.unwrap_or(1);
        for command in commands {
            settings::command(self.into, self.file, command, line, caller.clone());
        }
    }

    /// `` `ls` ``
    fn quoted(&mut self, index: u32) {
        if let Some(values) = self.program.command(index) {
            let commands = self.texts(values);
            if commands.is_empty() {
                self.into.missed(self.path, COMMAND);
            }
            let caller = self.program.caller(index);
            self.run(&commands, index, caller);
        }
    }

    /// `open(F, "ls |")`, `open(F, "-|", "ls", "-l")` and `open("| ls")`
    fn pipe(&mut self, found: &Use, place: &Occurrence) {
        let is_perl = self.program.language == Language::Perl;
        let all = found.arguments.get(usize::from(is_perl)..);
        let Some([first, rest @ ..]) = all else {
            return;
        };
        for value in self.program.value_of(first.0, first.1).known {
            let Value::Text(text) = value else { continue };
            let text = text.trim();
            match text.strip_prefix('|').or_else(|| text.strip_suffix('|')) {
                None => {}
                // It runs itself once more.
                Some("-") if rest.is_empty() => {}
                Some("-") => self.command(rest, found.last, place),
                Some(command) if is_perl || text.starts_with('|') => {
                    self.run(&[command.to_owned()], found.last, place.caller.clone());
                }
                Some(_) => {}
            }
        }
    }

    /// `include $a;` of PHP, `do $a;` and `require $a;` of Perl.
    fn loads(&mut self, index: u32) {
        let program = self.program;
        if program.kind(index) != Some(Kind::Name) || program.is_member(index) {
            return;
        }
        let loads = match program.language {
            Language::Php => matches!(
                &*program.text(index).to_ascii_lowercase(),
                b"include" | b"include_once" | b"require" | b"require_once"
            ),
            Language::Perl => {
                matches!(program.text(index), b"do" | b"require")
                    && program.kind(index + 1) == Some(Kind::Variable)
            }
            _ => false,
        };
        if loads && program.text(index + 1) != b"=>" {
            self.other_file((index + 1, program.value_end(index + 1)));
        }
    }

    /// The name of a file says enough, since that is read too if it is there.
    fn other_file(&mut self, (from, to): (u32, u32)) {
        let program = self.program;
        let has_name = |text: &str| {
            let name = text.trim_end_matches('/').rsplit(['/', '\\']).next();
            let name = name.and_then(|name| name.split('.').next());
            name.is_some_and(|name| name.contains(char::is_alphanumeric))
        };
        // `File.expand_path("a/b", x)` and `File.join(x, "b")`
        let last = (from..to)
            .rev()
            .take(20)
            .find(|at| !matches!(program.kind(*at), Some(Kind::Close | Kind::End)));
        let is_path = [&b"expand_path"[..], b"join", b"realpath", b"dirname"];
        let is_path = (from..to)
            .take(20)
            .any(|at| is_path.contains(&program.text(at)));
        let ends = |at: Option<u32>| at.and_then(|at| program.fixed(at)).is_some_and(has_name);
        if is_path
            && (ends(last) || ends((from..to).take(20).find(|at| program.fixed(*at).is_some())))
        {
            return;
        }
        let values = program.value_of(from, to);
        let is_told = |value: &Value| match value {
            Value::Text(text) => has_name(text),
            _ => false,
        };
        if values.open || !values.known.iter().all(is_told) {
            self.into.missed(self.path, LOADS);
        }
    }

    /// `{ type = "EC", curve = "prime256v1" }`
    fn kind(
        &mut self,
        given: Given,
        found: &Use,
        skip: usize,
        function: Option<&'static str>,
        place: Occurrence,
    ) {
        let more = |keys: &[&'static str]| {
            let mut keys = keys.iter();
            keys.find_map(|key| self.argument(Given::Key(key), found, skip))
        };
        let curve = more(&["curve", "ec_paramgen_curve", "group"]);
        let bits = more(&["bits", "rsa_keygen_bits"]);
        let range = self.argument(given, found, skip);
        let kinds = range.map(|(from, to)| self.program.value_of(from, to).known);
        let kind = kinds.iter().flatten().find_map(|kind| match kind {
            Value::Text(kind) => ["RSA", "EC", "DSA", "DH"]
                .into_iter()
                .find(|known| kind.eq_ignore_ascii_case(known)),
            _ => None,
        });
        match kind {
            Some("EC") if curve.is_some() => {
                self.text(What::Curve, curve, None, function, place);
            }
            Some(kind) if kind != "EC" => {
                self.text(What::Bits(kind), bits, Some(""), function, place);
            }
            // A key that is only read.
            None if range.is_none() => {}
            _ => self.text(What::Key, range, None, function, place),
        }
    }

    /// Whether a value could be a name at all, and not only a key.
    fn is_named(&self, (from, to): (u32, u32)) -> bool {
        let values = self.program.value_of(from, to);
        values.known.iter().any(|value| match value {
            Value::Text(text) => What::Curve.meaning(text).is_some(),
            _ => false,
        })
    }

    /// Reports what the value between two tokens asks for.
    fn text(
        &mut self,
        what: What,
        range: Option<(u32, u32)>,
        usual: Option<&str>,
        function: Option<&'static str>,
        place: Occurrence,
    ) {
        let values = match range {
            Some((from, to)) => self.program.value_of(from, to),
            None => Values::default(),
        };
        let mut is_usual = range.is_none();
        let mut is_open = values.open;
        for value in values.known {
            is_open |= self.value(what, value, function, &place, &mut is_usual, 0);
        }
        if is_usual {
            match usual {
                Some("") => least(self.into, what, function, place.clone()),
                Some(usual) => told(self.into, what, usual, function, place.clone()),
                None => is_open = true,
            }
        }
        if is_open {
            unknown(self.into, what, function, place);
        }
    }

    /// `true` if that value isn't known.
    fn value(
        &mut self,
        what: What,
        value: Value,
        function: Option<&'static str>,
        place: &Occurrence,
        is_usual: &mut bool,
        depth: usize,
    ) -> bool {
        match value {
            Value::Text(text) => told(self.into, what, &text, function, place.clone()),
            Value::Number(number) => {
                told(
                    self.into,
                    what,
                    &number.to_string(),
                    function,
                    place.clone(),
                );
            }
            Value::Null => *is_usual = true,
            // A class of a library says which one it is.
            Value::Name(name) | Value::Object(name) if what.meaning(&name).is_some() => {
                told(self.into, what, &name, function, place.clone());
            }
            Value::Made(_, text) => told(self.into, what, &text, function, place.clone()),
            Value::Name(name) => {
                if !self
                    .into
                    .keep(name.len() + place.location.len() + place.symbol.len())
                {
                    return true;
                }
                self.into.shared.waiting.push(Waiting {
                    language: self.program.language,
                    what,
                    name,
                    function,
                    place: place.clone(),
                });
            }
            // `algorithms: ["HS256", "RS256"]`
            Value::List(from, to) if depth == 0 => {
                let parts = self.program.parts(from, to);
                let mut is_open = parts.is_empty();
                for (from, to) in parts.into_iter().take(50) {
                    let sign = self.program.find_sign(from, to, b"=>");
                    let from = sign.map_or(from, |sign| sign + 1);
                    let values = self.program.value_of(from, to);
                    is_open |= values.open;
                    for value in values.known {
                        is_open |= self.value(what, value, function, place, is_usual, 1);
                    }
                }
                return is_open;
            }
            Value::Object(_) | Value::List(..) | Value::Code | Value::Random(..) => return true,
        }
        false
    }

    /// PHP has a constant for what it takes for the best at the time.
    fn password(&mut self, given: Given, found: &Use, skip: usize, place: Occurrence) {
        let position = |index: usize, key| {
            found
                .arguments
                .get(index + skip)
                .copied()
                .filter(|&(from, _)| self.program.text(from + 1_u32) != b":")
                .or_else(|| self.argument(Given::Key(key), found, skip))
        };
        let range = match given {
            Given::At(index) => position(index, "algo"),
            Given::Key(_) => self.argument(given, found, skip),
        };
        let options = position(2, "options").map(|(from, to)| self.program.value_of(from, to));
        let is_spread = found
            .arguments
            .iter()
            .any(|&(from, _)| self.program.text(from) == b"...");
        let values = range.map(|(from, to)| self.program.value_of(from, to));
        let is_default = |value: &Value| {
            matches!(value, Value::Null)
                || matches!(value, Value::Name(name) if name.ends_with("PASSWORD_DEFAULT"))
        };
        let usual = values
            .as_ref()
            .is_none_or(|values| values.known.iter().any(is_default));
        if usual {
            // In every PHP that there is so far.
            let work = self.php_work("bcrypt", options.as_ref(), is_spread);
            self.into
                .found_with_work(one("bcrypt"), None, place.clone(), work);
        }
        let Some(values) = values else {
            if is_spread {
                self.into.missed(self.path, CHOSEN);
            }
            return;
        };
        let (mut is_open, mut other) = (values.open, false);
        for value in values.known.into_iter().filter(|value| !is_default(value)) {
            let algorithms = match &value {
                Value::Text(name)
                | Value::Name(name)
                | Value::Object(name)
                | Value::Made(_, name) => names::password(name),
                Value::Number(number) => names::password(&number.to_string()),
                _ => None,
            };
            if let Some(algorithms) = algorithms {
                for algorithm in algorithms {
                    let work = self.php_work(algorithm.name, options.as_ref(), is_spread);
                    self.into
                        .found_with_work(algorithm, None, place.clone(), work);
                }
            } else {
                is_open |= self.value(What::Password, value, None, &place, &mut other, 1);
            }
        }
        if is_open {
            self.into.missed(self.path, CHOSEN);
        }
    }

    fn php_work(
        &self,
        algorithm: &str,
        options: Option<&Values>,
        is_spread: bool,
    ) -> WorkParameters {
        let keys: &[(&str, &str)] = match algorithm {
            "bcrypt" => &[("cost", "cost")],
            "Argon2" => &[
                ("memory-kib", "memory_cost"),
                ("passes", "time_cost"),
                ("lanes", "threads"),
            ],
            _ => &[],
        };
        keys.iter()
            .map(|&(name, key)| {
                let work = match options {
                    _ if is_spread => WorkValue::AtRuntime,
                    None => WorkValue::Default,
                    Some(values) if !values.open && values.known.len() == 1 => {
                        match values.known.first() {
                            Some(Value::List(from, to)) => {
                                match self.program.option(*from, *to, key) {
                                    (_, true) => WorkValue::AtRuntime,
                                    (Some(range), false) => self.work_number(Some(range)),
                                    (None, false) => WorkValue::Default,
                                }
                            }
                            _ => WorkValue::AtRuntime,
                        }
                    }
                    Some(_) => WorkValue::AtRuntime,
                };
                (name, work)
            })
            .collect()
    }

    fn has_spread(&self, found: &Use) -> bool {
        found
            .arguments
            .iter()
            .any(|&(from, _)| matches!(self.program.text(from), b"..." | b"*" | b"**"))
    }

    fn ruby_work(&mut self, symbol: &str, found: &Use, skip: usize) -> WorkParameters {
        if self.program.language != Language::Ruby {
            return Box::default();
        }
        if self.program.budget.spend(found.arguments.len()).is_none() {
            self.into.missed(self.path, SPENT);
            return Box::default();
        }
        match symbol {
            "Argon2::Password.create" | "Argon2::Password.new" => {
                let options = skip + usize::from(symbol.ends_with(".create"));
                let profile = self.ruby_option(found, options, "profile");
                let option = |key| {
                    if profile == (None, false) {
                        match self.ruby_option(found, options, key) {
                            (Some(range), false) => self.work_number(Some(range)),
                            (None, false) if !found.is_made && found.arguments.len() >= options => {
                                WorkValue::Default
                            }
                            _ => WorkValue::AtRuntime,
                        }
                    } else {
                        WorkValue::AtRuntime
                    }
                };
                let memory = match option("m_cost") {
                    WorkValue::Number(exponent @ 3..=31) => WorkValue::Number(1 << exponent),
                    WorkValue::Default => WorkValue::Default,
                    _ => WorkValue::AtRuntime,
                };
                return Box::new([
                    ("passes", option("t_cost")),
                    ("memory-kib", memory),
                    ("lanes", option("p_cost")),
                ]);
            }
            "SCrypt::Password.create"
            | "SCrypt::Engine.scrypt"
            | "SCrypt::Engine.hash_secret"
            | "SCrypt::Engine.generate_salt" => {
                let mut factors = [WorkValue::AtRuntime; 3];
                let count = found.arguments.len().saturating_sub(skip);
                if !self.has_spread(found) {
                    let cost = match (symbol, count) {
                        ("SCrypt::Password.create", _) => {
                            self.ruby_option(found, skip + 1, "cost").0
                        }
                        ("SCrypt::Engine.generate_salt", _) => {
                            self.ruby_option(found, skip, "cost").0
                        }
                        ("SCrypt::Engine.scrypt", 4) => found.arguments.get(skip + 2).copied(),
                        ("SCrypt::Engine.scrypt", 6) => {
                            for (at, number) in factors.iter_mut().enumerate() {
                                *number =
                                    self.work_number(found.arguments.get(skip + 2 + at).copied());
                            }
                            None
                        }
                        ("SCrypt::Engine.scrypt", _) => {
                            self.into
                                .missed(self.path, "uses SCrypt::Engine.scrypt in an unknown form");
                            None
                        }
                        _ => None,
                    };
                    if let Some(cost) = cost.and_then(|(from, to)| self.ruby_scrypt_cost(from, to))
                    {
                        factors = cost.map(WorkValue::Number);
                    }
                }
                return Box::new([("n", factors[0]), ("r", factors[1]), ("p", factors[2])]);
            }
            _ => {}
        }
        let (keys, default): (&[(&str, &str)], _) = match symbol {
            "OpenSSL::KDF.scrypt" => (&[("n", "N"), ("r", "r"), ("p", "p")], false),
            "BCrypt::Password.create" => (&[("cost", "cost")], true),
            _ => return Box::default(),
        };
        keys.iter()
            .map(|&(name, key)| {
                let range = self.argument(Given::Key(key), found, skip);
                let work = match range {
                    _ if self.has_spread(found) => WorkValue::AtRuntime,
                    None if default && found.arguments.len() == skip + 1 => WorkValue::Default,
                    _ => self.work_number(range),
                };
                (name, work)
            })
            .collect()
    }

    fn ruby_option(&self, found: &Use, first: usize, key: &str) -> (Option<(u32, u32)>, bool) {
        if self.has_spread(found) {
            return (None, true);
        }
        let Some(&(from, _)) = found.arguments.get(first) else {
            return (None, false);
        };
        let &(_, end) = found.arguments.last().expect("the first option exists");
        let (from, end) = if self.program.is_open(from, b"{") && self.program.next(from) == end {
            (from + 1, self.program.pair(from))
        } else {
            (from, end)
        };
        let (range, open) = self.program.ruby_symbol_option(from, end, key);
        (if open { None } else { range }, open)
    }

    fn ruby_scrypt_cost(&self, from: u32, to: u32) -> Option<[u64; 3]> {
        let values = self.program.value_of(from, to);
        if values.open || values.usual || values.known.len() != 1 {
            return None;
        }
        let Value::Text(text) = values.known.first()? else {
            return None;
        };
        if text.len() > 32 {
            return None;
        }
        let mut parts = text.strip_suffix('$')?.split('$');
        let mut part = || u64::from_str_radix(parts.next()?, 16).ok();
        let out = [part()?, part()?, part()?];
        parts.next().is_none().then_some(out)
    }

    fn work_number(&self, range: Option<(u32, u32)>) -> WorkValue {
        let number = range.and_then(|(from, to)| {
            let values = self.program.value_of(from, to);
            match values.known.first() {
                Some(Value::Number(number))
                    if !values.open && !values.usual && values.known.len() == 1 =>
                {
                    Some(*number)
                }
                _ => None,
            }
        });
        WorkValue::number(number)
    }

    fn key_options(
        &mut self,
        given: Given,
        found: &Use,
        skip: usize,
        function: Option<&'static str>,
        place: Occurrence,
    ) {
        if function == Some("keygen") {
            match self.php_key_options(found, skip) {
                SourceCall::Resolved(options) => {
                    if options.kind == "EC" && options.curve.is_some() {
                        self.text(What::Curve, options.curve, None, function, place);
                    } else {
                        self.text(
                            What::Bits(options.kind),
                            options.bits,
                            Some(""),
                            function,
                            place,
                        );
                    }
                }
                SourceCall::Unresolved(reason) => self.into.missed(self.path, reason),
                SourceCall::Unrelated => {}
            }
            return;
        }
        let range = self.argument(given, found, skip);
        let list = range.and_then(|(from, to)| {
            self.program
                .value_of(from, to)
                .known
                .into_iter()
                .find_map(|value| match value {
                    Value::List(from, to) => Some((from, to)),
                    _ => None,
                })
        });
        let Some((from, to)) = list else {
            self.into.missed(self.path, SETTINGS);
            return;
        };
        if let Some(digest) = self.program.option(from, to, "digest_alg").0 {
            self.text(What::Digest, Some(digest), None, function, place);
        }
    }

    fn php_key_options(&self, found: &Use, skip: usize) -> SourceCall<PhpKeyOptions> {
        if self.program.language != Language::Php {
            return SourceCall::Unrelated;
        }
        let Some(&[(mut open, mut end)]) = found.arguments.get(skip..) else {
            return SourceCall::Unresolved(SETTINGS);
        };
        let program = self.program;
        if program.text(open) == b"options" && program.text(open + 1) == b":" {
            open += 2;
        }
        if program.kind(open) == Some(Kind::Variable) && open + 1 == end {
            let Some(range) = program.php_adjacent_assignment(open, found.token) else {
                return SourceCall::Unresolved(SETTINGS);
            };
            (open, end) = range;
        }
        let is_array =
            program.text(open).eq_ignore_ascii_case(b"array") && program.is_open(open + 1, b"(");
        open += u32::from(is_array);
        if (is_array || program.is_open(open, b"[")) && program.next(open) == end {
            let mut options = BTreeMap::new();
            let mut may_write = false;
            for (from, to) in program.parts(open + 1, program.pair(open)) {
                let pair = program.next(from);
                let Some(key) = program
                    .fixed(from)
                    .filter(|_| program.text(pair) == b"=>" && pair + 1 < to)
                else {
                    return SourceCall::Unresolved(CHOSEN);
                };
                if program.budget.spend(32 + key.len()).is_none()
                    || options.insert(key, (pair + 1, to)).is_some()
                {
                    return SourceCall::Unresolved(CHOSEN);
                }
                may_write |= pair + 2 != to
                    || !matches!(
                        program.kind(pair + 1),
                        Some(Kind::Name | Kind::Number | Kind::Text | Kind::Variable)
                    );
            }
            if program.budget.is_spent() {
                return SourceCall::Unresolved(CHOSEN);
            }
            let kind = match options.get("private_key_type") {
                None => "RSA",
                Some(&(from, to)) => {
                    if may_write && program.kind(from) == Some(Kind::Variable) {
                        return SourceCall::Unresolved(CHOSEN);
                    }
                    let Some(kind) = program.php_key_type((from, to), found.token) else {
                        return SourceCall::Unresolved(CHOSEN);
                    };
                    kind
                }
            };
            return SourceCall::Resolved(PhpKeyOptions {
                kind,
                bits: options.get("private_key_bits").copied(),
                curve: options.get("curve_name").copied(),
            });
        }
        SourceCall::Unresolved(SETTINGS)
    }

    /// `array_map("md5", $a)`
    fn call(&mut self, given: Given, found: &Use, skip: usize, place: Occurrence) {
        let Some((from, to)) = self.argument(given, found, skip) else {
            return;
        };
        let values = self.program.value_of(from, to);
        for value in values.known {
            let Value::Text(name) = value else { continue };
            let (class, name) = name.rsplit_once("::").unwrap_or(("", &name));
            let row = table::find(self.program.language, class, name);
            let Some((_, _, ask, function)) = row.filter(|row| !matches!(row.2, Ask::Call(_)))
            else {
                continue;
            };
            let symbol = self.symbol(class, name);
            let place = Occurrence {
                symbol,
                ..place.clone()
            };
            // `array_map` gives it one after the other.
            if found.name.starts_with("call") || matches!(ask, Ask::Is(_)) {
                self.ask(*ask, *function, found, skip + 1, place);
            } else {
                self.into.missed(self.path, CHOSEN);
            }
        }
    }

    /// TLS where a setting turns its check of certificates off.
    fn checks(&mut self, index: u32) {
        match self.program.checks(index, self.has_clients) {
            Some((_, None)) => self.into.missed(self.path, MAYBE),
            Some((name, Some(checks))) if checks != Checks::Unseen => {
                let place = self.place(index, name.to_owned());
                self.into.found_checked(checks, place);
            }
            _ => {}
        }
    }

    /// What says something wherever it stands: the versions of TLS, and the names
    /// that only JSON Web Tokens have.
    fn word(&mut self, index: u32) {
        let program = self.program;
        let kind = program.kind(index);
        if program.language == Language::Php && program.text(index) == b"$GLOBALS" {
            return self.global(index);
        }
        if !matches!(kind, Some(Kind::Name | Kind::Text)) {
            return;
        }
        let word = match program.fixed(index) {
            Some(text) => text.as_bytes(),
            None => program.text(index),
        };
        if kind == Some(Kind::Name) {
            if let Some(version) = tls_version(word) {
                let symbol = String::from_utf8_lossy(word).into_owned();
                let place = self.place(index, symbol);
                self.into.found(tls(), None, place).versions.extend(version);
                return;
            }
        }
        if !matches!(
            word,
            b"alg" | b"algorithm" | b"algorithms" | b"enc" | b"use_ssl"
        ) {
            return;
        }
        // `:use_ssl => a`, `use_ssl: a`, `["alg"] = a`
        let mut at = index + 1;
        while matches!(program.text(at), b"]" | b"}" | b"=>" | b":" | b"=") && at < index + 4 {
            at += 1;
        }
        if at == index + 1 {
            return;
        }
        let symbol = String::from_utf8_lossy(word).into_owned();
        if word == b"use_ssl" {
            if !matches!(program.text(at), b"false" | b"nil" | b"0" | b"undef") {
                let place = self.place(index, symbol);
                self.into.found(tls(), None, place);
            }
            return;
        }
        let given = program.value_of(at, program.value_end(at));
        for value in given.known {
            let Value::Text(text) = value else { continue };
            // Only as they are written, which few other words are.
            let is_token = text.starts_with(|c: char| c.is_ascii_uppercase())
                && !matches!(&*text, "RSA" | "EC")
                && text.len() > 4;
            if let Some(all) = names::token(&text).filter(|_| is_token) {
                let place = self.place(index, symbol.clone());
                for algorithm in all {
                    report(self.into, algorithm, None, place.clone());
                }
            }
        }
    }

    /// `$GLOBALS["a"] = "md5";`, which any other file can use as `$a`.
    fn global(&mut self, index: u32) {
        let program = self.program;
        if !program.is_open(index + 1, b"[") {
            return;
        }
        let after = program.next(index + 1);
        if program.text(after) != b"=" {
            return;
        }
        let values = program.value_of(after + 1, program.value_end(after + 1));
        let names_one = values.known.iter().any(|value| match value {
            Value::Text(text) => {
                What::Digest.meaning(text).is_some() || What::Cipher.meaning(text).is_some()
            }
            _ => false,
        });
        if names_one {
            self.into.missed(self.path, CHOSEN);
        }
    }

    /// Modules that the file asks for, of which nothing was seen to be used.
    fn modules(&mut self) {
        let program = self.program;
        if program.language != Language::Perl {
            return;
        }
        for (index, module) in &program.shape.modules {
            if self.used.contains(module) || self.is_own(module, "", *index) {
                continue;
            }
            let Some(row) = table::find(program.language, module, "") else {
                if table::is_library(program.language, module) {
                    self.into.missed(
                        self.path,
                        format!("asks for {module}, and what it does with it was not seen"),
                    );
                }
                continue;
            };
            let place = Occurrence {
                evidence: Evidence::LibraryName,
                ..self.place(*index, module.clone())
            };
            match row.2 {
                Ask::Is(name) => report(self.into, one(name), row.3, place),
                Ask::Tls => {
                    self.into.found(tls(), None, place);
                }
                Ask::Ssh => {
                    self.into.found(ssh(), None, place);
                }
                _ => {}
            }
        }
    }

    /// Keeps the constants that other files could ask for.
    fn constants(&mut self) {
        for (name, values) in self.program.constants() {
            let texts = values.known.iter().filter_map(|value| match value {
                Value::Text(text) => Some(text.clone()),
                Value::Number(number) => Some(number.to_string()),
                _ => None,
            });
            let texts: BTreeSet<String> = texts.filter(|text| text.len() < 100).collect();
            let size = name.len() + texts.iter().map(String::len).sum::<usize>();
            if !self.into.keep(size + 64) {
                self.into
                    .missed(self.path, "has more constants than are kept");
                return;
            }
            let is_open = values.open || texts.len() < values.known.len();
            let key = (self.program.language, name);
            let entry = self.into.shared.constants.entry(key).or_default();
            entry.0.extend(texts);
            entry.1 |= is_open;
        }
    }
}

/// Whether code in a text does nothing that is looked for. One that only loads
/// something has been put together from its name in many programs.
fn is_harmless(code: &str) -> bool {
    let loads = ["require ", "use "]
        .iter()
        .any(|start| code.starts_with(start));
    let is_one = !code.contains(['(', '{']) && code.matches(';').count() < 3;
    settings::word(code.as_bytes()).is_none() && (!code.contains(HOLE) || loads && is_one)
}

fn is_start(name: &str, start: &str) -> bool {
    let name = name.get(..start.len());
    name.is_some_and(|name| name.eq_ignore_ascii_case(start))
}

/// The version in the name of a constant: `TLS1_2_VERSION`,
/// `STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT`, `CURL_SSLVERSION_TLSv1_2`. The outer is
/// `None` for one that is no such constant.
fn tls_version(word: &[u8]) -> Option<Option<&'static str>> {
    let word = std::str::from_utf8(word).ok()?;
    let rest = ["STREAM_CRYPTO_METHOD_", "CURL_SSLVERSION_"]
        .iter()
        .find_map(|start| word.strip_prefix(start))
        .or_else(|| word.strip_suffix("_VERSION"))?;
    let rest = rest.trim_end_matches("_CLIENT").trim_end_matches("_SERVER");
    let version = match rest.replace(['v', '_'], "").as_str() {
        "SSL3" | "SSLv3" => "SSL 3.0",
        "TLS1" | "TLS10" => "1.0",
        "TLS11" => "1.1",
        "TLS12" => "1.2",
        "TLS13" => "1.3",
        "TLS" | "ANY" | "DEFAULT" => return Some(None),
        _ => return None,
    };
    Some(Some(version))
}

/// What Composer runs by these names: `"test": ["@php a.php", "openssl …"]`. Those
/// with other signs are functions, or other names of these.
fn commands(into: &mut Cryptography, file: &File, scripts: &serde_json::Value) {
    let all = scripts.as_object().into_iter().flat_map(|all| all.values());
    for command in all.flat_map(|value| match value.as_array() {
        Some(all) => all.iter().collect(),
        None => vec![value],
    }) {
        let Some(command) = command.as_str() else {
            continue;
        };
        let command = command.strip_prefix("@php ").unwrap_or(command);
        if !command.starts_with('@') && (command.contains(' ') || !command.contains("::")) {
            settings::command(into, file, command, 1, None);
        }
    }
}

/// Whether a file is one that [`package`] reads, by its name in small letters.
pub(super) fn is_about(path: &str, name: &str) -> bool {
    let is_gem = path.contains(".gem!/") && !path.contains("!/data.tar");
    match name {
        "checksums.yaml" | "metadata" => is_gem,
        "composer.json" | "meta.json" | "mymeta.json" | "meta.yml" | "mymeta.yml" => true,
        _ => false,
    }
}

pub(super) use table::is_package as is_crypto_package;

/// The files in which packages say what they are and need. They name packages for
/// cryptography, which uses none. `true` for one of these.
pub(super) fn package(into: &mut Cryptography, file: &File, name: &str) -> bool {
    let path = file.path;
    // What `gem` writes beside the files of a package.
    let is_gem = path.contains(".gem!/") && !path.contains("!/data.tar");
    let text = String::from_utf8_lossy(file.bytes);
    let value = |key: &str| {
        let mut lines = text.lines().take(10_000);
        lines.find_map(|line| Some(line.strip_prefix(key)?.trim().to_owned()))
    };
    let own = match name {
        "checksums.yaml" if is_gem => None,
        "metadata" if is_gem => value("name:"),
        "composer.json" | "meta.json" | "mymeta.json" => {
            let whole: Option<serde_json::Value> = serde_json::from_slice(file.bytes).ok();
            let Some(whole) = whole.filter(serde_json::Value::is_object) else {
                return false;
            };
            commands(into, file, &whole["scripts"]);
            whole["name"].as_str().map(str::to_owned)
        }
        "meta.yml" | "mymeta.yml" => value("name:"),
        "composer.lock" | "installed.json" | "gemfile.lock" => None,
        _ => return false,
    };
    let own = own.unwrap_or_default();
    let own = own.trim_matches(['"', '\'']);
    if !is_dependency(path) && table::is_package(own) {
        into.missed(path, LIBRARY);
    }
    true
}
