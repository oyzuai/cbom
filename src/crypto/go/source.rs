//! Go source. The compiler isn't needed to see what a file calls: every name of
//! another package has the package in front, and the imports say which one that
//! is. What takes knowing the type of a value is only read where the name of
//! the method leaves no doubt.

use super::{
    package,
    table::{CIPHERS, CURVES, FUNCTIONS, MODES, PACKAGES, SSH, TLS},
};
use crate::crypto::{
    algorithms::{curve, hash, hmac, named, size, ssh, tls, Algorithm},
    Cryptography, Evidence, File, Occurrence,
};
use std::collections::{BTreeMap, HashMap};

/// Methods that only one kind of value has, by what they are called.
const METHODS: &[&str] = &[
    "Decapsulate",
    "ECDH",
    "Encapsulate",
    "ListenAndServeTLS",
    "ServeTLS",
];

/// What waits until every `go.mod` is known.
#[derive(Default)]
pub(in crate::crypto) struct Later {
    /// The path of each module, by its folder.
    modules: BTreeMap<String, String>,
    uses: Vec<Pending>,
    /// Packages that may bring cryptography of their own, each with the first
    /// file that imports it.
    unknown: BTreeMap<String, String>,
}

struct Pending {
    algorithm: Algorithm,
    function: Option<&'static str>,
    /// Its caller is still without its package.
    place: Occurrence,
    is_main: bool,
}

fn folder(path: &str) -> &str {
    path.rsplit_once('/').map_or("", |(folder, _)| folder)
}

pub(in crate::crypto) fn module(into: &mut Cryptography, file: &File) {
    let text = String::from_utf8_lossy(file.bytes);
    let path = text.lines().find_map(|line| {
        let line = line.split("//").next()?.trim();
        let path = line.strip_prefix("module")?;
        path.starts_with([' ', '\t'])
            .then(|| path.trim().trim_matches(['"', '`']).to_owned())
    });
    if let Some(path) = path {
        if into.keep(file.path.len() + path.len()) {
            let folder = folder(file.path).to_owned();
            into.go.modules.insert(folder, path);
        }
    }
}

pub(in crate::crypto) fn finish(into: &mut Cryptography) {
    let later = std::mem::take(&mut into.go);
    for (path, file) in &later.unknown {
        let is_own = later.modules.values().any(|module| {
            let rest = path.strip_prefix(&**module);
            rest.is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
        });
        if !is_own {
            into.missed(
                file,
                format!("uses {path}, which may bring cryptography of its own"),
            );
        }
    }
    for mut pending in later.uses {
        let own = folder(&pending.place.location);
        // The nearest module around it.
        let mut around = Some(own);
        let module = loop {
            let Some(folder) = around else { break None };
            if let Some(module) = later.modules.get(folder) {
                break Some(format!("{module}{}", &own[folder.len()..]));
            }
            around = folder.rsplit_once('/').map(|(up, _)| up);
        };
        let package = match module {
            _ if pending.is_main => "main".to_owned(),
            Some(module) => module,
            // At least the folder is certain.
            None => own.split_once('/').map_or("", |(_, own)| own).to_owned(),
        };
        let caller = pending.place.caller.unwrap_or_default();
        pending.place.caller = Some(format!("{package}.{caller}"));
        into.found(pending.algorithm, pending.function, pending.place);
    }
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum What<'a> {
    Name(&'a str),
    Text(&'a str),
    Number(&'a str),
    Sign(u8),
}

#[derive(Clone, Copy, Debug)]
struct Token<'a> {
    what: What<'a>,
    line: u32,
}

/// The tokens of a file, without its comments.
fn tokens(text: &str) -> Option<Vec<Token<'_>>> {
    let bytes = text.as_bytes();
    let (mut at, mut line) = (0, 1_u32);
    let mut out = Vec::new();
    let is_word = |b: &u8| b.is_ascii_alphanumeric() || *b == b'_' || *b >= 0x80;
    while let Some(&byte) = bytes.get(at) {
        let (start, from) = (at, line);
        let rest = &bytes[at..];
        let what = match byte {
            _ if rest.starts_with(b"//") => {
                at += rest.iter().position(|b| *b == b'\n').unwrap_or(rest.len());
                continue;
            }
            _ if rest.starts_with(b"/*") => {
                let end = text[at + 2..].find("*/")? + 4;
                line += count_lines(&bytes[at..at + end]);
                at += end;
                continue;
            }
            b'\n' => {
                line += 1;
                at += 1;
                continue;
            }
            _ if byte.is_ascii_whitespace() => {
                at += 1;
                continue;
            }
            b'`' => {
                at += text[at + 1..].find('`')? + 2;
                line += count_lines(&bytes[start..at]);
                What::Text(&text[start + 1..at - 1])
            }
            b'"' | b'\'' => {
                at += 1;
                loop {
                    match *bytes.get(at)? {
                        b'\\' => at += 2,
                        b'\n' => return None,
                        other => {
                            at += 1;
                            if other == byte {
                                break;
                            }
                        }
                    }
                }
                What::Text(text.get(start + 1..at - 1)?)
            }
            _ if byte.is_ascii_digit() => {
                at += rest.iter().take_while(|b| is_word(b)).count();
                What::Number(text.get(start..at)?)
            }
            _ if is_word(&byte) => {
                at += rest.iter().take_while(|b| is_word(b)).count();
                What::Name(text.get(start..at)?)
            }
            _ => {
                at += 1;
                What::Sign(byte)
            }
        };
        out.push(Token { what, line: from });
    }
    Some(out)
}

fn count_lines(bytes: &[u8]) -> u32 {
    let lines = bytes.iter().filter(|b| **b == b'\n').count();
    u32::try_from(lines).unwrap_or(u32::MAX)
}

/// The name that a file calls a package by when it doesn't choose one.
fn usual_name(path: &str) -> &str {
    let mut parts = path.rsplit('/');
    let last = parts.next().unwrap_or(path);
    let is_version = |part: &str| {
        part.strip_prefix('v')
            .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
    };
    let name = match parts.next() {
        Some(before) if is_version(last) => before,
        _ => last,
    };
    // `gopkg.in/yaml.v3`
    name.rsplit_once('.')
        .filter(|(_, version)| is_version(version))
        .map_or(name, |(name, _)| name)
}

struct Source<'a> {
    tokens: Vec<Token<'a>>,
    /// The path of each package by the name it has here.
    imports: HashMap<&'a str, &'a str>,
    /// Those whose names need nothing in front.
    open: Vec<&'a str>,
    /// Constants, of which some aren't plain numbers.
    numbers: HashMap<&'a str, Option<i32>>,
}

pub(in crate::crypto) fn read(into: &mut Cryptography, file: &File) -> Result<(), &'static str> {
    let text = std::str::from_utf8(file.bytes).map_err(|_| "is not text that Go can read")?;
    let tokens = tokens(text).ok_or("is not whole, so it could not be read as Go")?;
    let mut source = Source {
        tokens,
        imports: HashMap::new(),
        open: Vec::new(),
        numbers: HashMap::new(),
    };
    let is_main = source.header();
    if source.imports.values().any(|path| *path == "C") {
        into.missed(file.path, "the C code in it is not read yet");
    }
    for path in source.imports.values() {
        if super::may_bring_its_own(path)
            && !into.go.unknown.contains_key(*path)
            && into.keep(path.len() + file.path.len())
        {
            into.go
                .unknown
                .insert((*path).to_owned(), file.path.to_owned());
        }
    }
    source.numbers();
    let found = source.uses(file).ok_or(crate::SPENT)?;
    let is_vendored = file.path.split('/').any(|part| part == "vendor");
    for used in found {
        let caller = used.caller.unwrap_or_else(|| "init".to_owned());
        if !into.keep(size_of::<Pending>() + file.path.len() + caller.len()) {
            return Err(super::super::MORE_PLACES);
        }
        into.go.uses.push(Pending {
            algorithm: used.algorithm,
            function: used.function,
            place: Occurrence {
                evidence: match is_vendored {
                    true => Evidence::DependencyCall,
                    false => Evidence::Source,
                },
                location: file.path.to_owned(),
                line: Some(used.line),
                symbol: used.symbol,
                caller: Some(caller),
                source: None,
            },
            is_main,
        });
    }
    Ok(())
}

struct Found {
    algorithm: Algorithm,
    function: Option<&'static str>,
    symbol: String,
    line: u32,
    caller: Option<String>,
}

/// A name of another package, and where it stands.
struct Reference {
    symbol: String,
    /// Of its first token, and of the first one behind it.
    at: usize,
    behind: usize,
}

impl<'a> Source<'a> {
    fn what(&self, at: usize) -> Option<What<'a>> {
        self.tokens.get(at).map(|token| token.what)
    }

    fn is(&self, at: usize, sign: u8) -> bool {
        self.what(at) == Some(What::Sign(sign))
    }

    /// Reads the imports, and says whether the package is a program.
    fn header(&mut self) -> bool {
        let is_main =
            self.what(0) == Some(What::Name("package")) && self.what(1) == Some(What::Name("main"));
        let mut at = 2;
        loop {
            match self.what(at) {
                Some(What::Sign(b';')) => at += 1,
                Some(What::Name("import")) => {
                    at += 1;
                    let is_list = self.is(at, b'(');
                    at += usize::from(is_list);
                    loop {
                        let name = match self.what(at) {
                            Some(What::Name(name)) => {
                                at += 1;
                                Some(name)
                            }
                            Some(What::Sign(b'.')) => {
                                at += 1;
                                Some(".")
                            }
                            _ => None,
                        };
                        let Some(What::Text(path)) = self.what(at) else {
                            break;
                        };
                        at += 1;
                        match name {
                            Some("_") => {}
                            Some(".") => self.open.push(path),
                            _ => {
                                let name = name.unwrap_or(usual_name(path));
                                self.imports.insert(name, path);
                            }
                        }
                        if !is_list {
                            break;
                        }
                        while self.is(at, b';') {
                            at += 1;
                        }
                    }
                    at += usize::from(is_list && self.is(at, b')'));
                }
                _ => break,
            }
        }
        is_main
    }

    /// The number that is given to the name here, in `bits := 2048`. The inner
    /// `None` is for something else than a number.
    fn assignment(&self, at: usize) -> Option<Option<i32>> {
        // `x.size = 2048` is about something else.
        if at > 0 && self.is(at - 1, b'.') {
            return None;
        }
        let mut behind = at + 1;
        if self.what(behind) == Some(What::Name("int")) || self.is(behind, b':') {
            behind += 1;
        }
        if !self.is(behind, b'=') || self.is(behind + 1, b'=') {
            return None;
        }
        // `size = 2048 * n` isn't 2048.
        let goes_on = matches!(
            self.what(behind + 2),
            Some(What::Sign(
                b'*' | b'+' | b'-' | b'/' | b'<' | b'>' | b'%' | b'|' | b'&' | b'^' | b'.'
            ))
        );
        Some(match self.what(behind + 1) {
            Some(What::Number(number)) if !goes_on => value(number),
            _ => None,
        })
    }

    /// Those that all of the file knows.
    fn numbers(&mut self) {
        let mut depth = 0_usize;
        // `const (` is at the top of the file too.
        let mut is_list = false;
        for at in 0..self.tokens.len() {
            match self.tokens[at].what {
                What::Sign(b'(' | b'[' | b'{') => {
                    is_list |=
                        depth == 0 && at > 0 && self.what(at - 1) == Some(What::Name("const"));
                    depth += 1;
                }
                What::Sign(b')' | b']' | b'}') => {
                    depth = depth.saturating_sub(1);
                    is_list &= depth > 0;
                }
                What::Name(name) if depth == 0 || is_list && depth == 1 => {
                    let is_const =
                        is_list || at > 0 && self.what(at - 1) == Some(What::Name("const"));
                    if let Some(number) = self.assignment(at).filter(|_| is_const) {
                        self.numbers.insert(name, number);
                    }
                }
                _ => {}
            }
        }
    }

    /// The name of a package's function, if one stands here.
    fn reference(&self, at: usize) -> Option<Reference> {
        let Some(What::Name(name)) = self.what(at) else {
            return None;
        };
        let after_dot = at > 0 && self.is(at - 1, b'.');
        if after_dot {
            if !METHODS.contains(&name) || !self.is(at + 1, b'(') {
                return None;
            }
            // `box.ECDH(` of a package is a function and was seen before.
            let is_package = at > 1
                && matches!(self.what(at - 2), Some(What::Name(of)) if self.imports.contains_key(of));
            if is_package {
                return None;
            }
            let end = format!(").{name}");
            let mut all = FUNCTIONS
                .iter()
                .map(|(symbol, ..)| *symbol)
                .chain(TLS.iter().copied())
                .filter(|symbol| symbol.ends_with(&end))
                .filter(|symbol| self.imports.values().any(|path| *path == package(symbol)));
            let first = all.next()?;
            // One of several sizes. Making the key says which.
            return all.next().is_none().then(|| Reference {
                symbol: first.to_owned(),
                at,
                behind: at + 1,
            });
        }
        if let (Some(path), true, Some(What::Name(member))) = (
            self.imports.get(name),
            self.is(at + 1, b'.'),
            self.what(at + 2),
        ) {
            return Some(Reference {
                symbol: format!("{path}.{member}"),
                at,
                behind: at + 3,
            });
        }
        let known = |symbol: &str| {
            let mut all = FUNCTIONS
                .iter()
                .map(|row| row.0)
                .chain(MODES.iter().map(|row| row.0))
                .chain(CURVES.iter().map(|row| row.0));
            all.any(|known| known == symbol)
        };
        self.open
            .iter()
            .map(|path| format!("{path}.{name}"))
            .find(|symbol| known(symbol))
            .map(|symbol| Reference {
                symbol,
                at,
                behind: at + 1,
            })
    }

    /// Where the bracket that opens here ends, and where the commas in it are.
    fn arguments(&self, open: usize, file: &File) -> Option<Vec<(usize, usize)>> {
        let mut out = Vec::new();
        if !self.is(open, b'(') {
            return Some(out);
        }
        let (mut depth, mut start) = (0_usize, open + 1);
        for at in open..self.tokens.len() {
            file.budget.spend(1)?;
            match self.tokens[at].what {
                What::Sign(b'(' | b'[' | b'{') => depth += 1,
                What::Sign(b')' | b']' | b'}') => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        out.push((start, at));
                        break;
                    }
                }
                What::Sign(b',') if depth == 1 => {
                    out.push((start, at));
                    start = at + 1;
                }
                _ => {}
            }
        }
        Some(out)
    }

    /// All names of packages between two places.
    fn within(&self, (from, to): (usize, usize)) -> impl Iterator<Item = String> + '_ {
        (from..to).filter_map(|at| Some(self.reference(at)?.symbol))
    }

    /// The number of an argument, in the function that starts at `start`.
    fn number(&self, (from, to): (usize, usize), start: usize) -> Option<i32> {
        if to != from + 1 {
            return None;
        }
        let name = match self.what(from)? {
            What::Number(number) => return value(number),
            What::Name(name) => name,
            _ => return None,
        };
        let mut inside = (start..from).filter(|at| self.what(*at) == Some(What::Name(name)));
        let Some(first) = inside.next() else {
            return *self.numbers.get(name)?;
        };
        let number = self.assignment(first)??;
        // It could have become something else, or be another one of this name.
        let changes = |at: usize| {
            let step = matches!(self.what(at + 1), Some(What::Sign(sign)) if b"+-*/%&|^<>:,".contains(&sign));
            self.is(at + 1, b'=') || step
        };
        (!inside.any(changes)).then_some(number)
    }

    /// `None` when it is too much work.
    fn uses(&self, file: &File) -> Option<Vec<Found>> {
        let mut out = Vec::new();
        // Ciphers by the variable they are in, and all of the same function.
        let mut ciphers: HashMap<&str, &'static str> = HashMap::new();
        let mut of_function: Vec<&'static str> = Vec::new();
        // Modes of ciphers that are only known at the end of the function.
        let mut waiting: Vec<(usize, &'static str)> = Vec::new();
        let (mut depth, mut caller, mut start) = (0_usize, None, 0);
        for at in 0..self.tokens.len() {
            file.budget.spend(1)?;
            match self.tokens[at].what {
                What::Sign(b'(' | b'[' | b'{') => depth += 1,
                What::Sign(b')' | b']' | b'}') => depth = depth.saturating_sub(1),
                What::Name(word @ ("func" | "var" | "const" | "type")) if depth == 0 => {
                    // `var f = func() {` stays where it is.
                    let next = match word {
                        "func" => self.declared(at),
                        _ => None,
                    };
                    if word != "func" || next.is_some() {
                        settle(&mut out, &mut waiting, &of_function);
                        ciphers.clear();
                        of_function.clear();
                        (caller, start) = (next, at);
                    }
                }
                _ => {}
            }
            let Some(reference) = self.reference(at) else {
                continue;
            };
            let symbol = &*reference.symbol;
            // The table is looked through for each name.
            file.budget.spend(8)?;
            let mut add = |algorithm, function| {
                out.push(Found {
                    algorithm,
                    function,
                    symbol: symbol.to_owned(),
                    line: self.tokens[at].line,
                    caller: caller.clone(),
                });
            };
            if let Some((_, name)) = CIPHERS.iter().find(|(function, _)| *function == symbol) {
                of_function.push(name);
                if let Some(variable) = self.assigned(reference.at) {
                    ciphers.insert(variable, name);
                }
            }
            if let Some((_, name, function)) = FUNCTIONS.iter().find(|row| row.0 == symbol) {
                let arguments = self.arguments(reference.behind, file)?;
                let algorithm = named(name).expect("the table names known algorithms");
                let parameter = match symbol {
                    "crypto/rsa.GenerateKey" => {
                        file.budget.spend(at - start)?;
                        let bits = arguments.get(1).and_then(|bits| self.number(*bits, start));
                        bits.filter(|bits| *bits >= 512).and_then(size)
                    }
                    "crypto/ecdsa.GenerateKey" => arguments.first().and_then(|on| {
                        self.within(*on)
                            .find_map(|symbol| Some(CURVES.iter().find(|row| row.0 == symbol)?.1))
                    }),
                    _ if matches!(*name, "HMAC" | "HKDF" | "PBKDF2") => {
                        let mut digests = arguments.iter().flat_map(|part| self.within(*part));
                        digests.find_map(|symbol| {
                            let row = FUNCTIONS.iter().find(|row| row.0 == symbol)?;
                            hash(row.1).map(|_| row.1)
                        })
                    }
                    _ => None,
                };
                let own = parameter.filter(|_| *name == "HMAC").and_then(hmac);
                add(own.unwrap_or_else(|| algorithm.with(parameter)), *function);
            } else if let Some((_, mode, function)) = MODES.iter().find(|row| row.0 == symbol) {
                let arguments = self.arguments(reference.behind, file)?;
                let cipher = arguments.first().and_then(|part| {
                    let variable = match self.what(part.0) {
                        Some(What::Name(name)) if part.1 == part.0 + 1 => ciphers.get(name),
                        _ => None,
                    };
                    variable.copied().or_else(|| {
                        self.within(*part)
                            .find_map(|symbol| Some(CIPHERS.iter().find(|row| row.0 == symbol)?.1))
                    })
                });
                let known = named(cipher.unwrap_or("Unknown cipher")).expect("it has a row");
                add(known.in_mode(mode), *function);
                if cipher.is_none() {
                    waiting.push((out.len() - 1, mode));
                }
            } else if let Some((_, on)) = CURVES
                .iter()
                .find(|row| row.0 == symbol && symbol.starts_with("crypto/ecdh."))
            {
                let algorithm = match curve(on) {
                    Some(on) => named("ECDH").map(|ecdh| ecdh.with(Some(on))),
                    None => named(on),
                };
                add(algorithm.expect("known curves"), None);
            } else if TLS.contains(&symbol) {
                add(tls(), None);
            } else if SSH.contains(&symbol) {
                add(ssh(), None);
            } else if let Some((_, name)) = PACKAGES
                .iter()
                .find(|row| row.0 == package(symbol) && self.is(reference.behind, b'('))
            {
                add(named(name).expect("the table names known algorithms"), None);
            }
        }
        settle(&mut out, &mut waiting, &of_function);
        Some(out)
    }

    /// The function that is declared here, as the compiler calls it, without
    /// its package: `Login`, `(*Server).Login`.
    fn declared(&self, at: usize) -> Option<String> {
        match (self.what(at + 1)?, self.what(at + 2)?) {
            (What::Name(name), What::Sign(b'(' | b'[')) => Some(name.to_owned()),
            (What::Sign(b'('), _) => {
                let mut names = Vec::new();
                let (mut end, mut is_pointer, mut depth) = (at + 2, false, 0_usize);
                loop {
                    match self.what(end)? {
                        What::Sign(b')') if depth == 0 => break,
                        What::Sign(b'*') => is_pointer = true,
                        What::Sign(b'[') => depth += 1,
                        What::Sign(b']') => depth = depth.saturating_sub(1),
                        What::Name(name) if depth == 0 => names.push(name),
                        _ => {}
                    }
                    end += 1;
                    if end > at + 64 {
                        return None;
                    }
                }
                let of = names.last()?;
                let What::Name(name) = self.what(end + 1)? else {
                    return None;
                };
                Some(match is_pointer {
                    true => format!("(*{of}).{name}"),
                    false => format!("{of}.{name}"),
                })
            }
            _ => None,
        }
    }

    /// The variable in `block, err := aes.NewCipher(key)`, for where `aes` is.
    fn assigned(&self, at: usize) -> Option<&'a str> {
        let mut at = at.checked_sub(1).filter(|at| self.is(*at, b'='))?;
        at = at.checked_sub(1)?;
        if self.is(at, b':') {
            at = at.checked_sub(1)?;
        }
        while at >= 2 && self.is(at - 1, b',') {
            at -= 2;
        }
        match self.what(at)? {
            What::Name(name) => Some(name),
            _ => None,
        }
    }
}

/// The modes of a function where only one cipher is made are that cipher's.
fn settle(out: &mut [Found], waiting: &mut Vec<(usize, &'static str)>, ciphers: &[&'static str]) {
    let only = ciphers
        .first()
        .filter(|first| ciphers.iter().all(|other| other == *first));
    for (index, mode) in waiting.drain(..) {
        if let Some(cipher) = only.and_then(|only| named(only)) {
            out[index].algorithm = cipher.in_mode(mode);
        }
    }
}

fn value(number: &str) -> Option<i32> {
    let plain = number.replace('_', "");
    match plain.strip_prefix("0x").or(plain.strip_prefix("0X")) {
        Some(hex) => i32::from_str_radix(hex, 16).ok(),
        None => plain.parse().ok(),
    }
}
