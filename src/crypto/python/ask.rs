//! Which algorithms the calls and names of a program ask its libraries for.

use super::{
    super::{
        address::{Address, ADDRESS, HANDED},
        algorithms::{
            curve, hash, hmac, named, names_secret, size, ssh, test_name, tls, Algorithm, MT19937,
        },
        checks::{Checks, ADDRESS_UNCHECKED, MAYBE},
        derivations,
        settings::{self, Place, Start},
        shortened, Cryptography, Evidence, Occurrence, TlsVersions, WorkParameters, WorkValue,
        MAX_NAME,
    },
    checks::{is_client, is_unchecked, Told},
    commands::{self, Settings, Takes},
    connections,
    derives::Derives,
    flow::{is_table, picks, random_call, takes_range, Program, Term, Terms},
    libraries::{self, Arg, Means},
    module::{Asks, At, Module, Node, ScopeKind, Set},
    parser::Pass,
};
use crate::Budget;
use std::collections::{BTreeMap, BTreeSet, HashSet};

#[path = "linux_kernel.rs"]
mod linux_kernel;

const CHOSEN: &str = "an algorithm is chosen when it runs";
const RUNS: &str = "runs code that it puts together when it runs";
const COMMANDS: &str = "runs other programs, and which ones can't be told";
/// How much work the commands of all files may be.
const MAX_COMMANDS: usize = 64 << 20;
const ENVIRONMENT: &str = "gives settings to other programs that are only known when it runs";
const NAMES: &str = "gives or asks for names that it puts together when it runs";

pub(super) struct Asker<'a, 'p> {
    into: &'a mut Cryptography,
    pub(super) program: Program<'p>,
    module: u32,
    line: u32,
    scope: u32,
    /// The name of the last function that something was found in.
    around: Option<(u32, String)>,
    /// What of the libraries this file has used by now.
    used: HashSet<String>,
    /// Paddings that were told to be for a signature or for encryption.
    paddings: HashSet<(u32, u32)>,
    /// What isn't known of each library, and the first file that asks for it.
    unknown: BTreeMap<(Unknown, String), (String, BTreeSet<String>)>,
    /// References covered by a call or setting.
    covered: HashSet<At>,
    /// What was said of a line by now.
    said: HashSet<(u32, String)>,
    /// The file is one of a library that is reported as a whole.
    in_library: bool,
    /// Key derivations that the program does itself.
    derives: Derives,
    /// For the commands that are read.
    budget: Budget,
    kernel_sockets: BTreeMap<(u32, u32), bool>,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Unknown {
    /// Something of a library for cryptography.
    Asked,
    /// Its own name says that it could be about cryptography.
    Named,
}

/// Where the size, curve or key of something is to be found.
type Call = Option<(u32, u32)>;

/// `of_library` says of each folder whether it is one of a cryptography library.
pub(super) fn everything(into: &mut Cryptography, program: Program, of_library: &[bool]) {
    let modules = program.modules;
    let mut asker = Asker {
        into,
        program,
        module: 0,
        line: 0,
        scope: 0,
        around: None,
        used: HashSet::new(),
        paddings: HashSet::new(),
        unknown: BTreeMap::new(),
        covered: HashSet::new(),
        said: HashSet::new(),
        in_library: false,
        derives: Derives::default(),
        budget: Budget::of(MAX_COMMANDS),
        kernel_sockets: BTreeMap::new(),
    };
    for (number, module) in modules.iter().enumerate() {
        asker.module = number as u32;
        asker.used.clear();
        asker.around = None;
        asker.said.clear();
        asker.covered.clear();
        asker.in_library = of_library[module.place as usize];
        asker.file(module);
        if asker.program.steps == 0 {
            asker.into.missed(&module.path, super::FULL);
        }
    }
    asker.finish_kernel_sockets();
    asker.derived();
    for (number, name) in std::mem::take(&mut asker.program.unclear) {
        let module = &modules[number as usize];
        if !module.light && !of_library[module.place as usize] {
            let name = asker.program.names.text(name);
            let reason = format!(
                "imports {name}, and whether that is Python's own or the file here can't be told"
            );
            asker.into.missed(&module.path, reason);
        }
    }
    for ((kind, library), (path, names)) in std::mem::take(&mut asker.unknown) {
        let shown: Vec<_> = names.iter().take(MAX_SHOWN).cloned().collect();
        let more = match names.len().saturating_sub(MAX_SHOWN) {
            0 => String::new(),
            more => format!(" and {more} more"),
        };
        let names = shown.join(", ");
        let reason = match kind {
            Unknown::Asked => format!("asks {library} for things that are not known yet: {names}{more}"),
            Unknown::Named => format!(
                "imports from {library} what is about cryptography by its name and not known: {names}{more}"
            ),
        };
        asker.into.missed(&path, reason);
    }
}

/// How many of the names that aren't known are shown for each library.
const MAX_SHOWN: usize = 8;

/// How far apart the ends of a range are when anybody could try all of it.
const FEW: i64 = 100;

impl Asker<'_, '_> {
    fn here(&self) -> &Module {
        &self.program.modules[self.module as usize]
    }

    fn file(&mut self, module: &Module) {
        let made = (self.module, 0)..(self.module + 1, 0);
        let made: Vec<_> = self.program.made.range(made).copied().collect();
        for (_, line) in made {
            self.line = line;
            self.missed(NAMES);
        }
        let evidence = self.unused();
        self.named_generators(module);
        for (name, line, scope) in &module.constants {
            (self.line, self.scope) = (*line, *scope);
            if let Some(algorithm) = named(name) {
                self.found(algorithm, None, "its constants", evidence);
            }
        }
        for put in &module.puts {
            let into = self.program.terms(self.module, put.into);
            let is_own = |term: &Term| {
                matches!(term, Term::Library { path, from: None }
                    if self.program.names.text(*path) == "os.environ")
            };
            if into.iter().any(is_own) {
                (self.line, self.scope) = (put.line, 0);
                let mut settings = Settings::default();
                let more = put.more;
                self.program.settings(self.module, more, 0, &mut settings);
                self.set(&settings);
            }
        }
        for set in &module.sets {
            let Told { checks, maybe } = self.program.sets_checks(self.module, set);
            (self.line, self.scope) = (set.line, set.scope);
            if maybe {
                self.missed(MAYBE);
            }
            if checks != Checks::Unseen {
                let name = set.name.map_or("", |name| self.program.names.text(name));
                let symbol = name.to_owned();
                self.checked(checks, &symbol, Evidence::Config);
            }
            self.set_tls_version(set);
        }
        let mut paddings = Vec::new();
        for (number, call) in module.calls.iter().enumerate() {
            (self.line, self.scope) = (call.line, call.scope);
            for term in self.program.terms(self.module, call.function).iter() {
                match term {
                    Term::Function { module, scope, .. } | Term::Class(module, scope) => {
                        self.derives
                            .calls((self.module, self.scope), (*module, *scope));
                    }
                    Term::Library { path, from } => {
                        let path = self.program.names.text(*path).to_owned();
                        let here = (self.module, number as u32);
                        if path.ends_with("padding.PKCS1v15") {
                            paddings.push((here, call.line, call.scope));
                        }
                        self.called(&path, from.unwrap_or(here), number as u32, call);
                    }
                    Term::Open => self.on_unknown(number as u32, call),
                    _ => {}
                }
            }
        }
        for (at, line, scope) in paddings {
            if !self.paddings.contains(&at) {
                (self.line, self.scope) = (line, scope);
                self.missed("uses PKCS #1 v1.5, and whether to sign or to encrypt can't be told");
            }
        }
        for mention in &module.mentions {
            if self.covered.contains(&mention.value) {
                continue;
            }
            (self.line, self.scope) = (mention.line, mention.scope);
            for term in self.program.terms(self.module, mention.value).iter() {
                if let Term::Library { path, from } = term {
                    let path = self.program.names.text(*path).to_owned();
                    if self.foreign(&path, *from, None) {
                        continue;
                    }
                    if from.is_none() && !path.contains("()") {
                        self.mentioned(&path, mention.renamed);
                    }
                }
            }
        }
        for (value, line) in &module.imports {
            (self.line, self.scope) = (*line, 0);
            for term in self.program.terms(self.module, *value).iter() {
                if let Term::Library { path, from: None } = term {
                    let path = self.program.names.text(*path).to_owned();
                    self.imported(&path);
                }
            }
        }
    }

    fn set_tls_version(&mut self, set: &Set) {
        let Some(name) = set.name.map(|name| self.program.names.text(name)) else {
            return;
        };
        let (minimum, symbol) = match name {
            "minimum_version" => (true, "SSLContext.minimum_version"),
            "maximum_version" => (false, "SSLContext.maximum_version"),
            _ => return,
        };
        let objects = self.program.terms(self.module, set.object);
        let context = matches!(objects.as_slice(),
            [Term::Library { path, .. }]
                if matches!(
                    self.program.names.text(*path),
                    "ssl.SSLContext()"
                        | "ssl.create_default_context()"
                        | "ssl._create_unverified_context()"
                )
        );
        let values = self.program.terms(self.module, set.value);
        let path = match values.as_slice() {
            [Term::Library { path, .. }] => self.program.names.text(*path),
            _ => "",
        };
        if !context {
            if path.starts_with("ssl.TLSVersion.") {
                self.missed("sets a TLS version on a context that could not be read");
            }
            return;
        }
        let version = match libraries::look_up(path) {
            Some((Means::Tls(Some(version)), length))
                if path.starts_with("ssl.TLSVersion.") && path.len() == length =>
            {
                Some(version)
            }
            _ => None,
        };
        let place = self.occurrence(symbol, Evidence::OwnCall);
        let fact = version.map_or(TlsVersions::Open(0), |v| TlsVersions::bound(v, minimum));
        self.into
            .found_versions(place, fact)
            .versions
            .extend(version);
        if version.is_some() {
            self.covered.insert(set.value);
        } else {
            self.missed("sets a TLS version that could not be read");
        }
    }

    fn named_generators(&mut self, module: &Module) {
        self.program.steps = self.program.steps.saturating_sub(module.defs.len() as u64);
        if self.program.steps == 0 {
            return;
        }
        let mut sinks: Vec<_> = module
            .defs
            .iter()
            .filter(|((_, name), _)| names_secret(self.program.names.text(*name).as_bytes(), false))
            .collect();
        sinks.sort_unstable_by_key(|((scope, name), _)| (*scope, name.0));
        for (&(scope, _), values) in sinks {
            // All definitions must agree before this name counts as a destination.
            if let [value] = values.as_slice() {
                self.generator(*value, scope);
            }
        }
        for (scope, body) in module.scopes.iter().enumerate() {
            if let ScopeKind::Function { returns, .. } = &body.kind {
                if names_secret(self.program.names.text(body.name).as_bytes(), true) {
                    for value in returns {
                        self.generator(*value, scope as u32);
                    }
                }
            }
        }
    }

    fn generator(&mut self, value: At, scope: u32) {
        self.program.steps = self.program.steps.saturating_sub(1);
        if self.program.steps == 0 {
            return;
        }
        let module = &self.program.modules[self.module as usize];
        let terms = self.program.terms(self.module, value);
        let [Term::Library {
            path,
            from: Some((file, call)),
        }] = terms.as_slice()
        else {
            return;
        };
        let Some(symbol) = self
            .program
            .names
            .text(*path)
            .strip_suffix("()")
            .filter(|path| random_call(path))
        else {
            return;
        };
        if *file != self.module {
            return;
        }
        let source = &module.calls[*call as usize];
        let is_test = |at: u32| {
            test_name(
                self.program
                    .names
                    .text(module.scopes[at as usize].name)
                    .as_bytes(),
            )
        };
        if is_test(scope) || is_test(source.scope) {
            return;
        }
        let symbol = symbol.to_owned();
        if source.scope != scope {
            let Node::Call(step) = module.nodes[value as usize] else {
                return;
            };
            let wrapper = self
                .program
                .terms(self.module, module.calls[step as usize].function);
            if !matches!(wrapper.as_slice(), [Term::Function { module, scope, .. }]
                if *module == self.module && *scope == source.scope)
            {
                return;
            }
        }
        if self.is_one_of_few(&symbol, value, *call) {
            return;
        }
        let called = self.program.terms(self.module, source.function);
        if !matches!(called.as_slice(), [Term::Library { path, .. }] if random_call(self.program.names.text(*path)))
        {
            return;
        }
        let previous = (self.line, self.scope);
        (self.line, self.scope) = (source.line, source.scope);
        let place = self.occurrence(&symbol, Evidence::OwnCall);
        self.into.found(MT19937, None, place);
        (self.line, self.scope) = previous;
    }

    /// Whether a value is only what one call gives back, and that is one of few:
    /// a word from a list, the pin of a board, or a number to guess. A secret is
    /// drawn from more, or put together from many draws.
    fn is_one_of_few(&mut self, symbol: &str, mut value: At, call: u32) -> bool {
        let module = &self.program.modules[self.module as usize];
        let source = &module.calls[call as usize];
        if !picks(symbol) {
            let mut ends = [0, 0];
            let [(Pass::Place, first), rest @ ..] = source.args.as_slice() else {
                return false;
            };
            let (from, to) = match rest {
                [] => (None, *first),
                [(Pass::Place, second)] => (Some(*first), *second),
                _ => return false,
            };
            for (end, at) in ends.iter_mut().zip([from, Some(to)]) {
                let Some(at) = at else { continue };
                match self.program.terms(self.module, at).as_slice() {
                    [Term::Int(number)] => *end = *number,
                    _ => return false,
                }
            }
            if !takes_range(symbol) || ends[1].saturating_sub(ends[0]) > FEW {
                return false;
            }
        }
        for _ in 0..8 {
            let one = match module.nodes[value as usize] {
                Node::Call(at) if at == call => return true,
                Node::Call(_) => match &module.scopes[source.scope as usize].kind {
                    ScopeKind::Function { returns, .. } => returns.as_slice(),
                    _ => return false,
                },
                Node::Var(from, name) => {
                    let scope = self.program.scope_of(self.module, from, name);
                    match scope.and_then(|scope| module.defs.get(&(scope, name))) {
                        Some(values) => values.as_slice(),
                        None => return false,
                    }
                }
                _ => return false,
            };
            let [one] = one else { return false };
            value = *one;
        }
        false
    }

    /// The key derivations that the program does itself.
    fn derived(&mut self) {
        let modules = self.program.modules;
        for (number, module) in modules.iter().enumerate() {
            for (scope, one) in module.scopes.iter().enumerate() {
                let ScopeKind::Class { bases, .. } = &one.kind else {
                    continue;
                };
                let class = (number as u32, scope as u32);
                for base in bases {
                    for term in self.program.terms(number as u32, *base).iter() {
                        match term {
                            Term::Class(module, scope) => {
                                self.derives.calls(class, (*module, *scope));
                            }
                            Term::Library { path, .. } => {
                                let path = self.program.names.text(*path);
                                let name = match libraries::look_up(path) {
                                    Some((Means::Kdf(name, ..) | Means::Is(name), _)) => name,
                                    _ => continue,
                                };
                                if let Some(algorithm) = named(name) {
                                    self.derives.uses(class, &algorithm);
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
        let derives = std::mem::take(&mut self.derives);
        let (found, cut) = derives.found(modules, self.program.names);
        for number in cut {
            self.into
                .missed(&modules[number as usize].path, super::FULL);
        }
        let evidence = self.unused();
        for ((module, scope), name) in found {
            if self.module != module {
                self.around = None;
            }
            (self.module, self.scope) = (module, scope);
            self.line = self.here().scopes[scope as usize].line;
            if let Some(algorithm) = named(name) {
                self.found(algorithm, None, &derivations::symbol(name), evidence);
            }
        }
    }

    /// Nothing shows that anything uses what is found so, but a checkout has it.
    fn unused(&self) -> Evidence {
        match self.into.is_source {
            true => Evidence::Source,
            false => Evidence::LibraryName,
        }
    }

    pub(super) fn missed(&mut self, reason: impl Into<std::borrow::Cow<'static, str>>) {
        // Of these it is said already that not everything is told.
        let reason = reason.into();
        if !self.in_library && self.said.insert((self.line, reason.to_string())) {
            let path = &self.program.modules[self.module as usize].path;
            self.into.missed(path, reason);
        }
    }

    /// The function or class around this, by the name that a program has for it.
    fn caller(&mut self) -> String {
        if let Some((_, known)) = self.around.as_ref().filter(|(at, _)| *at == self.scope) {
            return known.clone();
        }
        let here = self.here();
        let mut names = Vec::new();
        let mut scope = self.scope;
        while scope != 0 {
            let one = &here.scopes[scope as usize];
            names.push(shortened(self.program.names.text(one.name), MAX_NAME));
            scope = one.around;
        }
        let file = self.program.import_name(self.module);
        names.extend(
            file.into_iter()
                .map(|name| shortened(self.program.names.text(name), MAX_NAME)),
        );
        names.reverse();
        let caller = names.join(".");
        self.around = Some((self.scope, caller.clone()));
        caller
    }

    pub(super) fn found(
        &mut self,
        algorithm: Algorithm,
        function: Option<&'static str>,
        symbol: &str,
        evidence: Evidence,
    ) {
        self.place(algorithm, function, symbol, evidence, None);
    }

    pub(super) fn place(
        &mut self,
        algorithm: Algorithm,
        function: Option<&'static str>,
        symbol: &str,
        evidence: Evidence,
        version: Option<&'static str>,
    ) {
        if evidence == Evidence::OwnCall {
            self.derives.uses((self.module, self.scope), &algorithm);
        }
        let place = self.occurrence(symbol, evidence);
        let finding = self.into.found(algorithm, function, place);
        finding.versions.extend(version);
    }

    /// TLS, and what the same place shows of its check of certificates.
    fn checked(&mut self, checks: Checks, symbol: &str, evidence: Evidence) {
        let place = self.occurrence(symbol, evidence);
        self.into.found_checked(checks, place);
    }

    fn occurrence(&mut self, symbol: &str, evidence: Evidence) -> Occurrence {
        let caller = self.caller();
        let here = self.here();
        let evidence = match evidence {
            Evidence::OwnCall if here.installed => Evidence::DependencyCall,
            evidence => evidence,
        };
        Occurrence {
            evidence,
            location: here.path.clone(),
            line: Some(self.line),
            symbol: symbol.replace("()", ""),
            caller: Some(caller),
            source: None,
        }
    }

    /// Everything that an argument can be, if it is there.
    pub(super) fn arg(&mut self, call: (u32, u32), wanted: Arg) -> Option<Terms> {
        match self.argument(call, wanted) {
            Ok(value) => Some(self.told(call.0, value)),
            Err(true) => Some(vec![Term::Open].into()),
            Err(false) => None,
        }
    }

    fn argument(&self, call: (u32, u32), wanted: Arg) -> Result<At, bool> {
        let (module, number) = call;
        let asks = &self.program.modules[module as usize].calls[number as usize];
        let mut place = 0;
        let mut spread = false;
        for (pass, value) in &asks.args {
            match pass {
                Pass::Place => {
                    if place == wanted.0 {
                        return Ok(*value);
                    }
                    place += 1;
                }
                Pass::Name(name) if self.program.names.text(*name) == wanted.1 => {
                    return Ok(*value);
                }
                Pass::Name(_) => {}
                Pass::Spread | Pass::Keywords => spread = true,
            }
        }
        // It could be in what is spread.
        Err(spread)
    }

    /// What the value can be, which is open if nothing is known of it.
    fn told(&mut self, module: u32, value: At) -> Terms {
        let terms = self.program.terms(module, value);
        if terms.is_empty() {
            return vec![Term::Open].into();
        }
        terms
    }

    /// A method of something that can't be told. A few say enough by themselves,
    /// or by what they are given.
    fn on_unknown(&mut self, number: u32, call: &Asks) {
        if self.is_unnamed(call.function) {
            self.missed(NAMES);
        }
        let Node::Attr(object, name) = self.here().nodes[call.function as usize] else {
            return;
        };
        let name = self.program.names.text(name).to_owned();
        self.method(&name, call);
        // A dictionary isn't meant, nor a library that was looked at already.
        let object = self.program.terms(self.module, object);
        let is_open = object.is_empty() || object.contains(&Term::Open);
        if is_open
            && !object
                .iter()
                .any(|term| matches!(term, Term::Library { .. }))
        {
            self.handed(&name, number);
        }
    }

    /// An https address that is given to something that isn't known.
    fn handed(&mut self, method: &str, number: u32) {
        let Some((last, names)) = connections::is_method(method) else {
            return;
        };
        // The way to ask can come before the address, as in `requests`.
        let is_tls = |at| {
            let addresses = self.program.address((self.module, number), (at, names));
            addresses.contains(&Address::Tls)
        };
        if (0..=last).any(is_tls) {
            self.missed(HANDED);
        }
    }

    /// Whether it is something of `globals()[name]`, and the name can't be told.
    fn is_unnamed(&mut self, mut at: At) -> bool {
        let modules = self.program.modules;
        let here = &modules[self.module as usize];
        let mut is_followed = false;
        loop {
            at = match here.nodes[at as usize] {
                Node::Attr(object, _) => object,
                Node::Var(scope, name) if !is_followed => {
                    is_followed = true;
                    match here.defs.get(&(scope, name)).map(|all| &all[..]) {
                        Some([only]) => *only,
                        _ => return false,
                    }
                }
                Node::Index(of, _) => {
                    let of = self.program.terms(self.module, of);
                    return of.iter().any(|term| {
                        matches!(term, Term::Library { path, .. }
                            if is_table(self.program.names.text(*path)))
                    });
                }
                _ => return false,
            };
        }
    }

    fn method(&mut self, name: &str, call: &Asks) {
        match name {
            "sign" | "verify" | "encrypt" | "decrypt" => {}
            // `context.set_verify(SSL.VERIFY_NONE, …)` of pyOpenSSL
            "set_verify" => {
                let Some((Pass::Place, first)) = call.args.first() else {
                    return;
                };
                let terms = self.program.terms(self.module, *first);
                let is_none = |term: &Term| {
                    matches!(term, Term::Library { path, .. }
                        if self.program.names.text(*path).ends_with("SSL.VERIFY_NONE"))
                };
                match terms.iter().filter(|term| is_none(term)).count() {
                    0 => {}
                    count if count == terms.len() => {
                        self.checked(Checks::Off, name, Evidence::Config);
                    }
                    _ => self.missed(MAYBE),
                }
                return;
            }
            "set_ciphers" | "set_ciphersuites" | "set_cipher_list" => {
                return self
                    .missed("sets which ciphers TLS may use, and that list is not read yet");
            }
            "set_ecdh_curve" => {
                for (_, value) in &call.args {
                    for term in self.program.terms(self.module, *value).iter() {
                        if let Term::Text(text) = term {
                            let known = curve(self.program.names.text(*text));
                            if let (Some(ecdh), Some(_)) = (named("ECDH"), known) {
                                self.found(ecdh.with(known), None, name, Evidence::OwnCall);
                            }
                        }
                    }
                }
                return;
            }
            _ => return,
        }
        let function = libraries::function(name);
        for (_, value) in &call.args {
            for term in self.program.terms(self.module, *value).iter() {
                let Term::Library {
                    path,
                    from: Some(from),
                } = term
                else {
                    continue;
                };
                let path = self.program.names.text(*path).to_owned();
                let algorithm = match path.strip_suffix("()") {
                    Some(path) if path.ends_with(".asymmetric.padding.PKCS1v15") => {
                        self.paddings.insert(*from);
                        match name {
                            "sign" | "verify" => "RSASSA-PKCS1",
                            _ => "RSAES-PKCS1",
                        }
                    }
                    Some(path) if path.ends_with(".asymmetric.padding.PSS") => "RSASSA-PSS",
                    Some(path) if path.ends_with(".asymmetric.padding.OAEP") => "RSAES-OAEP",
                    Some(path) if path.ends_with(".asymmetric.ec.ECDSA") => "ECDSA",
                    _ => continue,
                };
                if let Some(algorithm) = named(algorithm) {
                    self.found(algorithm, function, &path, Evidence::OwnCall);
                }
            }
        }
    }

    /// Something of a library is called. `from` is the call that made what it is
    /// a method of, or else this one.
    fn called(&mut self, path: &str, from: (u32, u32), number: u32, call: &Asks) {
        if self.kernel_socket(path, from, number) {
            return;
        }
        let inputs: &[(usize, &str)] = match path {
            "hmac.new" | "hmac.HMAC" | "hmac.digest" => &[(0, "key")],
            "hashlib.pbkdf2_hmac" => &[(1, "password"), (2, "salt")],
            "hashlib.scrypt" => &[(0, "password"), (usize::MAX, "salt")],
            "cryptography.hazmat.primitives.ciphers.algorithms.AES" => &[(0, "key")],
            _ => &[],
        };
        if !inputs.is_empty()
            && matches!(
                self.program.terms(self.module, call.function).as_slice(),
                [Term::Library { .. }]
            )
        {
            let here = (self.module, number);
            for &(index, name) in inputs {
                if let Ok(value) = self.argument(here, Arg(index, name)) {
                    self.generator(value, call.scope);
                }
            }
        }
        if self.foreign(path, Some(from), Some((self.module, number))) {
            return;
        }
        if path == "functools.partial" {
            return self.partly(from, call);
        }
        match path {
            "importlib.import_module" | "builtins.__import__" => return self.imports(call),
            "builtins.exec" | "builtins.eval" => return self.runs(call),
            _ => {}
        }
        let mut told = Told::default();
        let mut may_connect = is_client(path);
        if may_connect || connections::opens(path).is_some() {
            told = self.program.checks((self.module, number), path);
        }
        if may_connect && told.checks != Checks::Unseen {
            self.checked(told.checks, path, Evidence::OwnCall);
        }
        if let Some(place) = connections::opens(path) {
            for address in self.program.address((self.module, number), place) {
                may_connect |= address != Address::Plain;
                match address {
                    Address::Plain => {}
                    Address::Tls => self.checked(told.checks, path, Evidence::OwnCall),
                    Address::Open if told.checks == Checks::Off => self.missed(ADDRESS_UNCHECKED),
                    Address::Open => self.missed(ADDRESS),
                }
            }
        }
        if told.maybe && may_connect {
            self.missed(MAYBE);
        }
        if !libraries::is_basic(path) && !libraries::is_known(path) {
            self.handed(libraries::last_name(path), number);
        }
        if path == "os.putenv" {
            let mut settings = Settings::default();
            self.program.put((self.module, number), &mut settings);
            return self.set(&settings);
        }
        if let Some(takes) = commands::starts(path) {
            return self.starts(takes, number, call);
        }
        let (name, rest) = libraries::split(path);
        if rest.is_empty() || libraries::look_up(path).is_some_and(|(_, known)| known == path.len())
        {
            return self.asks(path, Some(from), None, true);
        }
        // A method of what a call gave.
        let method = libraries::last_name(path).to_owned();
        self.method(&method, call);
        if matches!(method.as_str(), "sign" | "verify")
            && name.starts_with("cryptography.hazmat.primitives.asymmetric.rsa.")
        {
            let index = if method == "sign" { 2 } else { 3 };
            for digest in self.hashes((self.module, number), Arg(index, "algorithm"), None) {
                self.found(
                    digest.for_signature(),
                    libraries::function(&method),
                    path,
                    Evidence::OwnCall,
                );
            }
        }
        if let Some(function) = libraries::function(&method) {
            let is_direct = rest.matches("()").count() == 1
                || rest.contains("public_key")
                || rest.contains("private_key");
            if is_direct && libraries::is_known(name) {
                self.asks(name, Some(from), Some(function), true);
            }
        }
    }

    /// `partial(hashlib.new, "md5")`, whose first argument is what is called.
    fn partly(&mut self, at: (u32, u32), call: &Asks) {
        let Some((_, first)) = call.args.first() else {
            return;
        };
        for term in self.program.terms(self.module, *first).iter() {
            if let Term::Library { path, from: None } = term {
                let path = self.program.names.text(*path).to_owned();
                // Its own arguments come after it.
                let means = libraries::look_up(&path).map(|(means, _)| means);
                let (arg, means) = match means {
                    Some(Means::Hash(Arg(place, name), default)) => {
                        let arg = Arg(place + 1, name);
                        (arg, Means::Hash(arg, default))
                    }
                    Some(Means::Hmac(Arg(place, name), default)) => {
                        let arg = Arg(place + 1, name);
                        (arg, Means::Hmac(arg, default))
                    }
                    Some(Means::Kdf(kdf, Arg(place, name), default)) => {
                        let arg = Arg(place + 1, name);
                        (arg, Means::Kdf(kdf, arg, default))
                    }
                    _ => continue,
                };
                self.covered.insert(*first);
                if self.arg(at, arg).is_some() {
                    self.with_arguments(&path, means, at, None);
                } else {
                    // What is missing is given where the outcome is called.
                    self.handed_on(&path, means);
                }
            }
        }
    }

    /// Another program is started, which is read as in a script for the shell.
    fn starts(&mut self, takes: Takes, number: u32, call: &Asks) {
        // What it reads can be a script.
        let is_fed = call.args.iter().any(|(pass, _)| {
            matches!(pass, Pass::Name(name)
                if matches!(self.program.names.text(*name), "stdin" | "input"))
        });
        let commands = self.program.commands((self.module, number), takes);
        let settings =
            self.program
                .environment((self.module, number), takes, self.budget.is_spent());
        self.set(&settings);
        for command in commands {
            match command {
                Some(command) => self.started(Some(command), is_fed, None),
                None => self.missed(COMMANDS),
            }
        }
    }

    /// Settings for the programs that this one starts, or for itself.
    fn set(&mut self, settings: &Settings) {
        if settings.is_open {
            self.missed(ENVIRONMENT);
        }
        if !settings.is_empty() {
            self.started(None, false, Some(settings));
        }
    }

    fn started(&mut self, start: Option<Start>, is_fed: bool, settings: Option<&Settings>) {
        let caller = self.caller();
        let modules = self.program.modules;
        let here = &modules[self.module as usize];
        let names = &*self.program.names;
        let place = Place {
            path: &here.path,
            line: self.line,
            source: None,
            caller: &caller,
            installed: here.installed,
            is_fed,
            settings: settings
                .into_iter()
                .flat_map(|settings| settings.words(names)),
        };
        settings::started(self.into, &self.budget, place, start);
    }

    /// The text that is run would have to be read as a program too.
    fn runs(&mut self, call: &Asks) {
        let Some((_, code)) = call.args.first() else {
            return;
        };
        if let Node::Text(text) = self.here().nodes[*code as usize] {
            if !super::names_cryptography(self.program.names.text(text)) {
                return;
            }
        }
        self.missed(RUNS);
    }

    /// A module by a name that the code puts together.
    fn imports(&mut self, call: &Asks) {
        let Some((_, first)) = call.args.first() else {
            return;
        };
        for term in self.program.terms(self.module, *first).iter() {
            match term {
                // The call then gives that module.
                Term::Text(_) => {}
                _ => self.missed("imports modules that it chooses when it runs"),
            }
        }
    }

    /// Something of a library is named and not called, such as `hashlib.sha256`
    /// given to `hmac.new`.
    fn mentioned(&mut self, path: &str, renamed: bool) {
        if matches!(path, "builtins.exec" | "builtins.eval") && !renamed {
            return self.missed(RUNS);
        }
        if connections::opens(path).is_some_and(|(at, _)| at != usize::MAX) && !renamed {
            return self.missed(ADDRESS);
        }
        if commands::starts(path).is_some() && !renamed {
            return self.missed(COMMANDS);
        }
        self.asks(path, None, None, !renamed);
    }

    fn imported(&mut self, path: &str) {
        let is_known = libraries::is_known(path);
        if !is_known && libraries::look_up(path).is_none() {
            // Python's own aren't about cryptography, whatever they are called.
            let name = path.trim_start_matches('.');
            if settings::word(name.as_bytes()).is_some() && !path.starts_with("builtins.") {
                self.unknown(path, Unknown::Named);
            }
            return;
        }
        if self.used.contains(path) {
            return;
        }
        match libraries::look_up(path) {
            Some((Means::Is(name), known)) if known == path.len() => {
                if let Some(algorithm) = named(name) {
                    self.found(algorithm, None, path, Evidence::LibraryName);
                }
            }
            Some(_) => {}
            None => self.unknown(path, Unknown::Asked),
        }
    }

    fn unknown(&mut self, path: &str, kind: Unknown) {
        let (name, _) = libraries::split(path);
        let inner = name.trim_start_matches('.');
        let end = inner.find('.').map(|end| end + name.len() - inner.len());
        let (library, rest) = end.map_or((name, name), |end| (&name[..end], &name[end + 1..]));
        if self.in_library {
            return;
        }
        let path = &self.program.modules[self.module as usize].path;
        let entry = self.unknown.entry((kind, plain(library).to_owned()));
        let (_, names) = entry.or_insert_with(|| (path.clone(), BTreeSet::new()));
        if names.len() < 1000 {
            names.insert(plain(rest).to_owned());
        }
    }

    /// `call` is there if it is called, and `counts` is false if the thing only
    /// gets another name.
    fn asks(&mut self, path: &str, call: Call, function: Option<&'static str>, counts: bool) {
        let is_known = libraries::is_known(path);
        let Some((means, _)) = libraries::look_up(path) else {
            if path.ends_with(".*") && is_known {
                self.missed(CHOSEN);
            } else if is_known {
                self.unknown(path, Unknown::Asked);
            }
            return;
        };
        if self.used.len() < 100_000 {
            self.used.insert(path.to_owned());
        }
        let function = function.or_else(|| libraries::function(libraries::last_name(path)));
        // The class of a key is mostly named to tell what a key is.
        let is_class = call.is_none() && path.ends_with("Key");
        let own = match is_class {
            true => Evidence::LibraryName,
            false => Evidence::OwnCall,
        };
        // Also where the hash in it can't be told.
        let name = match means {
            Means::Hash(..) => "SHA-256",
            Means::Hmac(..) => "HMAC",
            Means::Kdf(name, ..) => name,
            _ => "",
        };
        if let Some(algorithm) = named(name) {
            self.derives.uses((self.module, self.scope), &algorithm);
        }
        match means {
            Means::Quiet => {}
            Means::Is(name) => {
                let bits = path
                    .rsplit('.')
                    .next()
                    .unwrap_or_default()
                    .strip_prefix("AES");
                let bits = bits.and_then(|bits| size(bits.parse().ok()?));
                if let Some(algorithm) = named(name) {
                    let work =
                        call.map_or_else(WorkParameters::default, |call| self.work(path, call));
                    if work.is_empty() {
                        if path.starts_with("hashlib.")
                            && matches!(algorithm.primitive, Some("hash" | "xof"))
                            && !path.contains("()")
                            && call.is_some_and(|call| self.declared_non_security(call))
                        {
                            self.declared_hash(algorithm.with(bits), function, path);
                        } else {
                            self.found(algorithm.with(bits), function, path, own);
                        }
                    } else {
                        self.found_work(algorithm.with(bits), function, path, work);
                    }
                }
            }
            Means::All(names) => {
                for name in names {
                    if let Some((name, bits)) = name.strip_suffix("-128").map(|n| (n, "128")) {
                        if let Some(algorithm) = named(name) {
                            self.found(algorithm.with(Some(bits)), function, path, own);
                        }
                    } else if let Some(algorithm) = named(name) {
                        self.found(algorithm, function, path, own);
                    }
                }
            }
            Means::Type(name) => {
                if let Some(algorithm) = named(name) {
                    let evidence = match call {
                        Some(_) => Evidence::OwnCall,
                        None => Evidence::LibraryName,
                    };
                    self.found(algorithm, function, path, evidence);
                }
            }
            Means::Tls(version) => {
                let unchecked = is_unchecked(path);
                if unchecked {
                    self.checked(Checks::Off, path, own);
                }
                if let Some(facts) = call.and_then(|call| self.tls_method(path, call)) {
                    let place = self.occurrence(path, own);
                    self.into.found_versions(place, facts);
                } else if !unchecked
                    && (version.is_some()
                        || !call.is_some_and(|call| {
                            is_client(path)
                                && self.program.checks(call, path).checks != Checks::Unseen
                        }))
                {
                    self.place(tls(), None, path, own, version);
                }
            }
            Means::Named => self.jose_name(path, &path[path.rfind('.').map_or(0, |at| at + 1)..]),
            Means::Ssh => self.found(ssh(), None, path, own),
            means => match call {
                Some(call) => self.with_arguments(path, means, call, function),
                // Whoever gets it calls it with what isn't seen here.
                None if counts => self.handed_on(path, means),
                None => {}
            },
        }
    }

    fn tls_method(&mut self, path: &str, call: (u32, u32)) -> Option<TlsVersions> {
        let argument = match path {
            "ssl.SSLContext" | "_ssl._SSLContext" => Arg(0, "protocol"),
            "ssl._create_stdlib_context" | "ssl._create_unverified_context" => Arg(0, "protocol"),
            "ssl.wrap_socket" => Arg(5, "ssl_version"),
            "ssl.get_server_certificate" => Arg(1, "ssl_version"),
            "OpenSSL.SSL.Context" => Arg(0, "method"),
            _ => return None,
        };
        let Some(values) = self.arg(call, argument) else {
            return Some(TlsVersions::Open(0));
        };
        if values.as_slice() == [Term::Nothing]
            && matches!(
                path,
                "ssl._create_stdlib_context" | "ssl._create_unverified_context"
            )
        {
            return Some(TlsVersions::Open(0));
        }
        if let [Term::Library { path, from: None }] = values.as_slice() {
            let name = self.program.names.text(*path);
            if name.starts_with("ssl.PROTOCOL_") || name.starts_with("OpenSSL.SSL.") {
                if let Some((Means::Tls(Some(version)), _)) =
                    libraries::look_up(name).filter(|(_, length)| *length == name.len())
                {
                    return Some(TlsVersions::list([version]));
                }
            }
            if matches!(
                name,
                "ssl.PROTOCOL_TLS"
                    | "ssl.PROTOCOL_TLS_CLIENT"
                    | "ssl.PROTOCOL_TLS_SERVER"
                    | "ssl.PROTOCOL_SSLv23"
                    | "OpenSSL.SSL.TLS_METHOD"
                    | "OpenSSL.SSL.TLS_CLIENT_METHOD"
                    | "OpenSSL.SSL.TLS_SERVER_METHOD"
                    | "OpenSSL.SSL.SSLv23_METHOD"
            ) {
                return Some(TlsVersions::Open(0));
            }
        }
        self.missed("sets a TLS version that could not be read");
        Some(TlsVersions::Open(0))
    }

    // Python 3.9+ hashlib constructors. Only literal False records the
    // author's declaration. Do not infer it from a variable or truthiness.
    fn declared_non_security(&mut self, call: (u32, u32)) -> bool {
        matches!(
            self.hash_keyword(call, "usedforsecurity"),
            Some(Node::Bool(false))
        )
    }

    // Accept one literal keyword, including an unmodified ** dictionary.
    // A runtime key could override an earlier value.
    fn hash_keyword(&mut self, call: (u32, u32), wanted: &str) -> Option<Node> {
        match self.read_hash_keyword(call, wanted) {
            Ok(value) => value,
            Err(()) => {
                self.missed("has hashlib keyword arguments that could not be resolved");
                None
            }
        }
    }

    fn read_hash_keyword(
        &mut self,
        (module, number): (u32, u32),
        wanted: &str,
    ) -> Result<Option<Node>, ()> {
        let modules = self.program.modules;
        let here = &modules[module as usize];
        let mut found = None;
        for (pass, value) in &here.calls[number as usize].args {
            self.program.steps = self.program.steps.saturating_sub(1);
            if self.program.steps == 0 {
                return Err(());
            }
            match pass {
                Pass::Name(key) if self.program.names.text(*key) == wanted => {
                    if found.replace(here.nodes[*value as usize]).is_some() {
                        return Err(());
                    }
                }
                Pass::Keywords => {
                    // A fresh dict made entirely from keyword arguments has
                    // no positional mapping or later mutations to account for.
                    if let Node::Call(index) = here.nodes[*value as usize] {
                        let call = &here.calls[index as usize];
                        let target = self.program.terms(module, call.function);
                        if matches!(target.as_slice(), [Term::Library { path, .. }]
                            if self.program.names.text(*path) == "builtins.dict")
                        {
                            for (pass, at) in &call.args {
                                self.program.steps = self.program.steps.saturating_sub(1);
                                if self.program.steps == 0 {
                                    return Err(());
                                }
                                let Pass::Name(key) = pass else {
                                    return Err(());
                                };
                                if self.program.names.text(*key) == wanted
                                    && found.replace(here.nodes[*at as usize]).is_some()
                                {
                                    return Err(());
                                }
                            }
                            continue;
                        }
                    }
                    let terms = self.program.terms(module, *value);
                    let [Term::Many(m, at)] = terms.as_slice() else {
                        return Err(());
                    };
                    let whole = self.program.whole(*m, *at);
                    if !whole.is_all || whole.parts.len() != 1 {
                        return Err(());
                    }
                    let dict = &modules[*m as usize];
                    let Node::Dict(from, count) = dict.nodes[*at as usize] else {
                        return Err(());
                    };
                    for [key, value] in dict.part(from, count).as_chunks::<2>().0 {
                        self.program.steps = self.program.steps.saturating_sub(1);
                        if self.program.steps == 0 {
                            return Err(());
                        }
                        let Node::Text(key) = dict.nodes[*key as usize] else {
                            return Err(());
                        };
                        if self.program.names.text(key) == wanted
                            && found.replace(dict.nodes[*value as usize]).is_some()
                        {
                            return Err(());
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(found)
    }

    fn declared_hash(&mut self, algorithm: Algorithm, function: Option<&'static str>, path: &str) {
        self.derives.uses((self.module, self.scope), &algorithm);
        let place = self.occurrence(path, Evidence::OwnCall);
        self.into.add_place(
            algorithm,
            function,
            place,
            &std::collections::BTreeSet::new(),
            Default::default(),
            super::super::CallParameters::Hash {
                usedforsecurity: false,
            },
        );
    }

    fn found_work(
        &mut self,
        algorithm: Algorithm,
        function: Option<&'static str>,
        path: &str,
        work: WorkParameters,
    ) {
        self.derives.uses((self.module, self.scope), &algorithm);
        let place = self.occurrence(path, Evidence::OwnCall);
        self.into.found_with_work(algorithm, function, place, work);
    }

    fn work(&mut self, path: &str, call: (u32, u32)) -> WorkParameters {
        // Paths here have already been resolved by the library reader.
        let parameters: &[(&str, Arg, bool)] = match path {
            "hashlib.pbkdf2_hmac" | "_hashlib.pbkdf2_hmac" => {
                &[("iterations", Arg(3, "iterations"), false)]
            }
            "django.utils.crypto.pbkdf2" => &[("iterations", Arg(2, "iterations"), false)],
            "hashlib.scrypt" | "_hashlib.scrypt" => &[
                ("n", Arg(usize::MAX, "n"), false),
                ("r", Arg(usize::MAX, "r"), false),
                ("p", Arg(usize::MAX, "p"), false),
            ],
            "Crypto.Protocol.KDF.PBKDF2" | "Cryptodome.Protocol.KDF.PBKDF2" => {
                &[("iterations", Arg(3, "count"), true)]
            }
            "Crypto.Protocol.KDF.scrypt" | "Cryptodome.Protocol.KDF.scrypt" => &[
                ("n", Arg(3, "N"), false),
                ("r", Arg(4, "r"), false),
                ("p", Arg(5, "p"), false),
            ],
            "Crypto.Protocol.KDF.bcrypt" | "Cryptodome.Protocol.KDF.bcrypt" => {
                &[("cost", Arg(1, "cost"), false)]
            }
            "cryptography.hazmat.primitives.kdf.pbkdf2.PBKDF2HMAC" => {
                &[("iterations", Arg(3, "iterations"), false)]
            }
            "cryptography.hazmat.primitives.kdf.scrypt.Scrypt" => &[
                ("n", Arg(2, "n"), false),
                ("r", Arg(3, "r"), false),
                ("p", Arg(4, "p"), false),
            ],
            "bcrypt.gensalt" => &[("cost", Arg(0, "rounds"), true)],
            "bcrypt.kdf" => &[("iterations", Arg(3, "rounds"), false)],
            "argon2.PasswordHasher"
            | "argon2.low_level.hash_secret"
            | "argon2.low_level.hash_secret_raw" => {
                let (start, default) = if path == "argon2.PasswordHasher" {
                    (0, true)
                } else {
                    (2, false)
                };
                return [
                    ("passes", Arg(start, "time_cost"), default),
                    ("memory-kib", Arg(start + 1, "memory_cost"), default),
                    ("lanes", Arg(start + 2, "parallelism"), default),
                ]
                .into_iter()
                .map(|(name, arg, default)| (name, self.work_value(call, arg, default)))
                .collect();
            }
            _ => &[],
        };
        parameters
            .iter()
            .map(|&(name, arg, default)| (name, self.work_value(call, arg, default)))
            .collect()
    }

    fn work_value(&mut self, (module, number): (u32, u32), arg: Arg, default: bool) -> WorkValue {
        let args = &self.program.modules[module as usize].calls[number as usize].args;
        let (mut index, mut may_shift, mut position) = (0, false, None);
        let mut keyword = None;
        for &(pass, value) in args {
            match pass {
                Pass::Spread | Pass::Keywords => may_shift = true,
                Pass::Place => {
                    if index == arg.0 && !may_shift {
                        position = Some(value);
                    }
                    index += 1;
                }
                Pass::Name(name) if self.program.names.text(name) == arg.1 => keyword = Some(value),
                Pass::Name(_) => {}
            }
        }
        let Some(value) = keyword.or(position) else {
            return if default && !may_shift {
                WorkValue::Default
            } else {
                WorkValue::AtRuntime
            };
        };
        let terms = self.told(module, value);
        let number = match terms.as_slice() {
            [Term::Int(number)] => Some(*number),
            _ => None,
        };
        WorkValue::number(number)
    }

    fn handed_on(&mut self, path: &str, means: Means) {
        let (name, is_all) = match means {
            Means::Keyed(name, _)
            | Means::Sized(name, _)
            | Means::OnCurve(name, ..)
            | Means::WithMode(name) => (named(name), true),
            // The hash in it is still to be told.
            Means::Kdf(name, ..) => (named(name), false),
            Means::Hmac(..) => (named("HMAC"), false),
            _ => (None, false),
        };
        if let Some(algorithm) = name {
            self.found(algorithm, None, path, Evidence::OwnCall);
        }
        if !is_all {
            self.missed(CHOSEN);
        }
    }

    fn with_arguments(
        &mut self,
        path: &str,
        means: Means,
        call: (u32, u32),
        function: Option<&'static str>,
    ) {
        let own = Evidence::OwnCall;
        match means {
            Means::Hash(arg, default) => {
                let declared = path == "hashlib.new" && self.declared_non_security(call);
                let spread_name = if path == "hashlib.new" && self.argument(call, arg) == Err(true)
                {
                    match self.hash_keyword(call, "name") {
                        Some(Node::Text(key)) => hash(self.program.names.text(key)),
                        _ => None,
                    }
                } else {
                    None
                };
                let hashes =
                    spread_name.map_or_else(|| self.hashes(call, arg, default), |h| vec![h]);
                for hash in hashes {
                    if declared {
                        self.declared_hash(hash, None, path);
                    } else {
                        self.found(hash, None, path, own);
                    }
                }
            }
            Means::Hmac(arg, default) => {
                let hashes = self.hashes(call, arg, default);
                if hashes.is_empty() {
                    self.found_named("HMAC", function, path);
                }
                for hash in hashes {
                    if let Some(mac) = hmac(hash.name) {
                        self.found(mac, None, path, own);
                    }
                }
            }
            Means::Kdf(name, arg, default) => {
                if let Some(algorithm) = named(name) {
                    let work = self.work(path, call);
                    self.found_work(algorithm, None, path, work);
                }
                for hash in self.hashes(call, arg, default) {
                    if name == "PBKDF1" {
                        self.found(hash, None, path, own);
                    } else if let Some(mac) = hmac(hash.name) {
                        self.found(mac, None, path, own);
                    }
                }
            }
            Means::Sized(name, arg) => {
                let sizes = self.arg(call, arg);
                let bits: Vec<_> = sizes
                    .iter()
                    .flat_map(|all| all.iter())
                    .map(bits_of)
                    .collect();
                self.sizes(name, &bits, function, path);
            }
            Means::Keyed(name, arg) => {
                let keys = self.arg(call, arg);
                let keys: Vec<_> = keys.iter().flat_map(|all| all.iter().copied()).collect();
                let bits: Vec<_> = keys.into_iter().map(|key| self.key_bits(key)).collect();
                self.sizes(name, &bits, function, path);
            }
            Means::OnCurve(name, arg, default) => {
                let curves = self.arg(call, arg);
                let mut all: Vec<Option<&'static str>> = Vec::new();
                for term in curves.iter().flat_map(|all| all.iter()) {
                    all.push(self.curve(*term));
                }
                if all.is_empty() {
                    all.push(default);
                }
                for curve in all {
                    match curve
                        .and_then(named)
                        .filter(|own| own.name.starts_with(['E', 'X']))
                    {
                        // Those have a name of their own.
                        Some(own_name) => self.found(own_name, function, path, own),
                        None => {
                            if let Some(algorithm) = named(name) {
                                self.found(algorithm.with(curve), function, path, own);
                            }
                        }
                    }
                }
            }
            Means::Cipher => self.cipher(path, call),
            Means::WithMode(name) => self.with_mode(path, name, call),
            Means::SignsWith(arg) => {
                let mut known = false;
                for term in self.arg(call, arg).iter().flat_map(|all| all.iter()) {
                    if let Term::Library { path: key, .. } = term {
                        let key = self.program.names.text(*key).to_owned();
                        let name = match () {
                            () if key.contains(".ECC.") => "ECDSA",
                            () if key.contains(".DSA.") => "DSA",
                            () => continue,
                        };
                        known = true;
                        self.found_named(name, function, path);
                    }
                }
                if !known {
                    self.missed(CHOSEN);
                }
            }
            Means::SignatureHash(scheme, arg) => {
                if let Some(algorithm) = named(scheme) {
                    self.found(algorithm.for_signature(), function, path, own);
                }
                if let Some(arg) = arg {
                    for digest in self.hashes(call, arg, None) {
                        self.found(digest.for_signature(), function, path, own);
                    }
                } else {
                    self.missed(CHOSEN);
                }
            }
            Means::Oqs(family) => {
                let Some(terms) = self.arg(call, Arg(0, "alg_name")) else {
                    self.missed(CHOSEN);
                    return;
                };
                if terms.is_empty() {
                    self.missed(CHOSEN);
                }
                for &term in terms.iter() {
                    let known = match term {
                        Term::Text(text) => crate::crypto::native::oqs_parameter(
                            family,
                            self.program.names.text(text),
                        ),
                        _ => None,
                    };
                    match known {
                        Some(algorithm) => self.found(algorithm, None, path, own),
                        None => self.missed(CHOSEN),
                    }
                }
            }
            Means::Jose(arg, default) => self.jose(path, call, arg, default),
            Means::Header => self.header(path, call),
            Means::Schemes(arg) => self.schemes(path, call, arg),
            // The call that it is given to says what it is for.
            Means::Pkcs1 => {}
            _ => {}
        }
    }

    fn found_named(&mut self, name: &str, function: Option<&'static str>, symbol: &str) {
        if let Some(algorithm) = named(name) {
            self.found(algorithm, function, symbol, Evidence::OwnCall);
        }
    }

    /// The algorithm with each size, or without one if none is known.
    fn sizes(
        &mut self,
        name: &str,
        bits: &[Option<i64>],
        function: Option<&'static str>,
        symbol: &str,
    ) {
        let Some(algorithm) = named(name) else { return };
        // No library makes such keys, so that number is for something else that
        // can come this way.
        let least = if matches!(name, "RSA" | "DSA" | "DH") {
            512
        } else {
            0
        };
        let bits = bits
            .iter()
            .filter(|bits| bits.is_none_or(|bits| bits >= least));
        let known = bits
            .flatten()
            .filter_map(|bits| size(i32::try_from(*bits).ok()?));
        let mut known: Vec<_> = known.map(Some).collect();
        if known.is_empty() {
            known.push(None);
        }
        for bits in known {
            self.found(algorithm.with(bits), function, symbol, Evidence::OwnCall);
        }
    }

    /// How long the key is, where the code says how it is made.
    fn key_bits(&mut self, key: Term) -> Option<i64> {
        match key {
            Term::Bytes(length, _) => Some(i64::from(length) * 8),
            Term::Library {
                path,
                from: Some(from),
            } => {
                let path = self.program.names.text(path).to_owned();
                let path = path.strip_suffix("()")?;
                let (arg, unit) = match path {
                    "os.urandom"
                    | "secrets.token_bytes"
                    | "nacl.utils.random"
                    | "Crypto.Random.get_random_bytes"
                    | "Cryptodome.Random.get_random_bytes" => (Arg(0, "nbytes"), 8),
                    path if path.ends_with(".generate_key") && path.contains(".aead.") => {
                        (Arg(0, "bit_length"), 1)
                    }
                    "hashlib.sha256().digest" => return Some(256),
                    "hashlib.md5().digest" => return Some(128),
                    _ => return None,
                };
                let terms = self.arg(from, arg)?;
                match terms[..] {
                    [Term::Int(number)] => number.checked_mul(unit),
                    _ => None,
                }
            }
            _ => None,
        }
    }

    fn curve(&mut self, term: Term) -> Option<&'static str> {
        let text = match term {
            Term::Text(text) => {
                let text = self.program.names.text(text).to_owned();
                match text.to_ascii_lowercase().as_str() {
                    "ed25519" => return Some("Ed25519"),
                    "ed448" => return Some("Ed448"),
                    "curve25519" | "x25519" => return Some("X25519"),
                    "curve448" | "x448" => return Some("X448"),
                    _ => curve(&text),
                }
            }
            Term::Library { path, .. } => {
                let path = self.program.names.text(path);
                libraries::curve_of(path)
            }
            _ => None,
        };
        if text.is_none() {
            self.missed("a curve is chosen when it runs");
        }
        text
    }

    /// The hashes that an argument can be. What can't be told is reported.
    fn hashes(
        &mut self,
        call: (u32, u32),
        arg: Arg,
        default: Option<&'static str>,
    ) -> Vec<Algorithm> {
        let Some(terms) = self.arg(call, arg) else {
            if default.is_none() {
                self.missed(CHOSEN);
            }
            return default.and_then(hash).into_iter().collect();
        };
        let mut out = Vec::new();
        for term in terms.iter() {
            let known = match term {
                Term::Text(text) | Term::EnumText(text, true) => {
                    let text = self.program.names.text(*text).to_owned();
                    // Stands for none in Python's own, which then refuses it.
                    if text.is_empty() {
                        continue;
                    }
                    let known = hash(&text);
                    if known.is_none() {
                        // It could be anything, also something to be kept secret.
                        let shown = match settings::word(text.as_bytes()) {
                            Some(_) => plain(&text),
                            None => HIDDEN,
                        };
                        self.missed(format!("asks for a hash that is not known: {shown}"));
                        continue;
                    }
                    known
                }
                Term::Library { path, .. } => libraries::hash_of(self.program.names.text(*path)),
                // `digestmod=None`
                Term::Nothing => match default {
                    Some(default) => hash(default),
                    None => continue,
                },
                _ => None,
            };
            match known {
                Some(known) => out.push(known),
                None => self.missed(CHOSEN),
            }
        }
        out
    }

    /// `Cipher(algorithms.AES(key), modes.CBC(iv))`
    fn cipher(&mut self, path: &str, call: (u32, u32)) {
        let ciphers = self.arg(call, Arg(0, "algorithm")).unwrap_or_default();
        let modes = self.arg(call, Arg(1, "mode")).unwrap_or_default();
        let mut names: Vec<Option<String>> = Vec::new();
        let mut open = ciphers.is_empty();
        for mode in modes.iter() {
            match mode {
                Term::Nothing => names.push(None),
                Term::Library { path, .. } => {
                    let path = self.program.names.text(*path);
                    if path.contains(".modes.") {
                        names.push(Some(libraries::last_name(path).to_owned()));
                    } else {
                        open = true;
                    }
                }
                _ => open = true,
            }
        }
        if names.is_empty() {
            names.push(None);
        }
        for cipher in ciphers.iter() {
            let Term::Library {
                path: of,
                from: Some(from),
            } = cipher
            else {
                open = true;
                continue;
            };
            let of = self.program.names.text(*of).to_owned();
            let of = of.strip_suffix("()").unwrap_or(&of);
            let (name, bits) = match libraries::look_up(of) {
                // Those have their mode in them, and go nowhere else.
                _ if of.contains(".aead.") => continue,
                Some((Means::Is(name), _)) => {
                    let bits = libraries::last_name(of).strip_prefix("AES");
                    (name, bits.and_then(|bits| bits.parse().ok()))
                }
                Some((Means::Keyed(name, arg), _)) => {
                    let key = self.arg(*from, arg).and_then(|key| match key[..] {
                        [key] => self.key_bits(key),
                        _ => None,
                    });
                    (name, key)
                }
                _ => {
                    open = true;
                    continue;
                }
            };
            for mode in &names {
                let mode = mode
                    .as_ref()
                    .map(|mode| if mode == "CFB8" { "CFB" } else { mode });
                let known = match mode {
                    Some(mode) => libraries::in_mode(name, mode),
                    None => named(name),
                };
                match known {
                    Some(algorithm) => {
                        let bits = bits.and_then(|bits| size(i32::try_from(bits).ok()?));
                        self.found(algorithm.with(bits), None, path, Evidence::OwnCall);
                    }
                    None => open = true,
                }
            }
        }
        if open {
            if let (Some(unknown), true) =
                (named("Unknown cipher"), names.iter().any(Option::is_some))
            {
                for mode in names.iter().flatten() {
                    let mode = unknown.in_mode(&mode.to_ascii_lowercase());
                    if ciphers.contains(&Term::Open) && mode.mode.is_some() {
                        self.found(mode, None, path, Evidence::OwnCall);
                    }
                }
            }
            self.missed(CHOSEN);
        }
    }

    /// `AES.new(key, AES.MODE_GCM)`
    fn with_mode(&mut self, path: &str, name: &str, call: (u32, u32)) {
        let keys = self.arg(call, Arg(0, "key"));
        let bits = keys.and_then(|keys| match keys[..] {
            [key] => self.key_bits(key),
            _ => None,
        });
        // The size of the other ciphers' keys says less than it seems to.
        let bits = bits
            .filter(|_| name == "AES")
            .and_then(|bits| size(i32::try_from(bits).ok()?));
        let modes = self.arg(call, Arg(1, "mode"));
        // The library's predecessor took ECB if none was given.
        let Some(modes) = modes else {
            if let Some(algorithm) = libraries::in_mode(name, "ECB") {
                self.found(algorithm.with(bits), None, path, Evidence::OwnCall);
            }
            return;
        };
        for mode in modes.iter() {
            let known = match mode {
                Term::Library { path, .. } => {
                    let last = libraries::last_name(self.program.names.text(*path));
                    last.strip_prefix("MODE_")
                        .and_then(|mode| libraries::in_mode(name, mode))
                }
                Term::Int(number) => {
                    const MODES: &[(i64, &str)] = &[
                        (1, "ECB"),
                        (2, "CBC"),
                        (3, "CFB"),
                        (5, "OFB"),
                        (6, "CTR"),
                        (7, "CFB"),
                        (8, "CCM"),
                        (9, "EAX"),
                        (10, "SIV"),
                        (11, "GCM"),
                        (12, "OCB"),
                    ];
                    let mode = MODES.iter().find(|(known, _)| known == number);
                    mode.and_then(|(_, mode)| libraries::in_mode(name, mode))
                }
                _ => None,
            };
            match known {
                Some(algorithm) => {
                    self.found(algorithm.with(bits), None, path, Evidence::OwnCall);
                }
                None => {
                    self.found_named(name, None, path);
                    self.missed("a cipher's mode is chosen when it runs");
                }
            }
        }
    }

    /// One name of the JOSE standards, or a list of them.
    fn jose(&mut self, path: &str, call: (u32, u32), arg: Arg, default: Option<&'static str>) {
        let Some(terms) = self.arg(call, arg) else {
            match default {
                Some(default) => self.jose_name(path, default),
                // Older versions take whatever the token says.
                None => self.missed(CHOSEN),
            }
            return;
        };
        for term in self.flat(&terms) {
            match term {
                Term::Text(name) => {
                    let name = self.program.names.text(name).to_owned();
                    self.jose_name(path, &name);
                }
                // `ALGORITHMS.HS256`
                Term::Library { path: name, .. } => {
                    let name = libraries::last_name(self.program.names.text(name)).to_owned();
                    self.jose_name(path, &name);
                }
                Term::Nothing if default.is_some() => self.jose_name(path, default.unwrap_or("")),
                _ => self.missed(CHOSEN),
            }
        }
    }

    fn jose_name(&mut self, path: &str, name: &str) {
        match libraries::jose(name) {
            Some(all) => {
                for algorithm in all {
                    self.found(
                        algorithm,
                        libraries::function(libraries::last_name(path)),
                        path,
                        Evidence::OwnCall,
                    );
                }
            }
            None => self.missed(CHOSEN),
        }
    }

    /// The terms, and those in the lists among them.
    fn flat(&mut self, terms: &Terms) -> Vec<Term> {
        let mut out = Vec::new();
        for term in terms.iter() {
            let Term::Many(module, at) = term else {
                out.push(*term);
                continue;
            };
            let whole = self.program.whole(*module, *at);
            for (module, at) in whole.parts.iter().copied() {
                match self.program.modules[module as usize].nodes[at as usize] {
                    Node::List(from, count) => {
                        let parts = self.program.modules[module as usize].part(from, count);
                        for part in parts {
                            out.extend(self.program.terms(module, *part).iter());
                        }
                    }
                    _ => out.push(Term::Open),
                }
            }
            if !whole.is_all {
                out.push(Term::Open);
            }
        }
        out
    }

    /// Any argument with an `alg` or `enc` in it, as a dictionary or as JSON.
    fn header(&mut self, path: &str, call: (u32, u32)) {
        let asks = &self.program.modules[call.0 as usize].calls[call.1 as usize];
        let mut names: Vec<Option<String>> = Vec::new();
        for (pass, value) in &asks.args {
            let is_name =
                matches!(pass, Pass::Name(name) if self.program.names.text(*name) == "alg");
            for term in self.program.terms(call.0, *value).iter() {
                match term {
                    Term::Text(text) if is_name => {
                        names.push(Some(self.program.names.text(*text).to_owned()));
                    }
                    Term::Text(text) => {
                        let text = self.program.names.text(*text);
                        let header = serde_json::from_str::<serde_json::Value>(text);
                        if let Ok(header) = header {
                            let all = ["alg", "enc"].iter().filter_map(|key| header.get(key));
                            names.extend(all.map(|name| name.as_str().map(str::to_owned)));
                        }
                    }
                    Term::Many(module, at) => {
                        let whole = self.program.whole(*module, *at);
                        let known = names.len();
                        for (module, at) in whole.parts.iter().copied() {
                            self.header_names(module, at, &mut names);
                        }
                        if !whole.is_all && names.len() > known {
                            names.push(None);
                        }
                    }
                    _ => {}
                }
            }
        }
        if names.is_empty() {
            self.missed(CHOSEN);
        }
        for name in names {
            match name {
                Some(name) => self.jose_name(path, &name),
                None => self.missed(CHOSEN),
            }
        }
    }

    fn header_names(&mut self, module: u32, at: At, names: &mut Vec<Option<String>>) {
        let here = &self.program.modules[module as usize];
        let Node::Dict(from, count) = here.nodes[at as usize] else {
            return;
        };
        for pair in here.part(from, count).as_chunks::<2>().0 {
            let keys = self.program.terms(module, pair[0]);
            let is_wanted = keys.iter().any(|key| {
                matches!(key, Term::Text(key) if matches!(self.program.names.text(*key), "alg" | "enc"))
            });
            if is_wanted {
                for value in self.program.terms(module, pair[1]).iter() {
                    names.push(match value {
                        Term::Text(text) => Some(self.program.names.text(*text).to_owned()),
                        _ => None,
                    });
                }
            }
        }
    }

    fn schemes(&mut self, path: &str, call: (u32, u32), arg: Arg) {
        let Some(terms) = self.arg(call, arg) else {
            return self.missed(CHOSEN);
        };
        for term in self.flat(&terms) {
            let name = match term {
                Term::Text(name) => self.program.names.text(name).to_owned(),
                Term::Library { path, .. } => {
                    libraries::last_name(self.program.names.text(path)).to_owned()
                }
                _ => {
                    self.missed(CHOSEN);
                    continue;
                }
            };
            match libraries::scheme(&name) {
                Some(all) => {
                    for name in all {
                        self.found_named(name, None, path);
                    }
                }
                None => self.missed(CHOSEN),
            }
        }
    }
}

fn bits_of(term: &Term) -> Option<i64> {
    match term {
        Term::Int(number) => Some(*number),
        _ => None,
    }
}

const HIDDEN: &str = "(a name that is not shown)";

/// A name from the program, if it looks like one. It could be anything, also
/// something that is meant to be kept secret.
fn plain(name: &str) -> &str {
    let is_name = |c: char| c.is_ascii_alphanumeric() || "._-".contains(c);
    if name.len() <= 80 && name.chars().all(is_name) {
        name
    } else {
        HIDDEN
    }
}
