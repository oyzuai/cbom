//! Joins what a checkout has with what ships. Every place in either gets one
//! answer, as `ships`: `yes`, `dependency`, `not-found` or `unknown`. A place
//! that has a counterpart also says how the two were matched, `matched_by`, and
//! where it is, `counterpart`. A finding counts the answers of its places in
//! `ships`. docs/source.md has the rules.
//!
//! Both answers should name every place, see [`crate::crypto::Cryptography::naming_all`].

use crate::{
    crypto::{ADDRESS, TLS_PROTOCOL_CALL, TLS_PROTOCOL_VALUE},
    cyclonedx::record,
};
use serde_json::{json, Value};
use std::{
    borrow::Cow,
    cell::Cell,
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    rc::Rc,
};

/// More places with the same name than this can't be told apart, and looking at
/// all of them for each would take a hostile artifact's time.
const MAX_ALIKE: usize = 1 << 10;
/// How many places may be compared, with more for long names. Real programs take
/// a thousandth of it.
const MAX_WORK: usize = 1 << 28;
const SPENT: &str = "has more places than can be compared with what ships";
/// Files that are both what was written and what ships, or are named after it.
const CODE: &[&str] = &[
    "class", "cjs", "clj", "cljc", "js", "jsx", "lua", "mjs", "php", "pl", "pm", "py", "pyc", "rb",
    "ts", "tsx",
];
/// Those of C, C++ and Objective-C, where the end of the name tells files apart.
const C: &[&str] = &[
    "c", "c++", "cc", "cpp", "cxx", "h", "h++", "hh", "hpp", "hxx", "inl", "ipp", "m", "mm", "tcc",
];

/// One use, as far as the join has to know it.
struct Place {
    finding: usize,
    index: usize,
    evidence: Evidence,
    /// The path of its file, without the extension where that is the same for all
    /// files of a language. Empty when it isn't known.
    file: Rc<str>,
    line: Option<u64>,
    caller: Option<Rc<str>>,
    /// It is a type that is an algorithm itself, with its name as `caller`.
    is_type: bool,
    /// A Go program has `crypto.SHA1` as a bare number, which no reader sees.
    is_number: bool,
}

#[derive(Clone, Copy, PartialEq)]
enum Evidence {
    OwnCall,
    DependencyCall,
    /// It is there, and nothing shows a use.
    Weak,
    Other,
}

impl Place {
    fn name(&self) -> Option<&str> {
        Some(self.file.rsplit('/').next()?).filter(|name| !name.is_empty())
    }

    /// Whose code it is, where the name of the function says that.
    fn package(&self) -> Option<&str> {
        let package = package(self.caller.as_ref()?);
        Some(package).filter(|package| !package.is_empty())
    }

    /// Whether the function could be one of any file: `main`, `open`.
    fn is_bare(&self) -> bool {
        let caller = self.caller.as_deref().unwrap_or_default();
        !caller.contains(['.', '/', '\\', ':', '#'])
    }

    /// The last folder on the path.
    fn folder(&self) -> Option<&str> {
        self.file.rsplit('/').nth(1)
    }
}

/// Each text once, so that the same ones are at the same address.
#[derive(Default)]
struct Texts(HashSet<Rc<str>>);

impl Texts {
    fn one(&mut self, text: &str) -> Rc<str> {
        if let Some(known) = self.0.get(text) {
            return known.clone();
        }
        let text: Rc<str> = text.into();
        self.0.insert(text.clone());
        text
    }
}

/// What may still be compared.
struct Work(Cell<usize>);

impl Work {
    fn spend(&self, work: usize) -> Option<()> {
        self.0.set(self.0.get().saturating_sub(work));
        (self.0.get() > 0).then_some(())
    }

    fn is_spent(&self) -> bool {
        self.0.get() == 0
    }
}

#[derive(Clone)]
struct Found {
    ships: &'static str,
    matched_by: &'static str,
    counterpart: String,
}

/// Write into the answers for a checkout and for what was built from it. What
/// is in any of the artifacts ships.
pub fn join(source: &mut Value, artifacts: &mut [(String, &mut Value)]) {
    let (mut texts, work) = (Texts::default(), Work(Cell::new(MAX_WORK)));
    let written = places(source, true, &mut texts);
    let mut found: Vec<Option<Found>> = vec![None; written.len()];
    let own: HashSet<&str> = written
        .iter()
        .filter(|place| place.evidence != Evidence::DependencyCall)
        .filter_map(Place::package)
        .collect();
    // An artifact can't always say whose code it has. The source can.
    let is_foreign = |place: &Place| {
        place.evidence == Evidence::DependencyCall
            && !place.package().is_some_and(|package| own.contains(package))
    };
    let mut unexplained = Unexplained::default();
    let (mut complete, mut any_tls) = (true, false);
    for (name, artifact) in artifacts.iter_mut() {
        let record = record(artifact);
        if record["state"] != "covered" {
            let parts = record["parts"].as_array().map_or(&[][..], Vec::as_slice);
            let is_tls = |part: &Value| {
                part.as_str().is_some_and(|part| {
                    [ADDRESS, TLS_PROTOCOL_CALL, TLS_PROTOCOL_VALUE]
                        .into_iter()
                        .any(|reason| part.ends_with(reason))
                })
            };
            any_tls = true;
            complete &= !parts.is_empty() && parts.iter().all(is_tls);
        }
        let built = places(artifact, false, &mut texts);
        let matching = Matching {
            source,
            artifact,
            written: &written,
            built: &built,
            name,
            work: &work,
            alike: HashMap::new(),
        };
        let explained = matching.run(&mut found);
        // One that a dependency or standard library is known to use isn't what
        // the source is about.
        let open = built.iter().zip(&explained).filter(|(place, found)| {
            let calls = matches!(place.evidence, Evidence::OwnCall | Evidence::DependencyCall);
            found.is_none()
                && !is_foreign(place)
                && (place.caller.is_none() || place.is_type || calls)
        });
        let open: BTreeSet<usize> = open.map(|(place, _)| place.finding).collect();
        for finding in open {
            unexplained.add(&findings(artifact)[finding]);
        }
        write(artifact, &built, &explained, |_, place| {
            match is_foreign(place) {
                true => "dependency",
                false => "unknown",
            }
        });
    }
    // Some use in what ships that nothing explains could be this one.
    let could_be: Vec<bool> = findings(source)
        .iter()
        .map(|finding| unexplained.could_be(finding, &work) || any_tls && finding["name"] == "TLS")
        .collect();
    let complete = complete && !work.is_spent();
    write(source, &written, &found, |finding, place| {
        if complete && !place.is_number && !could_be[finding] {
            "not-found"
        } else {
            "unknown"
        }
    });
    if work.is_spent() {
        spent(source);
    }
}

/// Say in the answer that not everything was compared.
fn spent(answer: &mut Value) {
    let Some(records) = answer["detectors"].as_array_mut() else {
        return;
    };
    for record in records {
        if record["name"] != "cryptography" {
            continue;
        }
        if record["state"] == "covered" {
            record["state"] = json!("partial");
        }
        match record["parts"].as_array_mut() {
            Some(parts) => parts.push(json!(SPENT)),
            None => record["parts"] = json!([SPENT]),
        }
    }
}

/// Findings of what ships that no place in the source explains.
#[derive(Default)]
struct Unexplained {
    names: HashSet<(String, String)>,
    /// Of keys, what each is and for which algorithm. Those that don't say
    /// which key they are stand apart.
    keys: BTreeSet<(String, String)>,
    unnamed_keys: BTreeSet<(String, String)>,
    /// Those that can be the same as one with another name.
    algorithms: Vec<Value>,
}

impl Unexplained {
    fn add(&mut self, finding: &Value) {
        let name = name_of(finding);
        if finding["kind"] == "key" {
            let keys = match name {
                Some(_) => &mut self.keys,
                None => &mut self.unnamed_keys,
            };
            keys.insert(kind_of_key(finding));
        }
        let Some(name) = name else { return };
        let is_new = self.names.insert(name);
        if is_new && finding["kind"] == "algorithm" {
            let keys = ["kind", "name", "family", "parameter", "mode"];
            let keys = keys.map(|key| (key.to_owned(), finding[key].clone()));
            self.algorithms.push(keys.into_iter().collect());
        }
    }

    fn could_be(&self, finding: &Value, work: &Work) -> bool {
        let name = name_of(finding);
        if name.as_ref().is_some_and(|name| self.names.contains(name)) {
            return true;
        }
        if finding["kind"] == "key" {
            let (what, algorithm) = kind_of_key(finding);
            let fits = |(other, by): &(String, String)| {
                let is_open = [&algorithm, by].iter().any(|one| *one == "Encrypted");
                *other == what && (is_open || *by == algorithm)
            };
            // One of the two doesn't say which key it is.
            return self.unnamed_keys.iter().any(fits)
                || name.is_none() && self.keys.iter().any(fits);
        }
        if finding["kind"] != "algorithm" {
            return false;
        }
        work.spend(self.algorithms.len() * 16).is_none()
            || self.algorithms.iter().any(|other| is_alike(finding, other))
    }
}

/// `private-key` and `EC`, which OpenSSH calls ECDSA.
fn kind_of_key(finding: &Value) -> (String, String) {
    let text = |key: &str| finding[key].as_str().unwrap_or_default();
    let algorithm = text("algorithm").split('-').next().unwrap_or_default();
    let algorithm = match algorithm {
        "ECDSA" => "EC",
        other => other,
    };
    (text("type").to_owned(), algorithm.to_owned())
}

/// What tells a finding from others, if anything does.
fn name_of(finding: &Value) -> Option<(String, String)> {
    let text = |key: &str| finding[key].as_str().unwrap_or_default().to_owned();
    let name = match finding["kind"].as_str() {
        Some("key") => format!(
            "{}:{}",
            text("type"),
            finding["public_fingerprint"].as_str()?
        ),
        Some("certificate") => finding["fingerprint"].as_str()?.to_owned(),
        _ => text("name"),
    };
    Some((text("kind"), name))
}

fn findings(answer: &Value) -> &[Value] {
    let findings = answer["findings"]["cryptography"].as_array();
    findings.map_or(&[], Vec::as_slice)
}

/// Whether two findings can be the same thing, of which one says more.
fn is_alike(one: &Value, other: &Value) -> bool {
    if one["kind"] != other["kind"] {
        return false;
    }
    match one["kind"].as_str() {
        Some("key") => {
            return one["type"] == other["type"]
                && one["public_fingerprint"].is_string()
                && one["public_fingerprint"] == other["public_fingerprint"]
        }
        Some("certificate") => {
            return one["fingerprint"].is_string() && one["fingerprint"] == other["fingerprint"]
        }
        _ => {}
    }
    // `cipher.NewCTR(block, iv)`, where nothing says what the block cipher is.
    let is_unknown = |finding: &Value| {
        let name = finding["name"].as_str().unwrap_or_default();
        name.starts_with("Unknown cipher")
    };
    if is_unknown(one) || is_unknown(other) {
        return one["mode"] == other["mode"];
    }
    let fits = |key: &str| one[key].is_null() || other[key].is_null() || one[key] == other[key];
    let is_legacy_set = |bare: &Value, set: &Value| {
        let Some(base @ ("Kyber" | "Dilithium" | "SPHINCS+")) = bare["name"].as_str() else {
            return false;
        };
        let Some(parameter) = set["parameter"].as_str().filter(|name| !name.is_empty()) else {
            return false;
        };
        bare["parameter"].is_null()
            && bare["family"].is_null()
            && set["family"].is_null()
            && set["name"]
                .as_str()
                .and_then(|name| name.strip_suffix(parameter))
                .is_some_and(|name| name.strip_suffix('-').unwrap_or(name) == base)
    };
    one["name"] == other["name"]
        || fits("mode")
            && ((!one["family"].is_null() && one["family"] == other["family"] && fits("parameter"))
                || is_legacy_set(one, other)
                || is_legacy_set(other, one))
}

/// The path of the file that a place is in, and its line.
fn position(place: &Value, is_source: bool) -> (&str, Option<u64>) {
    let text = |key: &str| place[key].as_str();
    let location = text("location").unwrap_or_default();
    match text("source") {
        // What a compiler left: `auth/login.go:77`.
        Some(from) => match from.rsplit_once(':') {
            Some((path, line)) => (path, line.parse().ok()),
            None => (from, None),
        },
        None if is_source => {
            // The name of the checkout says nothing.
            let path = location.split_once('/').map_or(location, |(_, path)| path);
            (path, place["line"].as_u64())
        }
        None => {
            let evidence = text("evidence").unwrap_or_default();
            let is_itself = matches!(evidence, "certificate" | "config");
            (packed(location, is_itself), place["line"].as_u64())
        }
    }
}

/// Where a place is, for a person.
fn shown(answer: &Value, place: &Place) -> String {
    let about = &findings(answer)[place.finding]["occurrences"][place.index];
    let location = about["location"].as_str().unwrap_or_default();
    match place.line {
        Some(line) if about["source"].is_null() => format!("{location}:{line}"),
        _ => location.to_owned(),
    }
}

fn places(answer: &Value, is_source: bool, texts: &mut Texts) -> Vec<Place> {
    let mut out = Vec::new();
    for (finding, about) in findings(answer).iter().enumerate() {
        let all = about["occurrences"].as_array().into_iter().flatten();
        for (index, place) in all.enumerate() {
            let (path, line) = position(place, is_source);
            // `Shop.Keys.Blowfish`, which a .NET program has by the same name.
            let location = place["location"].as_str().unwrap_or_default();
            let is_net = [".cs", ".dll", ".exe"]
                .iter()
                .any(|end| location.ends_with(end));
            // One that is known by its numbers says whose they are.
            let is_type =
                is_net && place["evidence"] == "library-name" && place["caller"].is_null();
            let caller = match is_type {
                true => place["symbol"].as_str().map(|name| format!("{name}.")),
                false => place["caller"].as_str().map(plain),
            };
            out.push(Place {
                finding,
                index,
                evidence: match place["evidence"].as_str() {
                    Some("own-call") => Evidence::OwnCall,
                    Some("dependency-call") => Evidence::DependencyCall,
                    Some("library-name" | "linked") => Evidence::Weak,
                    _ => Evidence::Other,
                },
                file: texts.one(&stem(path, place["source"].is_string())),
                line,
                caller: caller.map(|caller| texts.one(&caller)),
                is_type,
                is_number: place["symbol"]
                    .as_str()
                    .is_some_and(|symbol| symbol.starts_with("crypto.") && path.ends_with(".go")),
            });
        }
    }
    out
}

/// The path inside a package of a file that is named after its source, or
/// nothing: a program called `server` doesn't come from `server.go` alone.
fn packed(location: &str, is_itself: bool) -> &str {
    let extension = location.rsplit_once('.').map_or("", |(_, end)| end);
    if !is_itself && !CODE.contains(&extension) {
        return "";
    }
    let path = location.rsplit("!/").next().unwrap_or(location);
    ["BOOT-INF/classes/", "WEB-INF/classes/"]
        .iter()
        .find_map(|folder| path.strip_prefix(folder))
        .unwrap_or(path)
}

/// `auth/Login` of `./auth/Login$Session.class`.
fn stem(path: &str, from_compiler: bool) -> String {
    let mut out = String::with_capacity(path.len());
    for part in path.split(|sign| sign == '/' || from_compiler && sign == '\\') {
        if !part.is_empty() && part != "." {
            if !out.is_empty() {
                out.push('/');
            }
            out.push_str(part);
        }
    }
    let start = out.rfind('/').map_or(0, |at| at + 1);
    let stable = build_name(&out[start..]);
    let name = stable.as_ref();
    let stem = name.split_once('.').map_or(name, |(stem, _)| stem);
    // `seal.h` is beside `seal.c`, and has code of its own.
    let extension = name.rsplit_once('.').map_or("", |(_, end)| end);
    if C.iter().any(|one| extension.eq_ignore_ascii_case(one)) {
        return out;
    }
    let class = stem.split('$').next().filter(|class| !class.is_empty());
    let stem = class.unwrap_or(stem);
    // Build suffixes only remove text after this stem, so it still starts at `start`.
    out.truncate(start + stem.len());
    out
}

/// Build suffixes do not belong to the name of a package or a script.
pub(crate) fn build_name(name: &str) -> Cow<'_, str> {
    let Some((stem, end)) = name.rsplit_once('.') else {
        return name.into();
    };
    let (stem, end) = match (stem.strip_suffix(".tar"), end) {
        (Some(stem), "gz" | "xz" | "bz2" | "zst") => (stem, &name[stem.len() + 1..]),
        _ => (stem, end),
    };
    let script = matches!(end, "js" | "mjs" | "cjs" | "css");
    if end == "deb" {
        if let Some((base, version)) = stem.split_once('_') {
            if let Some((version, arch)) = version.rsplit_once('_') {
                if !base.is_empty()
                    && !arch.is_empty()
                    && version.starts_with(|c: char| c.is_ascii_digit())
                {
                    return format!("{base}_{arch}.deb").into();
                }
            }
        }
    }
    let packages = [
        "jar",
        "war",
        "ear",
        "zip",
        "tgz",
        "tar.gz",
        "tar.xz",
        "tar.bz2",
        "tar.zst",
        "whl",
        "gem",
        "crate",
        "dll",
        "exe",
        "so",
        "deb",
        "rpm",
        "apk",
        "pkg",
        "msi",
        "dmg",
        "dist-info",
        "egg-info",
    ];
    if !script && !packages.contains(&end) {
        return name.into();
    }
    let version_chars = |c: char| c.is_ascii_alphanumeric() || ".-_+".contains(c);
    let suffix = stem.rsplit(|c| !version_chars(c)).next().unwrap_or(stem);
    let version = suffix.match_indices(['-', '_']).find_map(|(at, _)| {
        let tail = &suffix[at + 1..];
        let digits = tail.bytes().take_while(u8::is_ascii_digit).count();
        let rest = tail.get(digits..)?;
        let ends_in_version = matches!(
            end,
            "deb" | "rpm" | "apk" | "pkg" | "msi" | "dmg" | "dist-info" | "egg-info"
        );
        let minor = rest
            .strip_prefix('.')
            .is_some_and(|minor| minor.starts_with(|c: char| c.is_ascii_digit()));
        let cut = stem.len() - suffix.len() + at;
        (cut > 0
            && digits > 0
            && (minor || ends_in_version && (rest.is_empty() || rest.starts_with('-'))))
        .then_some(&stem[..cut])
    });
    let hash = stem.rsplit_once('.').filter(|(_, hash)| {
        script
            && (4..=64).contains(&hash.len())
            && hash.bytes().all(|b| b.is_ascii_hexdigit())
            && hash.bytes().any(|b| b.is_ascii_digit())
    });
    match version.or(hash.map(|(base, _)| base)) {
        Some(base) => format!("{base}.{end}").into(),
        None => name.into(),
    }
}

/// A function without what compilers add for code inside of it.
fn plain(caller: &str) -> String {
    let mut out = String::new();
    let mut depth = 0_usize;
    for c in caller.chars() {
        match c {
            '[' => depth += 1,
            ']' => depth = depth.saturating_sub(1),
            _ if depth == 0 => out.push(c),
            _ => {}
        }
    }
    // Go: `main.run.func1.2`, `main.run-fm`, `main.run.gowrap1`.
    let numbered = |part: &str, word: &str| {
        part.strip_prefix(word)
            .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
    };
    let made = |part: &str| numbered(part, "func") || numbered(part, "gowrap");
    let mut end = 0;
    for (index, part) in out.split('.').enumerate() {
        if index > 1 && made(part) {
            break;
        }
        end += part.len() + usize::from(index > 0);
    }
    out.truncate(end);
    if let Some(short) = out.strip_suffix("-fm") {
        out.truncate(short.len());
    }
    // C: `seal.constprop.0`, `seal.cold`.
    for made in [
        ".constprop",
        ".isra",
        ".part",
        ".lto_priv",
        ".llvm",
        ".cold",
    ] {
        let numbered = |rest: &str| {
            let mut rest = rest.chars();
            rest.next() == Some('.') && rest.next().is_some_and(|c| c.is_ascii_digit())
        };
        if let Some(at) = out.find(made).filter(|at| *at > 0) {
            let rest = &out[at + made.len()..];
            if numbered(rest) || rest.is_empty() && made == ".cold" {
                out.truncate(at);
            }
        }
    }
    // Rust, C++ and PHP: `shop::seal::{closure#0}`, `seal()::{lambda()#1}`.
    let inner = ["::{closure", "::{{closure", "::{lambda", "::{shim"];
    let inner = inner.iter().filter_map(|made| out.find(made));
    if let Some(at) = inner.min() {
        out.truncate(at);
    }
    // Java: `Login.lambda$check$0`.
    if let Some((class, method)) = out.rsplit_once('.') {
        let inner = method
            .strip_prefix("lambda$")
            .and_then(|rest| rest.split('$').next());
        // Kotlin: `Login.check$lambda$0`, and `Login.check-6q1zMKY` where a type
        // is only another name for what it holds.
        let inner = inner.or_else(|| method.split_once("$lambda$").map(|(method, _)| method));
        let marked = |(_, mark): &(&str, &str)| mark.len() == 7;
        let inner = inner.or_else(|| {
            method
                .split_once('-')
                .filter(marked)
                .map(|(method, _)| method)
        });
        if let Some(method) = inner {
            out = format!("{class}.{method}");
        }
    }
    if let Some((class, method)) = around(&out) {
        out = format!("{class}.{}", within(method));
    }
    out
}

/// A method of .NET that a type has for an interface has the interface's whole
/// name in an assembly, `Shop.Keys.IBox<System.String>.Open`, and what was
/// written in the source: `IBox<string>.Open`. The end of it is the same.
pub(crate) fn within(method: &str) -> Cow<'_, str> {
    if method.starts_with(['<', '.']) || !method.contains('.') {
        return method.into();
    }
    let mut depth = 0_usize;
    let mut out = String::new();
    for c in method.chars() {
        match c {
            '<' => depth += 1,
            '>' => depth = depth.saturating_sub(1),
            _ if depth == 0 => out.push(c),
            _ => {}
        }
    }
    let start = out.rmatch_indices('.').nth(1).map_or(0, |(at, _)| at + 1);
    out.split_off(start).into()
}

/// The type and method that a .NET compiler took code out of:
/// `Shop.Login+<Check>d__3.MoveNext`, `Shop.Login+<>c.<Check>b__0_0`,
/// `Shop.Login.<Check>g__Sign|0_0`.
fn around(caller: &str) -> Option<(&str, &str)> {
    if caller.contains("::") {
        return None;
    }
    let next = |rest: &str| {
        let at = [rest.find("+<"), rest.find(".<")];
        at.into_iter().flatten().min()
    };
    let at = next(caller)?;
    let mut rest = &caller[at + 1..];
    let mut found = None;
    while rest.starts_with('<') {
        let mut depth = 0_usize;
        let close = rest.find(|c| {
            depth += usize::from(c == '<');
            depth -= usize::from(c == '>');
            depth == 0
        })?;
        let (inner, behind) = (&rest[1..close], &rest[close + 1..]);
        if inner.is_empty() {
            // It holds what the code in it shares.
            rest = &behind[next(behind)? + 1..];
        } else if behind.starts_with(['b', 'd', 'g']) {
            found = Some(inner);
            rest = inner;
        } else {
            // `<Main>$`
            break;
        }
    }
    Some((&caller[..at], found?))
}

/// `example.com/shop/auth` of `example.com/shop/auth.(*Box).Seal`, and
/// `com.example` of `com.example.Auth.login`. Nothing if the name doesn't say.
fn package(caller: &str) -> &str {
    // PHP: `Example\Shop\Auth::sign`.
    if let Some((space, _)) = caller.rsplit_once('\\') {
        return space;
    }
    // Rust, Ruby, C++ and Perl have what belongs together below one name:
    // `<shop::Box as Seal>::seal`, `Shop::Auth#sign`.
    if caller.contains("::") || caller.contains('#') {
        let caller = caller.trim_start_matches(['<', '&', '*']);
        let caller = caller.strip_prefix("mut ").unwrap_or(caller);
        return caller.split([':', '#', ' ', '<', '>']).next().unwrap_or("");
    }
    let folders = caller.rfind('/').map_or(0, |at| at + 1);
    let end = match folders {
        0 => caller.rmatch_indices('.').nth(1).map(|(at, _)| at),
        _ => caller[folders..].find('.').map(|at| at + folders),
    };
    &caller[..end.unwrap_or(0)]
}

/// Whether the shorter of two paths is the end of the other.
fn same_file(one: &str, other: &str) -> bool {
    let (short, long) = match one.len() < other.len() {
        true => (one, other),
        false => (other, one),
    };
    let before = long.strip_suffix(short).filter(|_| !short.is_empty());
    before.is_some_and(|before| before.is_empty() || before.ends_with('/'))
}

/// Whether two files are in the same folder, for paths that say one.
fn same_folder(one: &str, other: &str) -> bool {
    let folders = one.rsplit_once('/').zip(other.rsplit_once('/'));
    folders.is_some_and(|((one, _), (other, _))| same_file(one, other))
}

struct Matching<'a> {
    source: &'a Value,
    artifact: &'a Value,
    written: &'a [Place],
    built: &'a [Place],
    name: &'a str,
    work: &'a Work,
    /// Whether two findings can be the same, and whether they have the same
    /// name, for those that were asked about.
    alike: HashMap<(usize, usize), (bool, bool)>,
}

type Index<K> = HashMap<K, Vec<usize>>;

impl Matching<'_> {
    /// Notes in `found` what each place of the source is matched with, and
    /// returns the same for the artifact.
    fn run(mut self, found: &mut [Option<Found>]) -> Vec<Option<Found>> {
        let (written, built) = (self.written, self.built);
        let (source, artifact) = (self.source, self.artifact);
        // The places of the source by all that they can be looked up by.
        let (mut files, mut folders) = (Index::new(), Index::new());
        let (mut callers, mut contents) = (Index::new(), Index::new());
        let mut lines: Index<(&str, u64)> = Index::new();
        let mut packages = Index::new();
        fn add<K: std::hash::Hash + Eq>(into: &mut Index<K>, key: Option<K>, index: usize) {
            if let Some(key) = key {
                into.entry(key).or_default().push(index);
            }
        }
        fn print<'a>(answer: &'a Value, place: &Place) -> Option<&'a str> {
            findings(answer)[place.finding]["fingerprint"].as_str()
        }
        for (index, place) in written.iter().enumerate() {
            add(&mut files, place.name(), index);
            add(&mut lines, place.name().zip(place.line), index);
            add(&mut folders, place.folder(), index);
            add(&mut callers, place.caller.as_deref(), index);
            add(&mut packages, place.package(), index);
            add(&mut contents, print(source, place), index);
        }
        let was_found: Vec<_> = found.iter().map(Option::is_some).collect();
        let mut out: Vec<Option<Found>> = vec![None; built.len()];
        // The best matches first, so that a weaker one can't take their places.
        for step in ["content", "line", "caller", "file", "package"] {
            // One use can become calls to several functions of a library. They
            // are in one function, and are all explained by that use.
            let mut same: HashMap<(usize, &str), usize> = HashMap::new();
            for (index, place) in built.iter().enumerate() {
                if out[index].is_some() {
                    continue;
                }
                let own = place.evidence != Evidence::DependencyCall;
                // Made of several files, and names that were made short say nothing.
                let is_bundle = place.file.is_empty()
                    || own
                        && !place.name().is_some_and(|name| files.contains_key(name))
                        && place.caller.as_ref().is_some_and(|caller| caller.len() > 2);
                // Nothing shows a use here, so one that has its match explains it.
                let weak = place.evidence == Evidence::Weak;
                let candidates = match step {
                    "content" => print(artifact, place).and_then(|key| contents.get(key)),
                    "line" if own => {
                        let key = place.name().zip(place.line);
                        key.and_then(|key| lines.get(&key))
                    }
                    "caller" => place.caller.as_deref().and_then(|key| callers.get(key)),
                    "file" if own => place.name().and_then(|key| files.get(key)),
                    // Code of a small function ends up in the one that calls it.
                    "package" if place.is_type => None,
                    "package" if own && place.file.is_empty() => {
                        place.package().and_then(|key| packages.get(key))
                    }
                    "package" if own => place.folder().and_then(|key| folders.get(key)),
                    _ => None,
                };
                let Some(candidates) = candidates.filter(|all| all.len() <= MAX_ALIKE) else {
                    continue;
                };
                let each = 8 + place.file.len() / 16;
                if self.work.spend(candidates.len() * each).is_none() {
                    return out;
                }
                let mut fit: Vec<usize> = Vec::new();
                for at in candidates {
                    let other = &written[*at];
                    let is_free = found[*at].is_none() || was_found[*at];
                    let fits = match step {
                        "line" => same_file(&other.file, &place.file),
                        "file" => (is_free || weak) && same_file(&other.file, &place.file),
                        "package" if place.file.is_empty() => is_free,
                        "package" => is_free && same_folder(&other.file, &place.file),
                        "caller" if place.is_bare() => {
                            is_bundle || same_file(&other.file, &place.file)
                        }
                        _ => true,
                    };
                    if fits && self.alike(place.finding, other.finding).0 {
                        fit.push(*at);
                    }
                }
                // Those that say the same about it are better than the others.
                let is_same = |one: &Option<Rc<str>>, other: &Option<Rc<str>>| match (one, other) {
                    (Some(one), Some(other)) => Rc::ptr_eq(one, other),
                    (one, other) => one.is_none() && other.is_none(),
                };
                prefer(&mut fit, |at| is_same(&written[*at].caller, &place.caller));
                let alike = &self.alike;
                prefer(&mut fit, |at| {
                    alike[&(place.finding, written[*at].finding)].1
                });
                if place.line.is_some() {
                    prefer(&mut fit, |at| written[*at].line == place.line);
                }
                let here = place.caller.as_deref().map(|key| (place.finding, key));
                let here = here.filter(|_| step == "package" && place.file.is_empty());
                let Some(first) = fit.first().map(|at| &written[*at]) else {
                    let known = here.and_then(|key| same.get(&key));
                    if let Some(known) = known {
                        out[index] = out[*known].clone();
                    }
                    continue;
                };
                // The same name in two files could be either of them.
                let certain = fit
                    .iter()
                    .all(|at| Rc::ptr_eq(&written[*at].file, &first.file));
                if !certain && step != "content" {
                    continue;
                }
                let vendored = first.evidence == Evidence::DependencyCall;
                let ships = if vendored { "dependency" } else { "yes" };
                let matched = |counterpart: String| Found {
                    ships,
                    matched_by: step,
                    counterpart,
                };
                out[index] = Some(matched(shown(source, first)));
                if let Some(key) = here {
                    same.entry(key).or_insert(index);
                }
                if fit.iter().all(|at| found[*at].is_some()) {
                    continue;
                }
                let mut here = shown(artifact, place);
                if here.split(['!', '/', ':']).next() != Some(self.name) {
                    here = format!("{}: {here}", self.name);
                }
                for at in &fit {
                    found[*at].get_or_insert_with(|| matched(here.clone()));
                }
            }
        }
        out
    }

    fn alike(&mut self, built: usize, written: usize) -> (bool, bool) {
        let (source, artifact) = (self.source, self.artifact);
        let known = self.alike.entry((built, written));
        *known.or_insert_with(|| {
            let one = &findings(artifact)[built];
            let other = &findings(source)[written];
            (is_alike(one, other), one["name"] == other["name"])
        })
    }
}

/// Only those that are better, if there are any.
fn prefer(among: &mut Vec<usize>, is_better: impl Fn(&usize) -> bool) {
    if among.iter().any(&is_better) {
        among.retain(is_better);
    }
}

fn write(
    answer: &mut Value,
    places: &[Place],
    found: &[Option<Found>],
    otherwise: impl Fn(usize, &Place) -> &'static str,
) {
    let Some(findings) = answer["findings"]["cryptography"].as_array_mut() else {
        return;
    };
    let mut counts: Vec<BTreeMap<&str, usize>> = vec![BTreeMap::new(); findings.len()];
    for (place, found) in places.iter().zip(found) {
        let ships = match found {
            Some(found) => found.ships,
            None => otherwise(place.finding, place),
        };
        *counts[place.finding].entry(ships).or_default() += 1;
        let out = &mut findings[place.finding]["occurrences"][place.index];
        out["ships"] = json!(ships);
        if let Some(found) = found {
            out["matched_by"] = json!(found.matched_by);
            out["counterpart"] = json!(found.counterpart);
        }
    }
    for (finding, counts) in findings.iter_mut().zip(counts) {
        finding["ships"] = json!(counts);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(state: &str, places: Value) -> Value {
        let finding = json!({"kind": "algorithm", "name": "AES", "family": "AES",
            "occurrences": places});
        json!({"detectors": [{"name": "cryptography", "state": state}],
            "findings": {"cryptography": [finding]}})
    }

    fn joined(mut source: Value, mut built: Value) -> (Vec<String>, Vec<String>) {
        join(&mut source, &mut [("app".to_owned(), &mut built)]);
        let words = |answer: &Value| {
            let places = findings(answer)[0]["occurrences"].as_array().unwrap();
            let words = places.iter().map(|place| place["ships"].as_str().unwrap());
            words.map(str::to_owned).collect()
        };
        (words(&source), words(&built))
    }

    fn written(file: &str, line: u32, caller: &str) -> Value {
        json!({"evidence": "source", "location": format!("app/{file}"), "line": line,
            "caller": caller})
    }

    fn own(source: &str, caller: &str) -> Value {
        json!({"evidence": "own-call", "location": "app", "source": source, "caller": caller})
    }

    /// A key without its public half can be any of its kind, and is no other.
    #[test]
    fn a_key_that_does_not_say_which_one_it_is_can_be_one_in_the_source() {
        let key = |algorithm: &str, public: Option<&str>| {
            let mut finding = json!({"kind": "key", "type": "private-key",
                "algorithm": algorithm, "name": format!("{algorithm} private key"),
                "occurrences": [{"evidence": "certificate", "location": "app/a.pem"}]});
            if let Some(public) = public {
                finding["public_fingerprint"] = json!(public);
            }
            json!({"detectors": [{"name": "cryptography", "state": "covered"}],
                "findings": {"cryptography": [finding]}})
        };
        for (source, built, expected) in [
            (("Ed25519", Some("a")), ("Ed25519", Some("a")), "yes"),
            (("Ed25519", Some("a")), ("Ed25519", Some("b")), "not-found"),
            (("Ed25519", Some("a")), ("Ed25519", None), "unknown"),
            (("Ed25519", None), ("Ed25519", Some("a")), "unknown"),
            (("ECDSA-P-256", Some("a")), ("EC-P-256", None), "unknown"),
            (("RSA-2048", Some("a")), ("Ed25519", None), "not-found"),
            (("RSA-2048", Some("a")), ("Encrypted", None), "unknown"),
        ] {
            let (words, _) = joined(key(source.0, source.1), key(built.0, built.1));
            assert_eq!(words, [expected], "{source:?} {built:?}");
        }
    }

    #[test]
    fn bare_algorithm_names_join_only_their_own_parameter_sets() {
        let algorithm = |name, family: Option<&str>, parameter: Option<&str>| json!({"kind": "algorithm", "name": name, "family": family, "parameter": parameter});
        let kyber = algorithm("Kyber", None, None);
        let kyber768 = algorithm("Kyber768", None, Some("768"));
        let dilithium = algorithm("Dilithium", None, None);
        let dilithium3 = algorithm("Dilithium3", None, Some("3"));
        let sphincs = algorithm("SPHINCS+", None, None);
        let sphincs128 = algorithm("SPHINCS+-SHA2-128f-simple", None, Some("SHA2-128f-simple"));
        let ml_kem = algorithm("ML-KEM", Some("ML-KEM"), None);
        let ml_kem768 = algorithm("ML-KEM-768", Some("ML-KEM"), Some("768"));
        for (one, other, expected) in [
            (&kyber, &kyber768, true),
            (&dilithium, &dilithium3, true),
            (&sphincs, &sphincs128, true),
            (&kyber768, &algorithm("Kyber512", None, Some("512")), false),
            (
                &dilithium3,
                &algorithm("Dilithium5", None, Some("5")),
                false,
            ),
            (
                &sphincs128,
                &algorithm("SPHINCS+-SHA2-128s-simple", None, Some("SHA2-128s-simple")),
                false,
            ),
            (&kyber, &ml_kem, false),
            (&kyber, &ml_kem768, false),
            (&kyber768, &ml_kem768, false),
            (&ml_kem, &ml_kem768, true),
            (
                &algorithm("AES", Some("AES"), None),
                &algorithm("AES-256", Some("AES"), Some("256")),
                true,
            ),
            (
                &algorithm("RSA", None, None),
                &algorithm("RSA-2048", None, Some("2048")),
                false,
            ),
            (
                &algorithm("RSAES-OAEP", Some("RSAES-OAEP"), None),
                &algorithm("RSAES-OAEP-2048", Some("RSAES-OAEP"), Some("2048")),
                true,
            ),
            (
                &algorithm("ECDH", Some("ECDH"), None),
                &algorithm("ECDH-P-256", Some("ECDH"), Some("P-256")),
                true,
            ),
            (
                &algorithm("ECDH-P-256", Some("ECDH"), Some("P-256")),
                &algorithm("ECDH-P-384", Some("ECDH"), Some("P-384")),
                false,
            ),
        ] {
            assert_eq!(is_alike(one, other), expected, "{one} and {other}");
            assert_eq!(is_alike(other, one), expected, "{other} and {one}");
        }
    }

    #[test]
    fn a_compiler_s_names_for_inner_code_are_those_of_the_code_around_it() {
        for (made, expected) in [
            ("main.run.func1.2", "main.run"),
            ("main.run-fm", "main.run"),
            ("a.b/c.Map[go.shape.int].func3", "a.b/c.Map"),
            ("a.b/c.(*List[...]).Get", "a.b/c.(*List).Get"),
            ("Shop.Login+<Check>d__3.MoveNext", "Shop.Login.Check"),
            ("Shop.Login+<>c.<Check>b__0_0", "Shop.Login.Check"),
            ("Shop.Login+<>c.<.ctor>b__0_0", "Shop.Login..ctor"),
            (
                "Shop.Login+<>c__DisplayClass1_0+<<Check>b__0>d.MoveNext",
                "Shop.Login.Check",
            ),
            (
                "Shop.Login+Box`1.<Open>g__Read|0_0",
                "Shop.Login+Box`1.Open",
            ),
            (
                "Shop.Login+<Shop.IBox<System.String>.Open>d__0.MoveNext",
                "Shop.Login.IBox.Open",
            ),
            ("Program.<Main>$", "Program.<Main>$"),
            ("Program+<<Main>$>d__0.MoveNext", "Program.<Main>$"),
            ("Program.<<Main>$>g__Read|0_0", "Program.<Main>$"),
            ("com.example.Login.<init>", "com.example.Login.<init>"),
            (
                "com.example.Login.lambda$check$0",
                "com.example.Login.check",
            ),
            ("main.func1", "main.func1"),
            ("shop::seal::{closure#0}::{closure#1}", "shop::seal"),
            ("Shop\\Auth::sign::{closure}", "Shop\\Auth::sign"),
            (
                "Auth::seal(int)::{lambda(int)#1}::operator()",
                "Auth::seal(int)",
            ),
            ("seal.constprop.0.isra.0", "seal"),
            ("seal.cold", "seal"),
            ("shop.cold.seal", "shop.cold.seal"),
            ("shop.part.seal", "shop.part.seal"),
        ] {
            assert_eq!(plain(made), expected);
        }
    }

    #[test]
    fn a_package_is_known_by_the_names_of_each_language() {
        for (caller, expected) in [
            ("example.com/shop/auth.(*Box).Seal", "example.com/shop/auth"),
            ("com.example.Auth.login", "com.example"),
            ("planted.library.encrypt", "planted"),
            ("shop::auth::seal", "shop"),
            ("<shop::Box as rustls::Seal>::seal", "shop"),
            ("<&mut shop::Box as core::fmt::Debug>::fmt", "shop"),
            ("Shop::Auth#sign", "Shop"),
            ("Example\\Shop\\Auth::sign", "Example\\Shop"),
            ("main", ""),
            ("main.main", ""),
        ] {
            assert_eq!(package(caller), expected, "{caller}");
        }
    }

    /// `open` in a package is not the `open` of the program.
    #[test]
    fn a_name_without_a_package_says_nothing_of_whose_it_is() {
        let source = || answer("covered", json!([written("src/auth.js", 5, "open")]));
        let built = |place: Value| answer("covered", json!([place]));
        let foreign = json!({"evidence": "dependency-call", "caller": "open",
            "location": "app!/node_modules/x/index.js", "line": 1});
        let (written, found) = joined(source(), built(foreign));
        assert_eq!((&*written[0], &*found[0]), ("not-found", "dependency"));
        // Moved to another line, and still in the same file.
        let moved = json!({"evidence": "own-call", "caller": "open",
            "location": "app!/src/auth.js", "line": 9});
        assert_eq!(joined(source(), built(moved)).0, ["yes"]);
        // In a bundle, which has a name of its own.
        let bundled = |caller: &str| json!({"evidence": "own-call", "caller": caller, "location": "app.js", "line": 1});
        assert_eq!(joined(source(), built(bundled("open"))).0, ["yes"]);
        assert_eq!(joined(source(), built(bundled("o"))).0, ["unknown"]);
    }

    /// The linker left `old` out, and the header isn't in the checkout.
    #[test]
    fn a_header_is_not_the_file_beside_it() {
        let source = answer("partial", json!([written("seal.c", 6, "old")]));
        let built = answer("partial", json!([own("inc/seal.h:6", "use_md5")]));
        let (written, found) = joined(source, built);
        assert_eq!((&*written[0], &*found[0]), ("unknown", "unknown"));
    }

    /// The compiler put `seal` into `main`, and the program has no lines.
    #[test]
    fn code_that_was_moved_into_its_caller_is_found_by_its_package() {
        let source = answer("covered", json!([written("src/seal.rs", 5, "shop::seal")]));
        let built = json!({"evidence": "own-call", "location": "app", "caller": "shop::main"});
        let (written, found) = joined(source, answer("covered", json!([built])));
        assert_eq!((&*written[0], &*found[0]), ("yes", "yes"));
    }

    #[test]
    fn paths_are_compared_from_their_ends() {
        assert_eq!(stem("./a//b\\Login$Session.class", true), "a/b/Login");
        assert_eq!(stem("./a//b\\Login$Session.class", false), "a/b\\Login");
        assert_eq!(stem("./inc/seal.h", false), "inc/seal.h");
        assert!(same_file("auth/Login", "src/auth/Login"));
        assert!(!same_file("auth/Login", "src/oauth/Login"));
        assert!(!same_file("", "auth/Login"));
        assert!(same_folder("auth/a", "src/auth/b"));
        assert!(!same_folder("a", "b"));
    }

    /// Every place has a thousand that could be its counterpart.
    #[test]
    fn many_places_that_could_be_the_same_end_somewhere() {
        let deep = "a/".repeat(2_000);
        let source: Vec<_> = (0..1_000)
            .map(|index| written(&format!("{deep}{index}/x.go"), 1, "m.f"))
            .collect();
        for (count, state) in [(5_000, "covered"), (50_000, "partial")] {
            let built: Vec<_> = (0..count)
                .map(|index| own(&format!("b/{index}/x.go:2"), "m.f"))
                .collect();
            let mut source = answer("covered", json!(source));
            let mut built = answer("covered", json!(built));
            join(&mut source, &mut [("app".to_owned(), &mut built)]);
            assert_eq!(record(&source)["state"], state);
            let is_said = record(&source)["parts"] == json!([SPENT]);
            assert_eq!(is_said, state == "partial");
            assert_eq!(findings(&source)[0]["ships"], json!({"unknown": 1_000}));
        }
    }

    #[test]
    fn a_name_that_fits_two_files_fits_neither() {
        let source = json!([
            written("a/main.go", 5, "main.main"),
            written("b/main.go", 5, "main.main")
        ]);
        let (source, built) = joined(
            answer("covered", source),
            answer("covered", json!([own("main.go:5", "main.main")])),
        );
        assert_eq!(built, ["unknown"]);
        assert_eq!(source, ["unknown", "unknown"]);
    }

    #[test]
    fn nothing_is_said_to_be_missing_from_what_was_not_read() {
        let source = || answer("covered", json!([written("a.go", 5, "main.f")]));
        let built = |state| {
            let mut built = answer(state, json!([]));
            built["findings"]["cryptography"][0]["name"] = json!("MD5");
            built["findings"]["cryptography"][0]["family"] = json!("MD5");
            built
        };
        assert_eq!(joined(source(), built("covered")).0, ["not-found"]);
        assert_eq!(joined(source(), built("partial")).0, ["unknown"]);
        // What an address hides can only be TLS.
        let with = |mut built: Value, parts: &[&str]| {
            let parts = parts.iter().map(|part| format!("app: {part}"));
            built["detectors"][0]["parts"] = parts.collect();
            built
        };
        let address = with(built("partial"), &[ADDRESS]);
        assert_eq!(joined(source(), address.clone()).0, ["not-found"]);
        let mut tls = source();
        tls["findings"]["cryptography"][0]["name"] = json!("TLS");
        assert_eq!(joined(tls, address).0, ["unknown"]);
        let others = with(built("partial"), &[ADDRESS, "is encrypted"]);
        assert_eq!(joined(source(), others).0, ["unknown"]);
        let mut number = source();
        number["findings"]["cryptography"][0]["occurrences"][0]["symbol"] = json!("crypto.SHA1");
        assert_eq!(joined(number, built("covered")).0, ["unknown"]);
        assert_eq!(joined(source(), built("not-covered")).0, ["unknown"]);
        // Something that uses the same, and nobody knows what.
        let built = answer(
            "covered",
            json!([{"evidence": "linked", "location": "app"}]),
        );
        assert_eq!(joined(source(), built).0, ["unknown"]);
    }

    #[test]
    fn the_source_says_whose_code_it_is() {
        let source = json!([written("a.go", 5, "x.y/app/log.In")]);
        let call =
            |caller| json!({"evidence": "dependency-call", "location": "app", "caller": caller});
        let built = json!([
            call("x.y/app/log.In"),
            call("x.y/app/log.Out"),
            call("x.y/other.F")
        ]);
        let (source, built) = joined(answer("covered", source), answer("covered", built));
        assert_eq!(built, ["yes", "unknown", "dependency"]);
        assert_eq!(source, ["yes"]);
    }

    #[test]
    fn a_line_that_moved_is_matched_by_its_function() {
        let source = json!([
            written("x/a.go", 5, "m.y/x.f"),
            written("x/a.go", 9, "m.y/x.g")
        ]);
        let built = json!([own("a.go:4", "m.y/x.f"), own("a.go:9", "m.y/x.g")]);
        let (source, built) = joined(answer("covered", source), answer("covered", built));
        assert_eq!((source, built.len()), (vec!["yes".to_owned(); 2], 2));
        assert_eq!(built, ["yes", "yes"]);
    }
}
