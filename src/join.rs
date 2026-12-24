//! Joins what a checkout has with what ships. Every place in either gets one
//! answer, as `ships`: `yes`, `dependency`, `not-found` or `unknown`. A place
//! that has a counterpart also says how the two were matched, `matched_by`, and
//! where it is, `counterpart`. A finding counts the answers of its places in
//! `ships`. docs/source.md has the rules.
//!
//! Both answers should name every place, see [`crate::crypto::Cryptography::naming_all`].

use crate::cyclonedx::record;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};

/// More places with the same name than this can't be told apart, and looking at
/// all of them for each would take a hostile artifact's time.
const MAX_ALIKE: usize = 1 << 10;
/// Files that are both what was written and what ships, or are named after it.
const CODE: &[&str] = &[
    "class", "cjs", "js", "jsx", "lua", "mjs", "php", "pl", "pm", "py", "pyc", "rb", "ts", "tsx",
];

/// One use, as far as the join has to know it.
struct Place {
    finding: usize,
    index: usize,
    evidence: String,
    /// The path of its file without the extension, from the end.
    file: Vec<String>,
    line: Option<u64>,
    caller: Option<String>,
    fingerprint: Option<String>,
    shown: String,
    found: Option<Found>,
}

impl Place {
    fn in_line(&self) -> Option<String> {
        Some(format!("{}:{}", self.file.first()?, self.line?))
    }
}

struct Found {
    ships: &'static str,
    matched_by: &'static str,
    counterpart: String,
}

/// Write into the answers for a checkout and for what was built from it. What
/// is in any of the artifacts ships.
pub fn join(source: &mut Value, artifacts: &mut [(String, &mut Value)]) {
    let mut written = places(source, true);
    let own: BTreeSet<String> = written
        .iter()
        .filter(|place| place.evidence != "dependency-call")
        .filter_map(|place| Some(package(place.caller.as_ref()?).to_owned()))
        .collect();
    // An artifact can't always say whose code it has. The source can.
    let is_foreign = |place: &Place| {
        let caller = place.caller.as_ref();
        place.evidence == "dependency-call"
            && !caller.is_some_and(|caller| own.contains(package(caller)))
    };
    let mut unexplained: Vec<Value> = Vec::new();
    let mut complete = true;
    for (name, artifact) in artifacts.iter_mut() {
        complete &= record(artifact)["state"] == "covered";
        let mut built = places(artifact, false);
        Matching {
            source,
            artifact,
            written: &mut written,
            built: &mut built,
            name,
        }
        .run();
        // One that a dependency or standard library is known to use isn't what
        // the source is about.
        let open = built.iter().filter(|place| {
            let calls = matches!(&*place.evidence, "own-call" | "dependency-call");
            place.found.is_none() && !is_foreign(place) && (place.caller.is_none() || calls)
        });
        let open: BTreeSet<usize> = open.map(|place| place.finding).collect();
        unexplained.extend(open.into_iter().map(|finding| {
            let finding = &findings(artifact)[finding];
            let keys = ["kind", "name", "family", "parameter", "mode"];
            keys.into_iter()
                .map(|key| (key.to_owned(), finding[key].clone()))
                .collect()
        }));
        write(artifact, &built, |place, _| match is_foreign(place) {
            true => "dependency",
            false => "unknown",
        });
    }
    // Some use in what ships that nothing explains could be this one.
    write(source, &written, |_, finding| {
        let could_be = unexplained.iter().any(|other| is_alike(finding, other));
        if complete && !could_be {
            "not-found"
        } else {
            "unknown"
        }
    });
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
    // `cipher.NewCTR(block, iv)`, where nothing says what the block cipher is.
    let is_unknown = |finding: &Value| {
        let name = finding["name"].as_str().unwrap_or_default();
        name.starts_with("Unknown cipher")
    };
    if is_unknown(one) || is_unknown(other) {
        return one["mode"] == other["mode"];
    }
    let fits = |key: &str| one[key].is_null() || other[key].is_null() || one[key] == other[key];
    one["name"] == other["name"]
        || !one["family"].is_null()
            && one["family"] == other["family"]
            && fits("parameter")
            && fits("mode")
}

fn places(answer: &Value, is_source: bool) -> Vec<Place> {
    let mut out = Vec::new();
    for (finding, about) in findings(answer).iter().enumerate() {
        let all = about["occurrences"].as_array().into_iter().flatten();
        for (index, place) in all.enumerate() {
            let text = |key: &str| place[key].as_str();
            let location = text("location").unwrap_or_default();
            let (path, line) = match text("source") {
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
            };
            let shown = match (text("source"), line) {
                (None, Some(line)) => format!("{location}:{line}"),
                _ => location.to_owned(),
            };
            out.push(Place {
                finding,
                index,
                evidence: text("evidence").unwrap_or_default().to_owned(),
                file: parts(path),
                line,
                caller: text("caller").map(plain),
                fingerprint: about["fingerprint"].as_str().map(str::to_owned),
                shown,
                found: None,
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

/// `[Login, auth]` of `auth/Login$Session.class`.
fn parts(path: &str) -> Vec<String> {
    let path = path.replace('\\', "/");
    let mut parts: Vec<_> = path
        .split('/')
        .filter(|part| !part.is_empty() && *part != ".")
        .map(str::to_owned)
        .collect();
    parts.reverse();
    if let Some(name) = parts.first_mut() {
        let stem = name.split_once('.').map_or(&**name, |(stem, _)| stem);
        let class = stem.split('$').next().filter(|class| !class.is_empty());
        *name = class.unwrap_or(stem).to_owned();
    }
    parts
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
    // Java: `Login.lambda$check$0`.
    if let Some((class, method)) = out.rsplit_once('.') {
        let inner = method
            .strip_prefix("lambda$")
            .and_then(|rest| rest.split('$').next());
        if let Some(method) = inner {
            out = format!("{class}.{method}");
        }
    }
    out
}

/// `example.com/shop/auth` of `example.com/shop/auth.(*Box).Seal`, and
/// `com.example` of `com.example.Auth.login`.
fn package(caller: &str) -> &str {
    let folders = caller.rfind('/').map_or(0, |at| at + 1);
    let end = match folders {
        0 => caller.rmatch_indices('.').nth(1).map(|(at, _)| at),
        _ => caller[folders..].find('.').map(|at| at + folders),
    };
    &caller[..end.unwrap_or(0)]
}

/// Whether the shorter of two paths is the end of the other.
fn same_file(one: &[String], other: &[String]) -> bool {
    !one.is_empty() && !other.is_empty() && one.iter().zip(other).all(|(a, b)| a == b)
}

/// Whether two files are in the same folder, for paths that say one.
fn same_folder(one: &[String], other: &[String]) -> bool {
    one.len() > 1 && other.len() > 1 && same_file(&one[1..], &other[1..])
}

struct Matching<'a> {
    source: &'a Value,
    artifact: &'a Value,
    written: &'a mut [Place],
    built: &'a mut [Place],
    name: &'a str,
}

type Index = HashMap<String, Vec<usize>>;

impl Matching<'_> {
    fn run(&mut self) {
        // The places of the source by all that they can be looked up by.
        let (mut files, mut lines, mut callers) = (Index::new(), Index::new(), Index::new());
        let (mut folders, mut contents) = (Index::new(), Index::new());
        for (index, place) in self.written.iter().enumerate() {
            let add = |into: &mut Index, key: Option<&String>| {
                if let Some(key) = key {
                    into.entry(key.clone()).or_default().push(index);
                }
            };
            add(&mut files, place.file.first());
            add(&mut lines, place.in_line().as_ref());
            add(&mut folders, place.file.get(1));
            add(&mut callers, place.caller.as_ref());
            add(&mut contents, place.fingerprint.as_ref());
        }
        let was_found: Vec<_> = self.written.iter().map(|w| w.found.is_some()).collect();
        // The best matches first, so that a weaker one can't take their places.
        for step in ["content", "line", "caller", "file", "package"] {
            for index in 0..self.built.len() {
                let place = &self.built[index];
                if place.found.is_some() {
                    continue;
                }
                let own = place.evidence != "dependency-call";
                // Nothing shows a use here, so one that has its match explains it.
                let weak = matches!(&*place.evidence, "library-name" | "linked");
                let name = place.file.first();
                let candidates = match step {
                    "content" => place.fingerprint.as_ref().and_then(|key| contents.get(key)),
                    "line" if own => place.in_line().and_then(|key| lines.get(&key)),
                    "caller" => place.caller.as_ref().and_then(|key| callers.get(key)),
                    "file" if own => name.and_then(|key| files.get(key)),
                    "package" if own => place.file.get(1).and_then(|key| folders.get(key)),
                    _ => None,
                };
                let candidates = candidates.filter(|all| all.len() <= MAX_ALIKE);
                let about = &findings(self.artifact)[place.finding];
                let mut fit: Vec<usize> = candidates
                    .into_iter()
                    .flatten()
                    .copied()
                    .filter(|at| {
                        let written = &self.written[*at];
                        let is_free = written.found.is_none() || was_found[*at];
                        match step {
                            "line" => same_file(&written.file, &place.file),
                            "file" => (is_free || weak) && same_file(&written.file, &place.file),
                            "package" => is_free && same_folder(&written.file, &place.file),
                            _ => true,
                        }
                    })
                    .filter(|at| is_alike(about, &findings(self.source)[self.written[*at].finding]))
                    .collect();
                // Those that say the same about it are better than the others.
                let same_name = |at: &usize| {
                    findings(self.source)[self.written[*at].finding]["name"] == about["name"]
                };
                let same_caller = |at: &usize| self.written[*at].caller == place.caller;
                let same_line = |at: &usize| self.written[*at].line == place.line;
                prefer(&mut fit, same_caller);
                prefer(&mut fit, same_name);
                if place.line.is_some() {
                    prefer(&mut fit, same_line);
                }
                let Some(first) = fit.first() else { continue };
                // The same name in two files could be either of them.
                let file = &self.written[*first].file;
                let certain = fit.iter().all(|at| self.written[*at].file == *file);
                if !certain && step != "content" {
                    continue;
                }
                let vendored = self.written[*first].evidence == "dependency-call";
                let ships = if vendored { "dependency" } else { "yes" };
                let found = |counterpart: String| Found {
                    ships,
                    matched_by: step,
                    counterpart,
                };
                let shown = self.written[*first].shown.clone();
                for at in &fit {
                    let place = &self.built[index];
                    let shown = match place.shown.split(['!', '/', ':']).next() {
                        Some(first) if first == self.name => place.shown.clone(),
                        _ => format!("{}: {}", self.name, place.shown),
                    };
                    self.written[*at].found.get_or_insert_with(|| found(shown));
                }
                self.built[index].found = Some(found(shown));
            }
        }
    }
}

/// Only those that are better, if there are any.
fn prefer(among: &mut Vec<usize>, is_better: impl Fn(&usize) -> bool) {
    if among.iter().any(&is_better) {
        among.retain(is_better);
    }
}

fn write(answer: &mut Value, places: &[Place], otherwise: impl Fn(&Place, &Value) -> &'static str) {
    let Some(findings) = answer["findings"]["cryptography"].as_array_mut() else {
        return;
    };
    let mut of: Vec<Vec<&Place>> = findings.iter().map(|_| Vec::new()).collect();
    for place in places {
        of[place.finding].push(place);
    }
    for (finding, places) in findings.iter_mut().zip(of) {
        let mut counts: BTreeMap<&str, usize> = BTreeMap::new();
        for place in &places {
            let ships = match &place.found {
                Some(found) => found.ships,
                None => otherwise(place, finding),
            };
            *counts.entry(ships).or_default() += 1;
            let out = &mut finding["occurrences"][place.index];
            out["ships"] = json!(ships);
            if let Some(found) = &place.found {
                out["matched_by"] = json!(found.matched_by);
                out["counterpart"] = json!(found.counterpart);
            }
        }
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

    #[test]
    fn a_compiler_s_names_for_inner_code_are_those_of_the_code_around_it() {
        for (made, expected) in [
            ("main.run.func1.2", "main.run"),
            ("main.run-fm", "main.run"),
            ("a.b/c.Map[go.shape.int].func3", "a.b/c.Map"),
            ("a.b/c.(*List[...]).Get", "a.b/c.(*List).Get"),
            (
                "com.example.Login.lambda$check$0",
                "com.example.Login.check",
            ),
            ("main.func1", "main.func1"),
        ] {
            assert_eq!(plain(made), expected);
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
