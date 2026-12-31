//! Programs that a Python program starts, as with `subprocess`. Their names and
//! arguments are followed like any other value, and then read as a command of the
//! shell is.

use super::{
    flow::{Program, Term},
    module::{At, Node},
    parser::Pass,
    Names, Sym,
};
use crate::crypto::settings::{is_crypto, Start, Words, OPEN, OPEN_NAMED};

/// How many commands one call can stand for.
const MAX_COMMANDS: usize = 16;
/// How far a command is followed from one name to the next.
const MAX_DEEP: u32 = 8;
/// Longer ones aren't put together.
const MAX_LENGTH: usize = 64 << 10;
const PAIR_STEPS: u64 = 4;

/// How a function takes the program that it starts.
#[derive(Clone, Copy)]
pub(super) enum Takes {
    /// One text or list.
    Whole,
    /// A mode, the path, and then the arguments from the program's own name on,
    /// either in a list or each by itself. The environment can follow.
    Path {
        mode: bool,
        list: bool,
        own_name: bool,
        environment: bool,
    },
}

/// Whether this starts another program, or a shell that does.
pub(super) fn starts(path: &str) -> Option<Takes> {
    let (library, name) = path.split_once('.')?;
    // `os.popen(…).read()`
    if name.contains('(') {
        return None;
    }
    let is_whole = match library {
        "subprocess" | "commands" => matches!(
            name,
            "run"
                | "call"
                | "check_call"
                | "check_output"
                | "Popen"
                | "getoutput"
                | "getstatusoutput"
        ),
        "os" | "posix" | "nt" => {
            let of = |start: &str| name.strip_prefix(start);
            if let Some(how) = of("exec").or_else(|| of("spawn")) {
                return Some(Takes::Path {
                    mode: name.starts_with("spawn"),
                    list: how.starts_with('v'),
                    own_name: true,
                    environment: how.ends_with('e'),
                });
            }
            if name.starts_with("posix_spawn") {
                return Some(Takes::Path {
                    mode: false,
                    list: true,
                    own_name: true,
                    environment: true,
                });
            }
            matches!(name, "system" | "startfile") || name.starts_with("popen")
        }
        "asyncio" => match name.trim_start_matches("subprocess.") {
            "create_subprocess_exec" => {
                return Some(Takes::Path {
                    mode: false,
                    list: false,
                    own_name: false,
                    environment: false,
                });
            }
            name => name == "create_subprocess_shell",
        },
        "pty" => name == "spawn",
        _ => false,
    };
    is_whole.then_some(Takes::Whole)
}

/// Whether this has the settings that a program gives to the ones it starts, or
/// a dictionary that can have them.
pub(super) fn is_environment(path: &str) -> bool {
    matches!(
        path,
        "os.environ" | "os.environ.copy()" | "builtins.dict()" | "copy.copy()" | "copy.deepcopy()"
    )
}

/// Settings by their names, and whether these are all.
#[derive(Default)]
pub(super) struct Settings {
    all: Vec<(SettingWord, SettingWord)>,
    pub is_open: bool,
    spent: bool,
    skipped: usize,
}

impl Settings {
    fn len(&self) -> usize {
        self.all.len() + self.skipped
    }

    /// The loop charges even the pair that trips the limit. It accepts
    /// another pair at exactly MAX_LENGTH, but none at zero remaining steps.
    fn skip_literals(&mut self, count: usize, steps: &mut u64) {
        let room = (MAX_LENGTH + 1).saturating_sub(self.len());
        let affordable = steps.saturating_sub(1) / PAIR_STEPS;
        let kept = count.min(room).min(affordable as usize);
        self.skipped += kept;
        self.is_open |= kept < count;
        let tried = count.min(kept + 1);
        *steps = steps.saturating_sub(PAIR_STEPS * tried as u64);
    }
}

#[derive(Clone)]
enum SettingWord {
    Text(Sym),
    Formatted(String),
}

impl SettingWord {
    fn as_str<'a>(&'a self, names: &'a Names) -> &'a str {
        match self {
            Self::Text(text) => names.text(*text),
            Self::Formatted(text) => text,
        }
    }
}

impl Settings {
    pub(super) fn is_empty(&self) -> bool {
        self.all.is_empty()
    }

    pub(super) fn words<'a>(
        &'a self,
        names: &'a Names,
    ) -> impl Iterator<Item = (&'a str, &'a str)> {
        self.all
            .iter()
            .map(move |(name, value)| (name.as_str(names), value.as_str(names)))
    }
}

impl Program<'_> {
    /// Every command that a call can stand for, and `None` for one that can't be
    /// told.
    pub(super) fn commands(&mut self, call: (u32, u32), takes: Takes) -> Vec<Option<Start>> {
        let (module, number) = call;
        let args = &self.modules[module as usize].calls[number as usize].args;
        let named = |program: &Self, names: &[&str]| {
            args.iter().find_map(|(pass, at)| match pass {
                Pass::Name(name) if names.contains(&program.names.text(*name)) => Some(*at),
                _ => None,
            })
        };
        // What comes after `*others` has a place that isn't known.
        let places = args
            .iter()
            .take_while(|(pass, _)| !matches!(pass, Pass::Spread | Pass::Keywords));
        let places: Vec<At> = places
            .filter(|(pass, _)| *pass == Pass::Place)
            .map(|(_, at)| *at)
            .collect();
        let is_spread = args
            .iter()
            .any(|(pass, _)| matches!(pass, Pass::Spread | Pass::Keywords));
        let mut out = Vec::new();
        match takes {
            Takes::Whole => {
                let first = places.first().copied();
                match first.or_else(|| named(self, &["args", "cmd", "command", "argv"])) {
                    Some(at) => self.follow(module, at, 0, &mut out),
                    None => out.push(None),
                }
                let program = named(self, &["executable"]);
                let is_shell = named(self, &["shell"]).is_some();
                if let Some(program) = program.filter(|_| !is_shell) {
                    let program = self.word(module, program);
                    for start in out.iter_mut() {
                        if let (Some(Start::Words(words, _)), [program]) = (start, &program[..]) {
                            if let Some(first) = words.first_mut() {
                                first.clone_from(program);
                            }
                        }
                    }
                }
            }
            Takes::Path {
                mode,
                list,
                own_name,
                environment,
            } => {
                let mut places = &places[usize::from(mode).min(places.len())..];
                if environment && !list && !is_spread {
                    places = &places[..places.len().saturating_sub(1)];
                }
                let path = places.first().copied();
                let Some(path) = path.or_else(|| named(self, &["path", "file", "program"])) else {
                    return vec![None];
                };
                let path = self.word(module, path);
                let mut words = Words {
                    all: Vec::new(),
                    is_all: !is_spread,
                };
                let rest = places.get(1..).unwrap_or_default();
                if list {
                    let given = rest.first().copied();
                    match given.or_else(|| named(self, &["argv", "args"])) {
                        Some(at) => match self.list(module, at, 0) {
                            Some(more) => words = more,
                            None => words.is_all = false,
                        },
                        None => words.is_all = false,
                    }
                } else {
                    words.all = rest.iter().map(|at| self.word(module, *at)).collect();
                }
                if own_name && !words.all.is_empty() {
                    words.all.remove(0);
                }
                words.all.insert(0, path);
                out.extend(words.commands(MAX_COMMANDS).into_iter().map(Some));
            }
        }
        out
    }

    /// The settings that a call gives to the program that it starts.
    pub(super) fn environment(&mut self, call: (u32, u32), takes: Takes, spent: bool) -> Settings {
        let (module, number) = call;
        let args = &self.modules[module as usize].calls[number as usize].args;
        let is_env =
            |pass: &Pass| matches!(pass, Pass::Name(name) if self.names.text(*name) == "env");
        let named = args.iter().find(|(pass, _)| is_env(pass));
        let mut places = args.iter().filter(|(pass, _)| *pass == Pass::Place);
        let place = match takes {
            Takes::Path {
                mode,
                list: true,
                environment: true,
                ..
            } => places.nth(2 + usize::from(mode)),
            Takes::Path {
                environment: true, ..
            } => places.next_back(),
            _ => None,
        };
        let mut out = Settings {
            spent,
            ..Settings::default()
        };
        if let Some((_, at)) = named.or(place) {
            self.settings(module, *at, 0, &mut out);
        }
        out
    }

    /// The names and values in a dictionary. What is taken from the program's own
    /// environment is there without it too.
    pub(super) fn settings(&mut self, module: u32, at: At, deep: u32, out: &mut Settings) {
        if deep > MAX_DEEP || out.len() > MAX_LENGTH || self.steps == 0 {
            out.is_open = true;
            return;
        }
        let terms = self.terms(module, at);
        out.is_open |= terms.is_empty();
        for term in terms.iter() {
            match *term {
                Term::Many(module, at) => {
                    let whole = self.whole(module, at);
                    out.is_open |= !whole.is_all;
                    for (module, at) in whole.parts.iter().copied() {
                        self.pairs(module, at, deep, out);
                    }
                }
                Term::Library { path, from } if is_environment(self.names.text(path)) => {
                    let of = self.names.text(path).to_owned();
                    let more = self.added.get(&(path, from)).cloned().unwrap_or_default();
                    // What the program sets for itself is told there.
                    if of != "os.environ" {
                        for (module, at) in more {
                            self.settings(module, at, deep + 1, out);
                        }
                    }
                    let (Some((module, call)), false) = (from, of.starts_with("os.")) else {
                        continue;
                    };
                    let args = &self.modules[module as usize].calls[call as usize].args;
                    for (pass, at) in args {
                        match *pass {
                            Pass::Name(name) => {
                                self.setting(SettingWord::Text(name), module, *at, out)
                            }
                            _ => self.settings(module, *at, deep + 1, out),
                        }
                    }
                }
                Term::Nothing => {}
                _ => out.is_open = true,
            }
        }
    }

    fn pairs(&mut self, module: u32, at: At, deep: u32, out: &mut Settings) {
        let here = &self.modules[module as usize];
        let Node::Dict(from, count) = here.nodes[at as usize] else {
            out.is_open = true;
            return;
        };
        let pairs = here.part(from, count).as_chunks::<2>().0;
        let before = out.len();
        for (index, pair) in pairs.iter().enumerate() {
            // Once command inspection is out of work, it reports the first
            // setting and stops. Keep that pair. For a known literal dictionary
            // the remaining lookups are cached and cost just four steps each.
            if index == 1 && out.spent && self.literal_settings == Some((module, at)) {
                out.skip_literals(pairs.len() - index, &mut self.steps);
                return;
            }
            self.steps = self.steps.saturating_sub(PAIR_STEPS);
            if out.len() > MAX_LENGTH || self.steps == 0 {
                out.is_open = true;
                return;
            }
            // `{**others}`
            if let Node::Each(others) = here.nodes[pair[1] as usize] {
                self.settings(module, others, deep + 1, out);
                continue;
            }
            self.setting_pair(module, pair[0], pair[1], out);
        }
        if pairs.len() > 1
            && out.len() - before == pairs.len()
            && pairs
                .iter()
                .flatten()
                .all(|at| matches!(here.nodes[*at as usize], Node::Text(_)))
        {
            self.literal_settings = Some((module, at));
        }
    }

    /// `os.putenv(name, value)`
    pub(super) fn put(&mut self, call: (u32, u32), out: &mut Settings) {
        let (module, number) = call;
        let args = &self.modules[module as usize].calls[number as usize].args;
        let [(Pass::Place, name), (Pass::Place, value)] = args[..] else {
            out.is_open = true;
            return;
        };
        self.setting_pair(module, name, value, out);
    }

    fn setting_pair(&mut self, module: u32, name: At, value: At, out: &mut Settings) {
        self.setting_words(module, name, |program, name| {
            if name.as_str(program.names).contains([OPEN, OPEN_NAMED]) {
                out.is_open = true;
            } else {
                program.setting(name, module, value, out);
            }
        });
    }

    fn setting(&mut self, name: SettingWord, module: u32, at: At, out: &mut Settings) {
        self.setting_words(module, at, |_, value| {
            out.all.push((name.clone(), value));
        });
    }

    fn setting_words(&mut self, module: u32, at: At, mut emit: impl FnMut(&mut Self, SettingWord)) {
        let terms = self.terms(module, at);
        if let [Term::Text(text)] = terms.as_slice() {
            emit(self, SettingWord::Text(*text));
        } else {
            for word in self.words_from(module, at, &terms) {
                emit(self, SettingWord::Formatted(word));
            }
        }
    }

    /// What the value is as a command.
    fn follow(&mut self, module: u32, at: At, deep: u32, out: &mut Vec<Option<Start>>) {
        self.steps = self.steps.saturating_sub(1);
        if deep > MAX_DEEP || out.len() >= MAX_COMMANDS || self.steps == 0 {
            return out.push(None);
        }
        let here = &self.modules[module as usize];
        match here.nodes[at as usize] {
            Node::Text(text) => {
                let text = self.names.text(text);
                let line = (text.len() <= MAX_LENGTH).then(|| Start::Line(text.to_owned()));
                return out.push(line);
            }
            Node::Join(from, count) => {
                if let Some(words) = self.list(module, at, deep) {
                    out.extend(words.commands(MAX_COMMANDS).into_iter().map(Some));
                    return;
                }
                let terms = self.terms(module, at);
                if !terms.iter().all(|term| matches!(term, Term::Text(_))) {
                    let line = self.joined(module, here.part(from, count), deep);
                    return out.push(line.map(Start::Line));
                }
            }
            Node::Either(from, count) => {
                for one in here.part(from, count).iter().take(MAX_COMMANDS + 1) {
                    self.follow(module, *one, deep + 1, out);
                }
                return;
            }
            Node::Var(..) => {
                if let Some(values) = self.own(module, at) {
                    for value in values {
                        self.follow(module, value, deep + 1, out);
                    }
                    return;
                }
            }
            Node::Call(number) => {
                let call = &here.calls[number as usize];
                if let Node::Attr(object, method) = here.nodes[call.function as usize] {
                    match (self.names.text(method), &call.args[..]) {
                        // `"openssl md5 x".split()`, `"openssl {}".format(x)`
                        ("split", []) => return self.follow(module, object, deep + 1, out),
                        ("format", _) => {
                            if let [text] = &self.word(module, at)[..] {
                                return out.push(Some(Start::Line(text.clone())));
                            }
                        }
                        // `" ".join(command)`
                        ("join", [(Pass::Place, list)]) => {
                            if let Some(words) = self.list(module, *list, deep + 1) {
                                out.extend(words.commands(MAX_COMMANDS).into_iter().map(Some));
                                return;
                            }
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
        let terms = self.terms(module, at);
        if terms.is_empty() {
            out.push(None);
        }
        for term in terms.iter() {
            match *term {
                Term::Text(text) => {
                    out.push(Some(Start::Line(self.names.text(text).to_owned())));
                }
                Term::Many(module, at) => match self.whole_list(module, at, deep + 1) {
                    Some(words) => out.extend(words.commands(MAX_COMMANDS).into_iter().map(Some)),
                    None => out.push(None),
                },
                Term::Library {
                    path,
                    from: Some((module, call)),
                } if self.names.text(path) == "shlex.split()" => {
                    let args = &self.modules[module as usize].calls[call as usize].args;
                    match args.first() {
                        Some((Pass::Place, text)) => self.follow(module, *text, deep + 1, out),
                        _ => out.push(None),
                    }
                }
                _ => out.push(None),
            }
            if out.len() > MAX_COMMANDS {
                return;
            }
        }
    }

    /// The values of a name, if all of them are written where it is.
    fn own(&mut self, module: u32, at: At) -> Option<Vec<At>> {
        let here = &self.modules[module as usize];
        let Node::Var(start, name) = here.nodes[at as usize] else {
            return None;
        };
        let scope = self.scope_of(module, start, name)?;
        let all = &here.defs[&(scope, name)];
        let is_given = |at: &At| matches!(here.nodes[*at as usize], Node::Given | Node::OfType(_));
        if all.len() > MAX_COMMANDS || all.iter().any(is_given) {
            return None;
        }
        if self.given.contains_key(&(module, scope, name)) {
            return None;
        }
        // What is added to a list later is a part of it, and no other value.
        let mut added = Vec::new();
        for at in all {
            added.extend(self.more.get(&(module, *at)).into_iter().flatten());
        }
        let all = all.iter().filter(|at| !added.contains(&(module, **at)));
        Some(all.copied().collect())
    }

    /// The words of a list, also of one that is put together from others.
    fn list(&mut self, module: u32, at: At, deep: u32) -> Option<Words> {
        self.steps = self.steps.saturating_sub(1);
        if deep > MAX_DEEP || self.steps == 0 {
            return None;
        }
        let here = &self.modules[module as usize];
        match here.nodes[at as usize] {
            Node::List(..) => return self.whole_list(module, at, deep),
            Node::Join(from, count) => {
                let parts = here.part(from, count);
                let mut words = self.list(module, *parts.first()?, deep + 1)?;
                for part in &parts[1..] {
                    match self.list(module, *part, deep + 1) {
                        Some(more) => {
                            words.all.extend(more.all);
                            words.is_all &= more.is_all;
                        }
                        None => words.is_all = false,
                    }
                    if words.all.len() > MAX_LENGTH {
                        return None;
                    }
                }
                return Some(words);
            }
            Node::Var(..) => {
                if let Some([only]) = self.own(module, at).as_deref() {
                    return self.list(module, *only, deep + 1);
                }
            }
            _ => {}
        }
        match self.terms(module, at)[..] {
            [Term::Many(module, at)] => self.whole_list(module, at, deep + 1),
            _ => None,
        }
    }

    /// A list where it is made, with what is added to it later.
    fn whole_list(&mut self, module: u32, at: At, deep: u32) -> Option<Words> {
        let whole = self.whole(module, at);
        let mut words = Words {
            all: Vec::new(),
            is_all: whole.is_all,
        };
        for (module, at) in whole.parts.iter().copied() {
            let here = &self.modules[module as usize];
            let Node::List(from, count) = here.nodes[at as usize] else {
                return None;
            };
            let parts = here.part(from, count);
            self.steps = self.steps.saturating_sub(4 * parts.len() as u64);
            if words.all.len() + parts.len() > MAX_LENGTH || self.steps == 0 {
                return None;
            }
            for one in parts {
                let Node::Each(others) = here.nodes[*one as usize] else {
                    let word = self.word(module, *one);
                    words.all.push(word);
                    continue;
                };
                match self.list(module, others, deep + 1) {
                    Some(more) => {
                        words.all.extend(more.all);
                        words.is_all &= more.is_all;
                    }
                    None => words.is_all = false,
                }
            }
        }
        Some(words)
    }

    /// Everything that a word can be, with a mark for what can't be told.
    pub(super) fn word(&mut self, module: u32, at: At) -> Vec<String> {
        let terms = self.terms(module, at);
        self.words_from(module, at, &terms)
    }

    fn words_from(&mut self, module: u32, at: At, terms: &[Term]) -> Vec<String> {
        let texts = terms.iter().map_while(|term| match term {
            Term::Text(text) => Some(self.names.text(*text).to_owned()),
            Term::Int(number) => Some(number.to_string()),
            _ => None,
        });
        let texts: Vec<_> = texts.take(MAX_COMMANDS + 1).collect();
        if texts.len() == terms.len() && !texts.is_empty() {
            return texts;
        }
        // `path = f"…"` says more than that not all of it is known.
        let here = &self.modules[module as usize];
        let value = match self.own(module, at).as_deref() {
            Some([only]) => *only,
            _ => at,
        };
        if let Node::Join(from, count) = here.nodes[value as usize] {
            if let Some(line) = self.joined(module, here.part(from, count), 0) {
                return vec![line];
            }
        }
        // `"https://{}".format(name)`
        if let Node::Call(number) = here.nodes[value as usize] {
            let function = here.calls[number as usize].function;
            if let Node::Attr(object, method) = here.nodes[function as usize] {
                let is_format = self.names.text(method) == "format";
                if let (true, Node::Text(text)) = (is_format, here.nodes[object as usize]) {
                    let text = self.names.text(text);
                    self.steps = self.steps.saturating_sub(1 + text.len() as u64 / 64);
                    if text.len() <= MAX_LENGTH {
                        return vec![filled(text)];
                    }
                }
            }
        }
        vec![self.mark(module, at, &texts).to_string()]
    }

    /// The names of a value can say that it is about cryptography.
    fn mark(&self, module: u32, at: At, texts: &[String]) -> char {
        let is_named = match self.modules[module as usize].nodes[at as usize] {
            Node::Var(_, name) | Node::Attr(_, name) => is_crypto(self.names.text(name)),
            _ => false,
        };
        match is_named || texts.iter().any(|text| is_crypto(text)) {
            true => OPEN_NAMED,
            false => OPEN,
        }
    }

    /// A text of parts, as far as they are known.
    fn joined(&mut self, module: u32, parts: &[At], deep: u32) -> Option<String> {
        let mut line = String::new();
        if deep > MAX_DEEP {
            return None;
        }
        for part in parts {
            self.steps = self.steps.saturating_sub(1 + line.len() as u64 / 64);
            let here = &self.modules[module as usize];
            let only = self.own(module, *part).filter(|all| all.len() == 1);
            let at = only.map_or(*part, |all| all[0]);
            if let Node::Join(from, count) = here.nodes[at as usize] {
                line.push_str(&self.joined(module, here.part(from, count), deep + 1)?);
            } else {
                match &self.word(module, *part)[..] {
                    [only] => line.push_str(only),
                    all => line.push(self.mark(module, *part, all)),
                }
            }
            if line.len() > MAX_LENGTH || self.steps == 0 {
                return None;
            }
        }
        Some(line)
    }
}

/// `openssl {}` with a mark for what is put into it.
fn filled(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some((before, after)) = rest.split_once('{') {
        out.push_str(before);
        if let Some(after) = after.strip_prefix('{') {
            out.push('{');
            rest = after;
            continue;
        }
        let (name, after) = after.split_once('}').unwrap_or((after, ""));
        out.push(if is_crypto(name) { OPEN_NAMED } else { OPEN });
        rest = after;
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Budget;

    #[test]
    fn repeated_environment_values_share_text() {
        let text = "import subprocess\nsubprocess.run(['echo'], env={'FIRST': 'same', 'SECOND': 'same'})\n";
        let budget = Budget::of(1 << 20);
        let file = super::super::File {
            path: "program.py",
            bytes: text.as_bytes(),
            budget: &budget,
        };
        let mut cryptography = super::super::Cryptography::new([]);
        super::super::source(&mut cryptography, &file, text).unwrap();
        let later = &mut cryptography.python;
        let mut program = Program::new(
            &later.modules,
            later.folders.as_ref().unwrap(),
            &mut later.names,
            std::mem::take(&mut later.loose),
        );

        let settings = program.environment((0, 0), Takes::Whole, false);
        assert!(!settings.is_open);
        let words: Vec<_> = settings.words(program.names).collect();
        assert_eq!(words, [("FIRST", "same"), ("SECOND", "same")]);
        assert!(std::ptr::eq(words[0].1, words[1].1));
    }

    #[test]
    fn repeated_literal_pairs_keep_the_same_limits() {
        for before in [0, MAX_LENGTH - 1, MAX_LENGTH, MAX_LENGTH + 1] {
            for count in 1..=5 {
                for available in 0..=6 * PAIR_STEPS {
                    let mut settings = Settings {
                        skipped: before,
                        ..Settings::default()
                    };
                    let mut steps = available;
                    settings.skip_literals(count, &mut steps);
                    let (mut length, mut left, mut open) = (before, available, false);
                    for _ in 0..count {
                        left = left.saturating_sub(PAIR_STEPS);
                        if length > MAX_LENGTH || left == 0 {
                            open = true;
                            break;
                        }
                        length += 1;
                    }
                    assert_eq!(
                        (settings.len(), steps, settings.is_open),
                        (length, left, open)
                    );
                }
            }
        }
    }
}
