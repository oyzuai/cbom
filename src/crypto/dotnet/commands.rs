//! Programs that .NET code starts, as with `Process.Start`. What a text or a list can
//! be is noted while the code is gone through, and put together at the end, when all
//! that can be in a field or an argument is known. A command is then read as in a
//! script.

use crate::{
    crypto::settings::{word, Start, Words, OPEN},
    Budget,
};
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    rc::Rc,
};

pub(super) const INTERACTION: &str = "Microsoft.VisualBasic.Interaction";

/// How many commands one call can stand for, and what one text can be.
const MAX_COMMANDS: usize = 16;
/// More words are not told, and count as open.
const MAX_WORDS: usize = 256;
/// How deep texts are made of others.
const MAX_DEPTH: usize = 48;
/// Longer texts aren't put together.
const MAX_LENGTH: usize = 64 << 10;
/// More objects than this for one value are as good as any.
const MAX_OBJECTS: usize = 64;
/// And so is what comes through more places than this.
const MAX_PLACES: usize = 512;
/// How much is noted of one assembly or checkout.
const MAX_KEPT: usize = 1 << 21;
/// How much is done to put it together.
const MAX_WORK: usize = 1 << 25;

/// What is known of the text or the object that a value is.
#[derive(Clone, Default, Debug)]
pub(super) enum Text {
    /// Nothing was put there: `string tool;`
    #[default]
    Nothing,
    Open,
    Whole(Rc<str>),
    /// Whatever is in a place, by its number.
    In(u32),
    /// A list, a builder of texts, or what a program is started with.
    Object(u32),
    Made(Rc<Made>),
}

#[derive(Debug)]
pub(super) struct Made {
    how: How,
    parts: Vec<Text>,
    depth: usize,
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum How {
    /// One after the other.
    Joined,
    Any,
    /// Each one that is in a list.
    Each,
    /// All that are in a list, with the first text between them.
    Row,
    /// A new array made from the corresponding slots of an older array.
    Prefix(usize),
}

impl Text {
    fn made(how: How, parts: Vec<Self>) -> Self {
        let depths = parts.iter().map(|part| match part {
            Self::Made(made) => made.depth + 1,
            _ => 1,
        });
        let depth = depths.max().unwrap_or(0);
        if depth > MAX_DEPTH || parts.len() > MAX_WORDS {
            return Self::Open;
        }
        Self::Made(Rc::new(Made { how, parts, depth }))
    }

    pub(super) fn whole(text: &str) -> Self {
        Self::Whole(text.into())
    }

    pub(super) fn joined(parts: Vec<Self>) -> Self {
        Self::made(How::Joined, parts)
    }

    /// This one and then another.
    pub(super) fn then(&self, other: &Self) -> Self {
        let mut parts = match self {
            Self::Made(made) if made.how == How::Joined => made.parts.clone(),
            _ => vec![self.clone()],
        };
        parts.push(other.clone());
        Self::joined(parts)
    }

    pub(super) fn each(&self) -> Self {
        match self.is_told() {
            true => Self::made(How::Each, vec![self.clone()]),
            false => Self::Open,
        }
    }

    pub(super) fn prefix(&self, length: i64) -> Self {
        match usize::try_from(length) {
            Ok(length) if self.is_told() => {
                let source = match self {
                    Self::Made(made) if matches!(made.how, How::Prefix(old) if length <= old || old >= MAX_WORDS) => {
                        &made.parts[0]
                    }
                    _ => self,
                };
                Self::made(How::Prefix(length), vec![source.clone()])
            }
            _ => Self::Open,
        }
    }

    /// Whether anything is known of it.
    pub(super) fn is_told(&self) -> bool {
        !matches!(self, Self::Nothing | Self::Open)
    }

    fn is(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Nothing, Self::Nothing) | (Self::Open, Self::Open) => true,
            (Self::Whole(one), Self::Whole(other)) => Rc::ptr_eq(one, other),
            (Self::In(one), Self::In(other)) | (Self::Object(one), Self::Object(other)) => {
                one == other
            }
            (Self::Made(one), Self::Made(other)) => Rc::ptr_eq(one, other),
            _ => false,
        }
    }

    /// It can be the other as well.
    pub(super) fn merge(&mut self, other: &Self) {
        if self.is(other) || matches!(other, Self::Nothing) {
            return;
        }
        if matches!(self, Self::Nothing) {
            *self = other.clone();
            return;
        }
        let mut parts = match self {
            Self::Made(made) if made.how == How::Any => made.parts.clone(),
            _ => vec![self.clone()],
        };
        if parts.iter().any(|part| part.is(other)) {
            return;
        }
        if parts.len() < MAX_COMMANDS {
            parts.push(other.clone());
        } else if !parts.iter().any(|part| matches!(part, Self::Open)) {
            parts.push(Self::Open);
        }
        *self = Self::made(How::Any, parts);
    }
}

/// What an argument is, as far as its type says that.
#[derive(Clone, Copy, PartialEq)]
pub(super) enum Kind {
    Text,
    Number,
    Other,
}

/// What an object is told.
#[derive(Clone, Copy, PartialEq)]
enum Part {
    /// The program that it starts.
    File,
    /// What the program is given, as one line.
    Line,
    /// It goes on with this.
    More,
    /// The same as a line or as a list.
    Rest,
    /// It is like another one.
    Like,
    /// One more in the list, or all of another.
    Add,
    AddAll,
    /// The one at this place of an array.
    At(i32),
    /// It goes on with this text.
    Append,
    /// Something was changed, and what isn't followed.
    Changed,
}

enum StartAs {
    Program,
    CommandLine,
}

/// What was noted while the code was gone through.
#[derive(Default)]
pub(super) struct Notes {
    /// Whether any of this is of interest.
    pub is_on: bool,
    places: HashMap<u32, Vec<Text>>,
    told: Vec<(Text, Part, Text)>,
    /// Where each object is made, as a number of the reader.
    objects: Vec<u32>,
    /// What is started, and where.
    started: Vec<(Text, u32, StartAs)>,
    kept: usize,
}

impl Notes {
    fn keep(&mut self) -> bool {
        self.kept += 1;
        self.is_on && self.kept <= MAX_KEPT
    }

    pub(super) fn put(&mut self, place: u32, text: &Text) {
        if self.keep() {
            self.places.entry(place).or_default().push(text.clone());
        }
    }

    pub(super) fn object(&mut self, at: u32) -> Text {
        if !self.keep() {
            return Text::Open;
        }
        self.objects.push(at);
        Text::Object(self.objects.len() as u32 - 1)
    }

    /// A text that gets longer and longer.
    pub(super) fn builder(&mut self, at: u32) -> Text {
        let object = self.object(at);
        self.appends(&object, &Text::whole(""));
        object
    }

    fn tells(&mut self, object: &Text, part: Part, text: &Text) {
        if object.is_told() && self.keep() {
            self.told.push((object.clone(), part, text.clone()));
        }
    }

    /// Something is put into an array.
    pub(super) fn sets(&mut self, array: &Text, index: Option<i32>, text: &Text) {
        self.tells(array, index.map_or(Part::Changed, Part::At), text);
    }

    pub(super) fn adds(&mut self, list: &Text, text: &Text) {
        self.tells(list, Part::Add, text);
    }

    /// All of a list is put into another.
    pub(super) fn adds_all(&mut self, list: &Text, other: &Text) {
        self.tells(list, Part::AddAll, other);
    }

    /// What was noted isn't all.
    pub(super) fn fails(&mut self) {
        self.kept = MAX_KEPT + 1;
    }

    pub(super) fn appends(&mut self, builder: &Text, text: &Text) {
        self.tells(builder, Part::Append, text);
    }

    fn starts(&mut self, what: Text, at: u32, as_what: StartAs) {
        // Without room for it, the end says so.
        self.keep();
        self.started.push((what, at, as_what));
    }

    /// Something of .NET is called at a place that the reader has a number for. The
    /// object is the first that is given, also where it is only made. Gives what is
    /// known of what comes back.
    pub(super) fn called(
        &mut self,
        at: u32,
        (kind, name): (&str, &str),
        given: &[Text],
        kinds: &[Kind],
    ) -> Text {
        let kind = kind.split('`').next().unwrap_or(kind);
        let is = |index: usize, kind| kinds.get(index) == Some(&kind);
        let first = given.first().cloned().unwrap_or(Text::Open);
        match (kind, name) {
            ("Process", ".ctor") => self.object(at),
            ("ProcessStartInfo", ".ctor") => {
                let object = self.object(at);
                self.runs(&object, &given[1.min(given.len())..]);
                object
            }
            ("ProcessStartInfo", "set_FileName" | "set_Arguments" | "add_Arguments") => {
                let part = match name {
                    "set_FileName" => Part::File,
                    "add_Arguments" => Part::More,
                    _ => Part::Line,
                };
                self.tells(&first, part, given.get(1).unwrap_or(&Text::Open));
                Text::Open
            }
            ("ProcessStartInfo", "get_ArgumentList") | ("Process", "get_StartInfo") => first,
            ("Process", "set_StartInfo") => {
                self.tells(&first, Part::Like, given.get(1).unwrap_or(&Text::Open));
                Text::Open
            }
            ("Process", "Start") => {
                let what = match given.len() {
                    0 => Text::Open,
                    1 => first,
                    _ => {
                        let object = self.object(at);
                        self.runs(&object, given);
                        object
                    }
                };
                self.starts(what.clone(), at, StartAs::Program);
                what
            }
            (INTERACTION, "Shell") => {
                self.starts(first, at, StartAs::CommandLine);
                Text::Open
            }
            ("StringBuilder", ".ctor") => {
                let object = self.builder(at);
                if is(1, Kind::Text) {
                    self.appends(&object, &given[1]);
                }
                object
            }
            ("StringBuilder", "Append" | "AppendLine") => {
                match given {
                    [_] => {}
                    [_, text] => self.appends(&first, text),
                    _ => self.appends(&first, &Text::Open),
                }
                if name == "AppendLine" {
                    self.appends(&first, &Text::whole("\n"));
                }
                first
            }
            ("StringBuilder", _) if name.starts_with("Append") => {
                self.appends(&first, &Text::Open);
                first
            }
            (
                "StringBuilder",
                "Clear" | "Insert" | "Remove" | "Replace" | "set_Chars" | "set_Length",
            ) => {
                self.tells(&first, Part::Changed, &Text::Open);
                first
            }
            ("StringBuilder" | "String" | "Object", "ToString")
            | ("String", "Trim" | "TrimEnd" | "TrimStart")
            | (_, "AsEnumerable" | "AsReadOnly" | "ToArray" | "ToList")
                if given.len() == 1 =>
            {
                first
            }
            ("String", "Concat") if given.len() == 1 => {
                Text::made(How::Row, vec![Text::whole(""), first])
            }
            ("String", "Concat") => Text::joined(given.to_vec()),
            ("String", "Join") if given.len() == 2 => Text::made(How::Row, given.to_vec()),
            ("String", "Join") if given.len() > 2 => {
                let pieces = given[1..].iter().flat_map(|text| [&first, text]);
                Text::joined(pieces.skip(1).cloned().collect())
            }
            ("String", "Format") => {
                // `Format(culture, text, …)`
                let from = usize::from(!is(0, Kind::Text) && is(1, Kind::Text));
                match given.get(from) {
                    Some(Text::Whole(text)) => filled(text, &given[from + 1..]),
                    _ => Text::Open,
                }
            }
            // The type of `info.ArgumentList` isn't always said.
            ("List" | "Collection" | "ICollection" | "IList" | "", "Add" | "AddRange")
                if given.len() == 2 =>
            {
                let part = match name {
                    "Add" => Part::Add,
                    _ => Part::AddAll,
                };
                self.tells(&first, part, &given[1]);
                Text::Open
            }
            ("List", ".ctor") => {
                let object = self.object(at);
                if given.len() > 1 && !is(1, Kind::Number) {
                    self.tells(&object, Part::AddAll, &given[1]);
                }
                object
            }
            ("List" | "Collection" | "ICollection" | "IList" | "", _)
                if ["Clear", "Insert", "Remove", "Reverse", "Sort", "set_Item"]
                    .iter()
                    .any(|start| name.starts_with(start)) =>
            {
                self.tells(&first, Part::Changed, &Text::Open);
                Text::Open
            }
            _ => Text::Open,
        }
    }

    /// A program, and what it is given.
    fn runs(&mut self, object: &Text, given: &[Text]) {
        if let Some(file) = given.first() {
            self.tells(object, Part::File, file);
        }
        if let Some(rest) = given.get(1) {
            self.tells(object, Part::Rest, rest);
        }
    }

    /// Every program that is started, with where that is. `None` instead of one says
    /// that there are more than can be told.
    pub(super) fn commands(&self) -> Vec<(u32, Option<Rc<Start>>)> {
        let mut out = Vec::new();
        if self.started.is_empty() && self.objects.is_empty() {
            return out;
        }
        let budget = &Budget::of(MAX_WORK);
        let mut end = End {
            notes: self,
            budget,
            told: HashMap::new(),
            busy: HashSet::new(),
            known: RefCell::default(),
            texts: HashMap::new(),
            starts: HashMap::new(),
        };
        let is_known = self.kept <= MAX_KEPT && end.order().is_some();
        let mut seen = BTreeSet::new();
        for (what, at, as_what) in &self.started {
            if !is_known {
                out.push((*at, None));
                continue;
            }
            if let StartAs::CommandLine = as_what {
                for line in end.texts(what, 0) {
                    if budget.spend(line.len()).is_none() {
                        out.push((*at, None));
                        break;
                    }
                    let mut words = split(&line);
                    if let Some(file) = words.first_mut() {
                        *file = name(file);
                    }
                    out.push((*at, Some(Rc::new(Start::Words(words, true)))));
                }
                continue;
            }
            let found = end.objects(what);
            let is_open = found.1 || found.0.is_empty();
            for object in found.0.iter().copied() {
                end.all_like(object, &mut seen);
                let starts = end.starts(object);
                out.extend(starts.iter().map(|one| (*at, Some(one.clone()))));
            }
            if is_open {
                // `Process.Start(tool)`, which can be a text as well.
                let files = end.texts(what, 0);
                let starts = files
                    .into_iter()
                    .map(|file| (*at, Some(Rc::new(program(&file)))));
                out.extend(starts);
            }
            if budget.is_spent() {
                out.push((*at, None));
            }
        }
        // What is made for others to start.
        for (object, at) in (0..).zip(&self.objects) {
            let is_new = is_known && !seen.contains(&object);
            if is_new && end.has_file(object) {
                let starts = end.starts(object);
                out.extend(starts.iter().map(|one| (*at, Some(one.clone()))));
            }
        }
        out
    }
}

/// `string.Format("-in {0}", path)`
fn filled(text: &str, given: &[Text]) -> Text {
    let mut parts = Vec::new();
    let mut plain = String::new();
    let mut rest = text;
    while let Some(at) = rest.find(['{', '}']) {
        plain.push_str(&rest[..at]);
        let sign = &rest[at..=at];
        rest = &rest[at + 1..];
        if let Some(after) = rest.strip_prefix(sign) {
            plain.push_str(sign);
            rest = after;
            continue;
        }
        let Some(end) = rest.find('}').filter(|_| sign == "{") else {
            return Text::Open;
        };
        let number = rest[..end].split([',', ':']).next().unwrap_or_default();
        parts.push(Text::whole(&std::mem::take(&mut plain)));
        let one = number
            .trim()
            .parse()
            .ok()
            .and_then(|at: usize| given.get(at));
        // More than three come in an array.
        parts.push(match one {
            Some(Text::Object(_)) | None => Text::Open,
            Some(one) => one.clone(),
        });
        rest = &rest[end + 1..];
    }
    plain.push_str(rest);
    parts.push(Text::whole(&plain));
    Text::joined(parts)
}

/// A program without anything that it is given.
fn program(file: &str) -> Start {
    Start::Words(vec![name(file)], true)
}

/// The name of a program, without where it is.
fn name(file: &str) -> String {
    let name = file.trim().trim_matches('"');
    let name = name.rsplit(['/', '\\']).next().unwrap_or(name);
    let end = name.len().saturating_sub(4);
    match name.get(end..) {
        Some(last) if last.eq_ignore_ascii_case(".exe") => name[..end].to_owned(),
        _ => name.to_owned(),
    }
}

/// A line in words, as programs on Windows take it. .NET does the same elsewhere.
fn split(line: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut word: Option<String> = None;
    let mut is_quoted = false;
    let mut letters = line.chars().peekable();
    while let Some(letter) = letters.next() {
        match letter {
            '\\' if letters.peek() == Some(&'"') => {
                word.get_or_insert_default().extend(letters.next());
            }
            '"' => {
                is_quoted = !is_quoted;
                word.get_or_insert_default();
            }
            _ if letter.is_whitespace() && !is_quoted => words.extend(word.take()),
            _ => word.get_or_insert_default().push(letter),
        }
    }
    words.extend(word);
    words
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Busy {
    Place(u32),
    Object(u32),
}

/// Puts everything together at the end.
struct End<'a> {
    notes: &'a Notes,
    budget: &'a Budget,
    /// What each object was told, in the order of the code.
    told: HashMap<u32, Vec<usize>>,
    /// What is being looked at, and can't be a part of itself.
    busy: HashSet<Busy>,
    /// The objects that are in a place, for those that were asked for.
    known: RefCell<HashMap<u32, Rc<Objects>>>,
    /// The same for the texts. One that is a part of itself is open there.
    texts: HashMap<u32, Vec<String>>,
    /// What each object starts. It can be started in many places.
    starts: HashMap<u32, Rc<[Rc<Start>]>>,
}

/// Objects, and whether it can be something else.
type Objects = (BTreeSet<u32>, bool);

impl<'a> End<'a> {
    fn order(&mut self) -> Option<()> {
        for (index, (object, ..)) in self.notes.told.iter().enumerate() {
            for object in &self.objects(object).0 {
                self.budget.spend(1);
                self.told.entry(*object).or_default().push(index);
            }
        }
        (!self.budget.is_spent()).then_some(())
    }

    /// The objects that this can be, and whether it can be something else.
    fn objects(&self, text: &'a Text) -> Rc<Objects> {
        match text {
            Text::In(place) => {
                if let Some(known) = self.known.borrow().get(place) {
                    self.budget.spend(4);
                    return known.clone();
                }
                let found = Rc::new(self.found(text));
                self.known.borrow_mut().insert(*place, found.clone());
                found
            }
            _ => Rc::new(self.found(text)),
        }
    }

    fn found(&self, text: &'a Text) -> Objects {
        let mut out = BTreeSet::new();
        let mut is_open = false;
        let mut seen = HashSet::new();
        let mut waiting = vec![text];
        while let Some(text) = waiting.pop() {
            let is_far = out.len() > MAX_OBJECTS || seen.len() > MAX_PLACES;
            if self.budget.spend(4).is_none() || is_far {
                return (out, true);
            }
            match text {
                Text::Nothing => {}
                Text::Object(object) => {
                    out.insert(*object);
                }
                Text::In(place) => match self.notes.places.get(place) {
                    Some(texts) if seen.insert(*place) => waiting.extend(texts),
                    Some(_) => {}
                    None => is_open = true,
                },
                Text::Made(made) if made.how == How::Any => waiting.extend(&made.parts),
                Text::Open | Text::Whole(_) | Text::Made(_) => is_open = true,
            }
        }
        (out, is_open)
    }

    fn told(&self, object: u32) -> Vec<(Part, &'a Text)> {
        let told = self.told.get(&object).map_or(&[][..], Vec::as_slice);
        self.budget.spend(told.len());
        let notes = self.notes;
        told.iter()
            .map(|index| (notes.told[*index].1, &notes.told[*index].2))
            .collect()
    }

    fn has_file(&self, object: u32) -> bool {
        self.told(object)
            .iter()
            .any(|(part, _)| *part == Part::File)
    }

    fn is_text(&self, object: u32) -> bool {
        self.told(object)
            .iter()
            .any(|(part, _)| *part == Part::Append)
    }

    /// The object, and those that say what it is like.
    fn all_like(&self, object: u32, seen: &mut BTreeSet<u32>) {
        let mut waiting = vec![object];
        while let Some(object) = waiting.pop() {
            if !seen.insert(object) {
                continue;
            }
            for (part, text) in self.told(object) {
                if part == Part::Like {
                    waiting.extend(&self.objects(text).0);
                }
            }
        }
    }

    fn starts(&mut self, object: u32) -> Rc<[Rc<Start>]> {
        if let Some(known) = self.starts.get(&object) {
            self.budget.spend(1 + known.len());
            return known.clone();
        }
        let found: Rc<[_]> = self.started(object).into_iter().map(Rc::new).collect();
        self.starts.insert(object, found.clone());
        found
    }

    /// Every command that an object stands for.
    fn started(&mut self, object: u32) -> Vec<Start> {
        let mut all = BTreeSet::new();
        self.all_like(object, &mut all);
        let (mut files, mut lines) = (Vec::new(), Vec::new());
        let mut words = Vec::new();
        let mut is_all = true;
        for object in all {
            for (part, text) in self.told(object) {
                match part {
                    Part::File => more(&mut files, self.texts(text, 0)),
                    Part::Line => more(&mut lines, self.texts(text, 0)),
                    Part::More if lines.is_empty() => lines = self.texts(text, 0),
                    Part::More => lines = self.behind(lines, text, 0),
                    Part::Rest => {
                        let found = self.objects(text);
                        // `line.ToString()` is an object here as well.
                        let is_list = !found.1 && !found.0.is_empty();
                        if is_list && !found.0.iter().any(|object| self.is_text(*object)) {
                            is_all &= self.words(text, &mut words, 0);
                        } else {
                            more(&mut lines, self.texts(text, 0));
                        }
                    }
                    Part::Like => is_all &= !self.objects(text).1,
                    _ => {}
                }
            }
            is_all &= self.listed(object, &mut words, 0);
        }
        if files.is_empty() || files.len() * lines.len().max(1) > MAX_COMMANDS {
            files.push(OPEN.to_string());
        }
        if lines.is_empty() {
            let files: BTreeSet<_> = files.iter().map(|file| name(file)).collect();
            words.insert(0, files.into_iter().collect());
            let words = Words { all: words, is_all };
            return words.commands(MAX_COMMANDS);
        }
        let mut out = Vec::new();
        for file in files {
            for (at, line) in lines.iter().enumerate() {
                // Of a program that isn't known, once is enough to say so.
                if at > 0 && file.contains(OPEN) && word(line.as_bytes()).is_none() {
                    continue;
                }
                self.budget.spend(line.len());
                let words = [vec![name(&file)], split(line)].concat();
                out.push(Start::Words(words, is_all));
            }
        }
        out
    }

    /// The words that are in a list, each with all that it can be. Gives whether
    /// these are all.
    fn words(&mut self, list: &'a Text, words: &mut Vec<Vec<String>>, depth: usize) -> bool {
        if depth > MAX_DEPTH || words.len() > MAX_WORDS || self.budget.spend(16).is_none() {
            return false;
        }
        if let Text::In(place) = list {
            let notes = self.notes;
            if let Some(values) = notes.places.get(place) {
                if self.budget.spend(values.len()).is_none() {
                    return false;
                }
                let mut known = values.iter().filter(|value| value.is_told());
                if let Some(list) = known.next() {
                    if known.all(|other| list.is(other)) {
                        let is_open = values.iter().any(|value| matches!(value, Text::Open));
                        return self.words(list, words, depth + 1) && !is_open;
                    }
                }
            }
        }
        if let Text::Made(made) = list {
            if let (How::Any, [known, Text::Open]) = (made.how, made.parts.as_slice()) {
                self.words(known, words, depth + 1);
                return false;
            }
            if let How::Prefix(length) = made.how {
                let mut retained = Vec::new();
                if !self.words(&made.parts[0], &mut retained, depth + 1) {
                    words.push(vec![OPEN.to_string()]);
                    return false;
                }
                let limit = MAX_WORDS - words.len();
                retained.resize_with(length.min(limit), || vec![String::new()]);
                words.extend(retained);
                return length <= limit;
            }
        }
        let found = self.objects(list);
        // One after the other, if it can be several.
        let mut is_all = !found.1 && found.0.len() < 2;
        for object in &found.0 {
            is_all &= self.listed(*object, words, depth);
        }
        if found.1 {
            words.push(vec![OPEN.to_string()]);
        }
        is_all
    }

    fn listed(&mut self, object: u32, words: &mut Vec<Vec<String>>, depth: usize) -> bool {
        if !self.busy.insert(Busy::Object(object)) {
            return false;
        }
        let mut is_all = true;
        let mut array: BTreeMap<i32, Vec<String>> = BTreeMap::new();
        for (part, text) in self.told(object) {
            if words.len() + array.len() > MAX_WORDS {
                is_all = false;
                break;
            }
            match part {
                Part::At(index) => {
                    let texts = self.texts(text, depth + 1);
                    more(array.entry(index).or_default(), texts);
                }
                Part::Add => match text {
                    // `foreach (var word in words) info.ArgumentList.Add(word);`
                    Text::Made(made) if made.how == How::Each => {
                        is_all &= self.words(&made.parts[0], words, depth + 1);
                    }
                    Text::In(place) if self.each(*place).is_some() => {
                        let list = self.each(*place).unwrap_or(text);
                        is_all &= self.words(list, words, depth + 1);
                    }
                    _ => {
                        let texts = self.texts(text, depth + 1);
                        words.push(texts);
                    }
                },
                Part::AddAll => is_all &= self.words(text, words, depth + 1),
                Part::Changed => is_all = false,
                _ => {}
            }
        }
        is_all &= (0..).zip(array.keys()).all(|(index, at)| index == *at);
        words.extend(array.into_values());
        self.busy.remove(&Busy::Object(object));
        is_all
    }

    /// The list whose texts a variable goes through.
    fn each(&self, place: u32) -> Option<&'a Text> {
        match &self.notes.places.get(&place)?[..] {
            [Text::Made(made)] if made.how == How::Each => made.parts.first(),
            _ => None,
        }
    }

    /// Everything that a text can be, with a mark for what isn't known.
    fn texts(&mut self, text: &'a Text, depth: usize) -> Vec<String> {
        let open = || vec![OPEN.to_string()];
        if depth > MAX_DEPTH || self.budget.spend(16).is_none() {
            return open();
        }
        match text {
            Text::Nothing => Vec::new(),
            Text::Open => open(),
            Text::Whole(text) => {
                self.budget.spend(text.len());
                vec![text.to_string()]
            }
            Text::In(place) => {
                if let Some(known) = self.texts.get(place) {
                    self.budget.spend(known.iter().map(String::len).sum());
                    return known.clone();
                }
                let Some(texts) = self.notes.places.get(place) else {
                    return open();
                };
                if !self.busy.insert(Busy::Place(*place)) {
                    return open();
                }
                let mut out = Vec::new();
                // `line += " -md5"`, whether or not that is under a condition.
                let mut later = Vec::new();
                for text in texts {
                    match text {
                        Text::Made(made)
                            if made.how == How::Joined
                                && matches!(made.parts[..], [Text::In(first), ..] if first == *place) =>
                        {
                            later.push(&made.parts[1..]);
                        }
                        _ => more(&mut out, self.texts(text, depth + 1)),
                    }
                }
                if out.is_empty() {
                    out.push(String::new());
                }
                for piece in later.into_iter().flatten() {
                    out = self.behind(out, piece, depth);
                }
                self.busy.remove(&Busy::Place(*place));
                self.texts.insert(*place, out.clone());
                out
            }
            Text::Object(object) => {
                let told = self.told(*object);
                let is_text = told.iter().all(|(part, _)| *part != Part::Changed);
                if !is_text || !self.is_text(*object) || !self.busy.insert(Busy::Object(*object)) {
                    return open();
                }
                let mut out = vec![String::new()];
                for (part, piece) in told {
                    if part == Part::Append {
                        out = self.behind(out, piece, depth);
                    }
                }
                self.busy.remove(&Busy::Object(*object));
                out
            }
            Text::Made(made) => match made.how {
                How::Prefix(_) => open(),
                How::Joined => {
                    let mut out = vec![String::new()];
                    for piece in &made.parts {
                        out = self.behind(out, piece, depth);
                    }
                    out
                }
                How::Any => {
                    let mut out = Vec::new();
                    for text in &made.parts {
                        more(&mut out, self.texts(text, depth + 1));
                    }
                    out
                }
                How::Each => self.list_texts(&made.parts[0], None, depth + 1),
                How::Row => self.list_texts(&made.parts[1], Some(&made.parts[0]), depth + 1),
            },
        }
    }

    fn list_choices(
        &self,
        list: &'a Text,
        sizes: &mut Vec<usize>,
        known: &mut Vec<(&'a Text, Vec<usize>)>,
        depth: usize,
    ) -> bool {
        if depth > MAX_DEPTH || self.budget.spend(8).is_none() {
            return false;
        }
        let alternatives = match list {
            Text::Nothing => return true,
            Text::In(place) => match self.notes.places.get(place) {
                Some(alternatives) => alternatives,
                None => return false,
            },
            Text::Made(made) if made.how == How::Any => &made.parts,
            Text::Made(made) if let How::Prefix(length) = made.how => {
                sizes.push(length);
                let is_all = self.list_choices(&made.parts[0], sizes, known, depth + 1);
                sizes.pop();
                return is_all;
            }
            Text::Object(_) | Text::Made(_) => {
                if known
                    .iter()
                    .any(|(other, other_sizes)| list.is(other) && sizes == other_sizes)
                {
                    return true;
                }
                if known.len() == MAX_COMMANDS {
                    return false;
                }
                known.push((list, sizes.clone()));
                return true;
            }
            _ => return false,
        };
        let mut is_all = true;
        for alternative in alternatives {
            if self.budget.is_spent() {
                return false;
            }
            is_all &= self.list_choices(alternative, sizes, known, depth + 1);
        }
        is_all
    }

    fn list_texts(
        &mut self,
        list: &'a Text,
        separator: Option<&'a Text>,
        depth: usize,
    ) -> Vec<String> {
        let mut lists = Vec::new();
        let mut is_all = self.list_choices(list, &mut Vec::new(), &mut lists, depth);
        let mut out = Vec::new();
        'lists: for (list, sizes) in lists {
            let mut words = Vec::new();
            let complete = self.words(list, &mut words, depth);
            is_all &= complete;
            if !sizes.is_empty() {
                if !complete {
                    continue;
                }
                for &size in sizes.iter().rev() {
                    let kept = size.min(MAX_WORDS);
                    if self
                        .budget
                        .spend(kept.saturating_sub(words.len()))
                        .is_none()
                    {
                        is_all = false;
                        break 'lists;
                    }
                    words.resize_with(kept, || vec![String::new()]);
                }
                is_all &= sizes[0] <= MAX_WORDS;
            }
            if let Some(separator) = separator {
                let mut row = vec![String::new()];
                for (index, word) in words.into_iter().enumerate() {
                    if index > 0 {
                        row = self.behind(row, separator, depth);
                    }
                    row = self.each_behind(row, word);
                }
                more(&mut out, row);
            } else {
                for word in words {
                    more(&mut out, word);
                }
            }
        }
        if !is_all || separator.is_none() && out.is_empty() {
            more(&mut out, vec![OPEN.to_string()]);
        } else if out.is_empty() {
            out.push(String::new());
        }
        out
    }

    fn behind(&mut self, starts: Vec<String>, piece: &'a Text, depth: usize) -> Vec<String> {
        let pieces = self.texts(piece, depth + 1);
        self.each_behind(starts, pieces)
    }

    fn each_behind(&mut self, starts: Vec<String>, mut pieces: Vec<String>) -> Vec<String> {
        if pieces.is_empty() {
            return starts;
        }
        if starts.len() * pieces.len() > MAX_COMMANDS {
            pieces = vec![OPEN.to_string()];
        }
        let mut out = Vec::with_capacity(starts.len() * pieces.len());
        for start in &starts {
            for piece in &pieces {
                let length = start.len() + piece.len();
                if length > MAX_LENGTH || self.budget.spend(length).is_none() {
                    return vec![OPEN.to_string()];
                }
                out.push(format!("{start}{piece}"));
            }
        }
        out
    }
}

/// Adds those that aren't there yet, up to as many as are told.
fn more(all: &mut Vec<String>, texts: Vec<String>) {
    for text in texts {
        if all.contains(&text) {
            continue;
        }
        if all.len() >= MAX_COMMANDS {
            let open = OPEN.to_string();
            if !all.contains(&open) {
                all.push(open);
            }
            return;
        }
        all.push(text);
    }
}

#[cfg(test)]
mod tests {
    use super::{name, split};

    #[test]
    fn a_line_is_split_as_windows_does_it() {
        for (line, words) in [
            ("dgst -md5  a", &["dgst", "-md5", "a"][..]),
            (r#"-in "a b" -out """#, &["-in", "a b", "-out", ""]),
            (
                r#"-c "echo \"a b\"" C:\a"#,
                &["-c", r#"echo "a b""#, r"C:\a"],
            ),
            (" ", &[]),
        ] {
            assert_eq!(split(line), words, "{line}");
        }
    }

    #[test]
    fn a_program_is_known_by_its_name() {
        for file in [
            "openssl",
            "/usr/bin/openssl",
            r"C:\Program Files\OpenSSL\bin\openssl.exe",
            "\"openssl.EXE\"",
        ] {
            assert_eq!(name(file), "openssl");
        }
    }
}
