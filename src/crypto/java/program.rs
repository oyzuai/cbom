//! Where the names of algorithms go in a whole program. A name can be written in
//! one class, kept in a field of another and used in a third, so what each text
//! can be is followed through parameters, fields and what methods give back.
//!
//! It is about texts only, and never says less than there is: what can't be
//! followed is open, and so is whatever it reaches.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// A text by its number. Most names turn up many times.
pub(super) type Name = u32;

/// Something a text can be in.
#[derive(
    Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug, serde::Serialize, serde::Deserialize,
)]
pub(super) struct Place {
    pub class: Name,
    pub name: Name,
    pub kind: Name,
    pub part: Part,
}

#[derive(
    Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug, serde::Serialize, serde::Deserialize,
)]
pub(super) enum Part {
    Field,
    /// Counted from zero, with the object itself as the first if there is one.
    Parameter(u16),
    Returned,
    /// What others put into the array that is there. Whoever gave it away has the
    /// same array, and gets this but not what else the place can be.
    PutInField,
    PutInParameter(u16),
    PutInReturned,
}

impl Part {
    pub(super) fn put(self) -> Self {
        match self {
            Self::Field | Self::PutInField => Self::PutInField,
            Self::Parameter(index) | Self::PutInParameter(index) => Self::PutInParameter(index),
            Self::Returned | Self::PutInReturned => Self::PutInReturned,
        }
    }

    fn is_put(self) -> bool {
        self == self.put()
    }
}

impl Place {
    /// What is put into the array here.
    pub(super) fn put(self) -> Self {
        Self {
            part: self.part.put(),
            ..self
        }
    }

    pub(super) fn remap(self, names: &[Name]) -> Self {
        let Self {
            class,
            name,
            kind,
            part,
        } = self;
        Self {
            class: names[class as usize],
            name: names[name as usize],
            kind: names[kind as usize],
            part,
        }
    }
}

/// A text, and the number of where it is written.
pub(super) type Written = (Name, u32);

/// A text that is put together when the program runs: `cipher + "/" + mode`.
#[derive(serde::Serialize, serde::Deserialize)]
struct Join {
    to: Place,
    pieces: Vec<Piece>,
    /// What its parts say by themselves, for when the whole can't be told.
    otherwise: Vec<Written>,
}

#[derive(serde::Serialize, serde::Deserialize)]
pub(super) enum Piece {
    Text(Box<str>),
    /// Any of these texts, or what is in any of these places.
    Any(Vec<Written>, Vec<Place>),
}

/// More than this can't be told from anything.
const MAX_TEXTS: usize = 256;
/// What is kept of one program, in bytes.
const MAX_KEPT: usize = 512 << 20;
/// How much is done to put it all together.
const MAX_WORK: usize = 200_000_000;
/// The longest text that is put together. Names of algorithms are shorter.
pub(super) const MAX_LENGTH: usize = 128;
/// Real programs put a few hundred together.
const MAX_MADE: usize = 100_000;
/// How often texts are put together out of others that were.
const MAX_ROUNDS: usize = 16;

/// What a class can be without anyone calling its methods with a text.
const WITHOUT_TEXTS: &[&str] = &[
    "java/io/Closeable",
    "java/io/Serializable",
    "java/lang/AutoCloseable",
    "java/lang/Cloneable",
    "java/lang/Enum",
    "java/lang/Exception",
    "java/lang/Iterable",
    "java/lang/Object",
    "java/lang/Record",
    "java/lang/Runnable",
    "java/lang/RuntimeException",
    "java/lang/Thread",
    "java/lang/Throwable",
    "java/util/Iterator",
    "java/util/concurrent/Callable",
];

#[derive(Default, serde::Serialize, serde::Deserialize)]
struct Class {
    above: Vec<Name>,
    /// Its fields and methods by name and type, and whether a class below can
    /// have its own.
    #[serde(with = "crate::wire::pairs")]
    declares: BTreeMap<(Name, Name), bool>,
}

#[derive(Default, serde::Serialize, serde::Deserialize)]
pub(super) struct Program {
    #[serde(with = "crate::wire::pairs")]
    numbers: HashMap<Box<str>, Name>,
    names: Vec<Box<str>>,
    // These are gone through, in the same order each time.
    classes: BTreeMap<Name, Class>,
    flows: BTreeSet<(Place, Place)>,
    written: BTreeSet<(Place, Written)>,
    /// What gets something that can't be told.
    open: BTreeSet<Place>,
    /// Interfaces and their methods for which code is made when it runs.
    made_later: BTreeSet<(Name, Name)>,
    #[serde(with = "crate::wire::pairs")]
    joins: BTreeMap<Place, Join>,
    kept: usize,
}

/// What something can be.
#[derive(Clone, Default, Debug)]
pub(super) struct Texts {
    pub written: BTreeSet<Written>,
    /// It can also be something that isn't known.
    pub open: bool,
}

impl Program {
    pub(super) fn absorb(&mut self, other: Self, origins: u32) -> Option<Vec<Name>> {
        let Self {
            numbers: _,
            names,
            classes,
            flows,
            written,
            open,
            made_later,
            joins,
            kept,
        } = other;
        if self.kept.checked_add(kept)? > MAX_KEPT {
            return None;
        }
        // Intern in the order the classes originally introduced their names.
        let remapped: Vec<_> = names.iter().map(|name| self.number(name)).collect();
        let name = |old: Name| remapped[old as usize];
        let place = |old: Place| old.remap(&remapped);
        let text = |(old, at): Written| (name(old), at + origins);
        for (old, Class { above, declares }) in classes {
            let class = self.classes.entry(name(old)).or_default();
            class.above.extend(above.into_iter().map(name));
            for ((method, kind), is_open) in declares {
                *class
                    .declares
                    .entry((name(method), name(kind)))
                    .or_default() |= is_open;
            }
        }
        self.flows
            .extend(flows.into_iter().map(|(from, to)| (place(from), place(to))));
        self.written.extend(
            written
                .into_iter()
                .map(|(to, value)| (place(to), text(value))),
        );
        self.open.extend(open.into_iter().map(place));
        self.made_later.extend(
            made_later
                .into_iter()
                .map(|(class, method)| (name(class), name(method))),
        );
        for (
            _,
            Join {
                to,
                mut pieces,
                otherwise,
            },
        ) in joins
        {
            for piece in &mut pieces {
                if let Piece::Any(texts, places) = piece {
                    texts.iter_mut().for_each(|one| *one = text(*one));
                    places.iter_mut().for_each(|one| *one = place(*one));
                }
            }
            let to = place(to);
            let otherwise = otherwise.into_iter().map(text).collect();
            self.joins.insert(
                to,
                Join {
                    to,
                    pieces,
                    otherwise,
                },
            );
        }
        self.kept += kept - names.iter().map(|name| 2 * name.len() + 64).sum::<usize>();
        Some(remapped)
    }

    pub(super) fn number(&mut self, name: &str) -> Name {
        if let Some(number) = self.numbers.get(name) {
            return *number;
        }
        let number = Name::try_from(self.names.len()).expect("fewer names than fit in memory");
        // Once here and once as the key, with what a table takes for each.
        self.kept += 2 * name.len() + 64;
        self.names.push(name.into());
        self.numbers.insert(name.into(), number);
        number
    }

    /// The number of a name that is known, without making it one.
    pub(super) fn find(&self, name: &str) -> Option<Name> {
        self.numbers.get(name).copied()
    }

    pub(super) fn name(&self, number: Name) -> &str {
        &self.names[number as usize]
    }

    pub(super) fn is_full(&self) -> bool {
        self.kept > MAX_KEPT
    }

    pub(super) fn class(&mut self, name: Name, mut above: Vec<Name>) {
        // A class can say the same one many times.
        let mut seen = HashSet::new();
        above.retain(|above| seen.insert(*above));
        self.kept += 64 + 4 * above.len();
        self.classes.entry(name).or_default().above.extend(above);
    }

    /// Whether a class has a method from one above it that `is` tells, and not
    /// from one before that.
    pub(super) fn inherits(&self, class: Name, method: &str, is: impl Fn(&str) -> bool) -> bool {
        const MAX_LINE: usize = 100;
        let mut class = class;
        for _ in 0..MAX_LINE {
            if is(self.name(class)) {
                return true;
            }
            let Some(about) = self.classes.get(&class) else {
                return false;
            };
            let method = self.find(method).unwrap_or(Name::MAX);
            let mut own = about.declares.range((method, 0)..=(method, Name::MAX));
            // The class that it extends comes first.
            let above = about.above.first().filter(|_| own.next().is_none());
            let Some(above) = above else { return false };
            class = *above;
        }
        false
    }

    pub(super) fn declare(&mut self, class: Name, name: Name, kind: Name, is_open: bool) {
        self.kept += 24;
        let declares = &mut self.classes.entry(class).or_default().declares;
        *declares.entry((name, kind)).or_default() |= is_open;
    }

    pub(super) fn flows(&mut self, from: Place, to: Place) {
        self.kept += 2 * usize::from(self.flows.insert((from, to))) * size_of::<Place>();
    }

    pub(super) fn writes(&mut self, text: Written, to: Place) {
        self.kept += 2 * usize::from(self.written.insert((to, text))) * size_of::<Place>();
    }

    pub(super) fn opens(&mut self, to: Place) {
        self.kept += 2 * usize::from(self.open.insert(to)) * size_of::<Place>();
    }

    pub(super) fn made_later(&mut self, class: Name, name: Name) {
        self.kept += 16 * usize::from(self.made_later.insert((class, name)));
    }

    pub(super) fn joins(&mut self, to: Place, pieces: Vec<Piece>, otherwise: Vec<Written>) {
        // It is declared, so that others can lead to it.
        self.declare(to.class, to.name, to.kind, false);
        let sizes = pieces.iter().map(|piece| match piece {
            Piece::Text(text) => text.len(),
            Piece::Any(texts, places) => {
                size_of_val(texts.as_slice()) + size_of_val(places.as_slice())
            }
        });
        self.kept += sizes.sum::<usize>() + pieces.len() * size_of::<Piece>();
        self.kept += size_of::<Join>() + size_of_val(otherwise.as_slice());
        let join = Join {
            to,
            pieces,
            otherwise,
        };
        self.joins.insert(to, join);
    }

    /// Whether Kotlin made the method, to call another one with the values that a
    /// call leaves out. Whoever is not seen to call it would call that other one.
    fn is_made(&self, place: &Place) -> bool {
        const MARKER: &str = "Lkotlin/jvm/internal/DefaultConstructorMarker;)V";
        let name = self.name(place.name);
        matches!(place.part, Part::Parameter(_))
            && (name.ends_with("$default")
                || name == "<init>" && self.name(place.kind).ends_with(MARKER))
    }

    /// Follow everything to where it can get, once all classes are known.
    pub(super) fn follow(&self) -> Followed<'_> {
        let mut followed = Followed {
            program: self,
            work: MAX_WORK,
            same: HashMap::new(),
            nodes: HashMap::new(),
            texts: Vec::new(),
            made: Vec::new(),
            made_numbers: HashMap::new(),
            is_known: false,
        };
        followed.is_known = !self.is_full() && followed.run().is_some();
        followed.work = MAX_WORK;
        followed
    }
}

pub(super) struct Followed<'a> {
    program: &'a Program,
    work: usize,
    /// Methods that can stand for each other, each leading to another one of
    /// them until one that leads to itself.
    same: HashMap<(Name, Name, Name), (Name, Name, Name)>,
    nodes: HashMap<Place, usize>,
    texts: Vec<Texts>,
    /// Texts that were put together. Their numbers follow those of the program.
    made: Vec<String>,
    made_numbers: HashMap<String, Name>,
    /// Otherwise everything can be anything.
    is_known: bool,
}

impl Followed<'_> {
    pub(super) fn spend(&mut self, work: usize) -> Option<()> {
        self.work = self.work.checked_sub(work + 1)?;
        Some(())
    }

    /// The class and everything above it, nearest first.
    fn line(&mut self, class: Name) -> Option<Vec<Name>> {
        let mut line = vec![class];
        let mut seen = HashSet::from([class]);
        let mut at = 0;
        while let Some(class) = line.get(at) {
            if let Some(class) = self.program.classes.get(class) {
                self.spend(class.above.len())?;
                line.extend(class.above.iter().filter(|above| seen.insert(**above)));
            }
            at += 1;
        }
        // Each is looked up several times.
        self.spend(line.len() * 8)?;
        Some(line)
    }

    fn first(&mut self, mut member: (Name, Name, Name)) -> Option<(Name, Name, Name)> {
        while let Some(next) = self.same.get(&member).copied() {
            self.spend(1)?;
            // The way gets shorter each time.
            if let Some(after) = self.same.get(&next).copied() {
                self.same.insert(member, after);
            }
            member = next;
        }
        Some(member)
    }

    /// Where a place is declared. `None` if that isn't in the artifact.
    fn declared(&mut self, place: Place) -> Option<Option<Place>> {
        let Place {
            class, name, kind, ..
        } = place;
        let program = self.program;
        let has = |class: &Name| {
            let class = program.classes.get(class);
            class.is_some_and(|class| class.declares.contains_key(&(name, kind)))
        };
        let on = if has(&class) {
            Some(class)
        } else {
            self.line(class)?.into_iter().find(has)
        };
        let Some(class) = on else {
            return Some(None);
        };
        let (class, name, kind) = self.first((class, name, kind))?;
        Some(Some(Place {
            class,
            name,
            kind,
            ..place
        }))
    }

    fn node(&mut self, place: Place) -> usize {
        *self.nodes.entry(place).or_insert_with(|| {
            self.texts.push(Texts::default());
            self.texts.len() - 1
        })
    }

    fn run(&mut self) -> Option<()> {
        let program = self.program;
        let mut from_outside = BTreeSet::new();
        // A call to a method can end in any class below that has its own.
        for class in program.classes.keys() {
            let mut found: HashMap<(Name, Name), Name> = HashMap::new();
            let line = self.line(*class)?;
            // Whoever knows the class as something that isn't in the artifact can
            // call its methods with anything.
            let is_outside = line.iter().any(|above| {
                !program.classes.contains_key(above)
                    && !WITHOUT_TEXTS.contains(&program.name(*above))
            });
            for above in line {
                let Some(declares) = program.classes.get(&above).map(|above| &above.declares)
                else {
                    continue;
                };
                self.spend(declares.len())?;
                for ((name, kind), _) in declares.iter().filter(|(_, is_open)| **is_open) {
                    if is_outside {
                        from_outside.insert((above, *name, *kind));
                    }
                    let first = *found.entry((*name, *kind)).or_insert(above);
                    let one = self.first((first, *name, *kind))?;
                    let other = self.first((above, *name, *kind))?;
                    if one != other {
                        self.same.insert(one.max(other), one.min(other));
                    }
                }
            }
        }
        let mut leads: Vec<Vec<usize>> = Vec::new();
        for (from, to) in &program.flows {
            let Some(to) = self.declared(*to)? else {
                continue;
            };
            let to = self.node(to);
            match self.declared(*from)? {
                Some(from) => {
                    let from = self.node(from);
                    leads.resize(self.texts.len(), Vec::new());
                    leads[from].push(to);
                }
                None => self.texts[to].open = true,
            }
        }
        for (to, text) in &program.written {
            if let Some(to) = self.declared(*to)? {
                let to = self.node(to);
                self.texts[to].written.insert(*text);
            }
        }
        for to in &program.open {
            if let Some(to) = self.declared(*to)? {
                let to = self.node(to);
                self.texts[to].open = true;
            }
        }
        for (class, name, kind) in from_outside {
            let text = program.name(kind);
            self.spend(text.len())?;
            for (index, _) in super::texts_of(text) {
                // The first is the object itself.
                let part = Part::Parameter(index + 1);
                self.is_open(class, name, kind, part)?;
            }
        }
        for (class, name) in &program.made_later {
            for above in self.line(*class)? {
                let Some(class) = program.classes.get(&above) else {
                    continue;
                };
                self.spend(class.declares.len())?;
                for (_, kind) in class.declares.keys().filter(|(own, _)| own == name) {
                    self.is_open(above, *name, *kind, Part::Returned)?;
                    let text = program.name(*kind);
                    self.spend(text.len())?;
                    for (index, _) in super::texts_of(text) {
                        let part = Part::PutInParameter(index + 1);
                        self.is_open(above, *name, *kind, part)?;
                    }
                }
            }
        }
        let mut joins = Vec::new();
        for join in program.joins.values() {
            let Some(to) = self.declared(join.to)? else {
                continue;
            };
            let to = self.node(to);
            let mut pieces = Vec::new();
            for piece in &join.pieces {
                let mut nodes = Vec::new();
                let mut is_open = false;
                if let Piece::Any(_, places) = piece {
                    for place in places {
                        match self.declared(*place)? {
                            Some(place) => nodes.push(self.node(place)),
                            None => is_open = true,
                        }
                    }
                }
                pieces.push((nodes, is_open));
            }
            joins.push((to, join, pieces));
        }
        leads.resize(self.texts.len(), Vec::new());
        // What nothing is known to get into is filled from outside. An array that
        // nobody is known to put something into stays as it is.
        let mut is_filled = vec![false; self.texts.len()];
        for (place, node) in &self.nodes {
            is_filled[*node] = place.part.is_put() || program.is_made(place);
        }
        for to in leads.iter().flatten() {
            is_filled[*to] = true;
        }
        for (to, ..) in &joins {
            is_filled[*to] = true;
        }
        for (texts, is_filled) in self.texts.iter_mut().zip(is_filled) {
            texts.open |= !is_filled && texts.written.is_empty();
            cap(texts);
        }
        let mut waiting: BTreeSet<usize> = (0..self.texts.len()).collect();
        for round in 0..=MAX_ROUNDS {
            self.spread(&leads, &mut waiting)?;
            for (to, join, pieces) in &joins {
                let mut whole = self.put_together(join, pieces)?;
                // It goes on and on, as in a loop.
                whole.open |= round == MAX_ROUNDS;
                if self.adds(*to, &whole)? {
                    waiting.insert(*to);
                }
            }
            if waiting.is_empty() {
                break;
            }
        }
        self.spread(&leads, &mut waiting)
    }

    /// Bring what is in these places to all that they lead to.
    fn spread(&mut self, leads: &[Vec<usize>], waiting: &mut BTreeSet<usize>) -> Option<()> {
        while let Some(from) = waiting.pop_first() {
            let texts = self.texts[from].clone();
            for to in &leads[from] {
                if self.adds(*to, &texts)? {
                    waiting.insert(*to);
                }
            }
        }
        Some(())
    }

    /// Whether there is more in the place now.
    fn adds(&mut self, to: usize, texts: &Texts) -> Option<bool> {
        self.spend(texts.written.len())?;
        let known = &mut self.texts[to];
        let before = (known.written.len(), known.open);
        known.open |= texts.open;
        known.written.extend(&texts.written);
        cap(known);
        Some(before != (known.written.len(), known.open))
    }

    /// Every whole text that the pieces make. Where several of them can be more
    /// than one thing, those that are written in the same place belong together,
    /// as in `new Factory("AES", "CTR")`.
    fn put_together(&mut self, join: &Join, places: &[(Vec<usize>, bool)]) -> Option<Texts> {
        let mut whole = Texts::default();
        let mut options: Vec<BTreeSet<Written>> = Vec::new();
        for (piece, (nodes, is_open)) in join.pieces.iter().zip(places) {
            let mut any = BTreeSet::new();
            whole.open |= is_open;
            if let Piece::Any(texts, _) = piece {
                any.extend(texts);
                for node in nodes {
                    let texts = &self.texts[*node];
                    whole.open |= texts.open;
                    any.extend(&texts.written);
                }
                if any.is_empty() && !whole.open {
                    // Nothing has come here yet.
                    return Some(Texts::default());
                }
            }
            self.spend(any.len())?;
            options.push(any);
        }
        let is_one = |any: &BTreeSet<Written>| {
            let mut names = any.iter().map(|(name, _)| name);
            let first = names.next();
            names.all(|name| Some(name) == first)
        };
        let many: Vec<_> = (0..options.len())
            .filter(|index| !is_one(&options[*index]))
            .collect();
        let choices: Vec<Vec<Written>> = match many[..] {
            _ if whole.open => Vec::new(),
            [] => vec![Vec::new()],
            [one] => options[one].iter().map(|written| vec![*written]).collect(),
            _ => {
                let mut by_origin: BTreeMap<u32, Vec<Written>> = BTreeMap::new();
                for index in &many {
                    for written in &options[*index] {
                        by_origin.entry(written.1).or_default().push(*written);
                    }
                }
                // Each place has to have written one of each, in this order.
                let all = by_origin.into_values().filter(|together| {
                    let is_whole = together.len() == many.len()
                        && many
                            .iter()
                            .zip(together)
                            .all(|(index, written)| options[*index].contains(written));
                    whole.open |= !is_whole;
                    is_whole
                });
                all.collect()
            }
        };
        for choice in choices {
            let mut text = String::new();
            let mut chosen = choice.iter();
            let mut origin = choice.first().map(|(_, origin)| *origin);
            for (index, piece) in join.pieces.iter().enumerate() {
                match piece {
                    Piece::Text(part) => text.push_str(part),
                    Piece::Any(..) => {
                        let written = match many.contains(&index) {
                            true => chosen.next(),
                            false => options[index].first(),
                        };
                        let (name, from) = *written?;
                        text.push_str(self.name(name));
                        origin = origin.or(Some(from));
                    }
                }
                if text.len() > MAX_LENGTH {
                    break;
                }
            }
            self.spend(text.len())?;
            match origin {
                Some(origin) if text.len() <= MAX_LENGTH && self.made.len() < MAX_MADE => {
                    let name = self.number(text);
                    whole.written.insert((name, origin));
                }
                _ => whole.open = true,
            }
        }
        if whole.open {
            whole.written.extend(&join.otherwise);
        }
        Some(whole)
    }

    fn number(&mut self, text: String) -> Name {
        if let Some(number) = self.program.numbers.get(&*text) {
            return *number;
        }
        if let Some(number) = self.made_numbers.get(&text) {
            return *number;
        }
        let number = self.program.names.len() + self.made.len();
        let number = Name::try_from(number).expect("fewer names than fit in memory");
        self.made.push(text.clone());
        self.made_numbers.insert(text, number);
        number
    }

    /// The text of a number, also of one that was put together.
    pub(super) fn name(&self, number: Name) -> &str {
        match (number as usize).checked_sub(self.program.names.len()) {
            Some(made) => &self.made[made],
            None => self.program.name(number),
        }
    }

    fn is_open(&mut self, class: Name, name: Name, kind: Name, part: Part) -> Option<()> {
        let place = Place {
            class,
            name,
            kind,
            part,
        };
        if let Some(place) = self.declared(place)? {
            let node = self.node(place);
            self.texts[node].open = true;
        }
        Some(())
    }

    /// What can be in this place.
    pub(super) fn texts(&mut self, place: Place) -> Texts {
        let open = Texts {
            written: BTreeSet::new(),
            open: true,
        };
        if !self.is_known {
            return open;
        }
        let Some(place) = self.declared(place).flatten() else {
            return open;
        };
        match self.nodes.get(&place) {
            Some(node) => {
                let texts = &self.texts[*node];
                if texts.open || !texts.written.is_empty() || place.part.is_put() {
                    texts.clone()
                } else {
                    open
                }
            }
            None if place.part.is_put() => Texts::default(),
            None => open,
        }
    }
}

/// The first ones stay, whatever the order they came in.
fn cap(texts: &mut Texts) {
    while texts.written.len() > MAX_TEXTS {
        texts.written.pop_last();
        texts.open = true;
    }
}

#[cfg(test)]
mod tests {
    use super::{Part, Place, Program};

    fn place(program: &mut Program, class: &str, name: &str, part: Part) -> Place {
        Place {
            class: program.number(class),
            name: program.number(name),
            kind: program.number("()"),
            part,
        }
    }

    fn declare(program: &mut Program, class: &str, above: &[&str], methods: &[&str]) {
        let above = above.iter().map(|above| program.number(above)).collect();
        let (class, kind) = (program.number(class), program.number("()"));
        program.class(class, above);
        for method in methods {
            let method = program.number(method);
            program.declare(class, method, kind, true);
        }
    }

    fn at(program: &Program, place: Place) -> (Vec<String>, bool) {
        let texts = program.follow().texts(place);
        let names = texts.written.iter().map(|(text, _)| program.name(*text));
        (names.map(str::to_owned).collect(), texts.open)
    }

    #[test]
    fn a_text_gets_to_whatever_can_be_called() {
        let mut program = Program::default();
        declare(&mut program, "Interface", &[], &["name"]);
        declare(&mut program, "First", &["Interface"], &["name"]);
        declare(&mut program, "Second", &["First"], &[]);
        declare(&mut program, "Other", &[], &["name"]);
        let text = program.number("SHA-1");
        let first = place(&mut program, "First", "name", Part::Returned);
        program.writes((text, 0), first);
        for class in ["Interface", "First", "Second"] {
            let asked = place(&mut program, class, "name", Part::Returned);
            assert_eq!(at(&program, asked), (vec!["SHA-1".to_owned()], false));
        }
        // Not another class's method of the same name, and nothing from outside.
        for class in ["Other", "java/lang/Object"] {
            let asked = place(&mut program, class, "name", Part::Returned);
            assert_eq!(at(&program, asked), (Vec::new(), true));
        }
    }

    #[test]
    fn what_goes_in_a_circle_ends() {
        let mut program = Program::default();
        declare(&mut program, "A", &[], &["a", "b", "c"]);
        let [a, b, c] = ["a", "b", "c"].map(|name| place(&mut program, "A", name, Part::Returned));
        program.flows(a, b);
        program.flows(b, a);
        assert_eq!(at(&program, a), (Vec::new(), true));
        let text = program.number("MD5");
        program.writes((text, 0), c);
        program.flows(c, a);
        assert_eq!(at(&program, b), (vec!["MD5".to_owned()], false));
        program.opens(b);
        assert_eq!(at(&program, a), (vec!["MD5".to_owned()], true));
    }

    #[test]
    fn code_that_is_made_later_can_give_back_anything() {
        let mut program = Program::default();
        declare(&mut program, "Names", &[], &["name"]);
        let asked = place(&mut program, "Names", "name", Part::Returned);
        let text = program.number("MD5");
        program.writes((text, 0), asked);
        let (class, name) = (program.number("Names"), program.number("name"));
        program.made_later(class, name);
        assert_eq!(at(&program, asked), (vec!["MD5".to_owned()], true));
    }
}
