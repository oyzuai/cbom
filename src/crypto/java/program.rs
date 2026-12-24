//! Where the names of algorithms go in a whole program. A name can be written in
//! one class, kept in a field of another and used in a third, so what each text
//! can be is followed through parameters, fields and what methods give back.
//!
//! It is about texts only, and never says less than there is: what can't be
//! followed is open, and so is whatever it reaches.

use std::collections::{BTreeSet, HashMap, HashSet};

/// A text by its number. Most names turn up many times.
pub(super) type Name = u32;

/// Something a text can be in.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub(super) struct Place {
    pub class: Name,
    pub name: Name,
    pub kind: Name,
    pub part: Part,
}

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub(super) enum Part {
    Field,
    /// Counted from zero, with the object itself as the first if there is one.
    Parameter(u16),
    Returned,
}

/// A text, and the number of where it is written.
pub(super) type Written = (Name, u32);

/// More than this can't be told from anything.
const MAX_TEXTS: usize = 256;
/// What is kept of one program, in bytes.
const MAX_KEPT: usize = 512 << 20;
/// How much is done to put it all together.
const MAX_WORK: usize = 500_000_000;

#[derive(Default)]
struct Class {
    above: Vec<Name>,
    /// Its fields and methods by name and type, and whether a class below can
    /// have its own.
    declares: HashMap<(Name, Name), bool>,
}

#[derive(Default)]
pub(super) struct Program {
    numbers: HashMap<Box<str>, Name>,
    names: Vec<Box<str>>,
    classes: HashMap<Name, Class>,
    flows: HashSet<(Place, Place)>,
    written: HashSet<(Place, Written)>,
    /// What gets something that can't be told.
    open: HashSet<Place>,
    /// Interfaces and their methods for which code is made when it runs.
    made_later: HashSet<(Name, Name)>,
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

    pub(super) fn name(&self, number: Name) -> &str {
        &self.names[number as usize]
    }

    pub(super) fn is_full(&self) -> bool {
        self.kept > MAX_KEPT
    }

    pub(super) fn class(&mut self, name: Name, above: Vec<Name>) {
        self.kept += 64 + 4 * above.len();
        self.classes.entry(name).or_default().above.extend(above);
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

    /// Follow everything to where it can get, once all classes are known.
    pub(super) fn follow(&self) -> Followed<'_> {
        let mut followed = Followed {
            program: self,
            work: MAX_WORK,
            same: HashMap::new(),
            nodes: HashMap::new(),
            texts: Vec::new(),
        };
        if self.is_full() || followed.run().is_none() {
            // Nothing is known then, which is what an empty answer says.
            followed.nodes.clear();
        }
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
}

impl Followed<'_> {
    fn spend(&mut self, work: usize) -> Option<()> {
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
                line.extend(class.above.iter().filter(|above| seen.insert(**above)));
            }
            at += 1;
        }
        self.spend(line.len())?;
        Some(line)
    }

    fn first(&self, mut member: (Name, Name, Name)) -> (Name, Name, Name) {
        while let Some(next) = self.same.get(&member).filter(|next| **next != member) {
            member = *next;
        }
        member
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
        Some(on.map(|class| {
            let (class, name, kind) = self.first((class, name, kind));
            Place {
                class,
                name,
                kind,
                ..place
            }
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
        // A call to a method can end in any class below that has its own.
        for class in program.classes.keys() {
            let mut found: HashMap<(Name, Name), Name> = HashMap::new();
            for above in self.line(*class)? {
                let Some(declares) = program.classes.get(&above).map(|above| &above.declares)
                else {
                    continue;
                };
                self.spend(declares.len())?;
                for ((name, kind), _) in declares.iter().filter(|(_, is_open)| **is_open) {
                    let first = *found.entry((*name, *kind)).or_insert(above);
                    let (one, other) = (
                        self.first((first, *name, *kind)),
                        self.first((above, *name, *kind)),
                    );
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
        for (class, name) in &program.made_later {
            for above in self.line(*class)? {
                let Some(class) = program.classes.get(&above) else {
                    continue;
                };
                self.spend(class.declares.len())?;
                for (_, kind) in class.declares.keys().filter(|(own, _)| own == name) {
                    let place = Place {
                        class: above,
                        name: *name,
                        kind: *kind,
                        part: Part::Returned,
                    };
                    if let Some(place) = self.declared(place)? {
                        let node = self.node(place);
                        self.texts[node].open = true;
                    }
                }
            }
        }
        leads.resize(self.texts.len(), Vec::new());
        // What nothing is known to get into is filled from outside.
        let mut is_filled = vec![false; self.texts.len()];
        for to in leads.iter().flatten() {
            is_filled[*to] = true;
        }
        for (texts, is_filled) in self.texts.iter_mut().zip(is_filled) {
            texts.open |= !is_filled && texts.written.is_empty();
            cap(texts);
        }
        let mut waiting: BTreeSet<usize> = (0..self.texts.len()).collect();
        while let Some(from) = waiting.pop_first() {
            let texts = self.texts[from].clone();
            for to in &leads[from] {
                self.spend(texts.written.len())?;
                let known = &mut self.texts[*to];
                let before = (known.written.len(), known.open);
                known.open |= texts.open;
                known.written.extend(&texts.written);
                cap(known);
                if before != (known.written.len(), known.open) {
                    waiting.insert(*to);
                }
            }
        }
        Some(())
    }

    /// What can be in this place.
    pub(super) fn texts(&mut self, place: Place) -> Texts {
        let declared = self.declared(place).flatten();
        let node = declared.and_then(|place| self.nodes.get(&place));
        let known = node.map(|node| self.texts[*node].clone());
        known
            .filter(|texts| texts.open || !texts.written.is_empty())
            .unwrap_or(Texts {
                written: BTreeSet::new(),
                open: true,
            })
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
