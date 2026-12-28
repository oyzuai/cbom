//! What can be in each value of a method when it is used. The method's code is
//! followed along every branch until nothing new turns up (JVM specification,
//! chapter 6). A value is known by where it came from: a constant, a parameter,
//! a field, or what another call gave back.

use super::class::{Class, Code, Constant, Reader};
use crate::Budget;
use std::{
    cell::Cell,
    collections::{BTreeMap, BTreeSet},
    rc::Rc,
};

/// Where a value came from.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub(super) enum Source<'a> {
    /// Anything that isn't one of these.
    Unknown,
    /// Java's `null`, which no name comes from.
    Nothing,
    Text(&'a str),
    Number(i32),
    /// `Cipher.class`.
    Class(&'a str),
    /// Counted from zero, and an object's own methods have it as the first.
    Parameter(u16),
    /// Its class, name and type.
    Field(&'a str, &'a str, &'a str),
    /// What the call at this place gave back, or the object made there.
    Made(u32),
}

/// Everything one value can be.
#[derive(Clone, PartialEq, Debug)]
pub(super) enum Value<'a> {
    One(Source<'a>),
    Many(Rc<BTreeSet<Source<'a>>>),
}

/// More than this is as good as anything.
const MAX_SOURCES: usize = 256;
/// How many sources and places for values are kept of one method.
const MAX_KEPT: usize = 4_000_000;
pub(super) const UNKNOWN: Value = Value::One(Source::Unknown);

impl<'a> Value<'a> {
    pub(super) fn sources(&self) -> impl Iterator<Item = Source<'a>> + '_ {
        let (one, many) = match self {
            Self::One(source) => (Some(*source), None),
            Self::Many(sources) => (None, Some(sources)),
        };
        one.into_iter()
            .chain(many.into_iter().flat_map(|many| many.iter().copied()))
    }

    fn count(&self) -> usize {
        match self {
            Self::One(_) => 1,
            Self::Many(sources) => sources.len(),
        }
    }

    /// Whether this one grew. `None` when there is no room for more.
    pub(super) fn merge(&mut self, other: &Self, room: &Room) -> Option<bool> {
        match (&*self, other) {
            (Self::Many(mine), Self::Many(others)) if Rc::ptr_eq(mine, others) => {
                return Some(false);
            }
            (Self::One(mine), Self::One(others)) if mine == others => return Some(false),
            _ => {}
        }
        room.budget.spend(self.count() + other.count())?;
        let mut all: BTreeSet<_> = self.sources().collect();
        let before = all.len();
        all.extend(other.sources());
        if all.len() == before {
            return Some(false);
        }
        if all.len() > MAX_SOURCES {
            if *self == UNKNOWN {
                return Some(false);
            }
            *self = UNKNOWN;
        } else if all.len() == other.count() {
            // They can share it.
            *self = other.clone();
        } else {
            room.take(all.len())?;
            *self = Self::Many(Rc::new(all));
        }
        Some(true)
    }
}

/// What following one method may still take.
pub(super) struct Room<'b> {
    pub budget: &'b Budget,
    left: Cell<usize>,
}

impl<'b> Room<'b> {
    pub(super) fn new(budget: &'b Budget) -> Self {
        Self {
            budget,
            left: Cell::new(MAX_KEPT),
        }
    }

    pub(super) fn take(&self, count: usize) -> Option<()> {
        self.left.set(self.left.get().checked_sub(count)?);
        Some(())
    }
}

#[derive(Clone)]
struct State<'a> {
    stack: Vec<Value<'a>>,
    locals: Vec<Value<'a>>,
}

impl<'a> State<'a> {
    fn push(&mut self, source: Source<'a>) {
        self.stack.push(Value::One(source));
    }

    fn pushes(&mut self, slots: usize) {
        for _ in 0..slots {
            self.push(Source::Unknown);
        }
    }

    fn pops(&mut self, slots: usize) -> Option<()> {
        self.stack.truncate(self.stack.len().checked_sub(slots)?);
        Some(())
    }

    fn store(&mut self, at: usize, value: Value<'a>) -> Option<()> {
        *self.locals.get_mut(at)? = value;
        Some(())
    }

    /// `None` when the two can't be at the same place, else whether it grew.
    fn merge(&mut self, other: &Self, room: &Room) -> Option<bool> {
        if self.stack.len() != other.stack.len() {
            return None;
        }
        let mut grew = false;
        let mine = self.stack.iter_mut().chain(&mut self.locals);
        for (mine, other) in mine.zip(other.stack.iter().chain(&other.locals)) {
            grew |= mine.merge(other, room)?;
        }
        Some(grew)
    }
}

/// A call as the code has it, with everything its arguments can be.
pub(super) struct Call<'a> {
    /// Empty when the call is only bound when it runs.
    pub owner: &'a str,
    pub name: &'a str,
    pub kind: &'a str,
    /// Of the constant that says what is called.
    pub index: u16,
    /// With the object itself as the first, if there is one.
    pub arguments: Vec<Value<'a>>,
}

#[derive(Default)]
pub(super) struct Flow<'a> {
    /// By where they are in the code.
    pub calls: BTreeMap<u32, Call<'a>>,
    /// Call sites that were resolved from a language's runtime dispatch.
    pub dispatched: BTreeSet<u32>,
    /// What is put into fields, by class, name and type.
    pub fields: BTreeMap<(&'a str, &'a str, &'a str), Value<'a>>,
    /// What is put into the array that is made at a place, or that a call gave
    /// back there.
    pub items: BTreeMap<u32, Value<'a>>,
    /// The same by its place in the array, where all of its places are known.
    pub placed: BTreeMap<(u32, i32), Value<'a>>,
    /// Lengths of object arrays made in this method, if every way agrees.
    pub array_lengths: BTreeMap<u32, Option<usize>>,
    /// The constructor call of a Groovy interpolated string, by its allocation.
    pub gstrings: BTreeMap<u32, Option<u32>>,
    /// Arrays where they aren't.
    pub scattered: BTreeSet<u32>,
    /// Those of them that are a `URL` or `URI`, with the texts it is made of.
    /// Whoever else has one can't change it.
    pub addresses: BTreeSet<u32>,
    /// What is put into the array that a parameter or a field has.
    pub puts: BTreeMap<Source<'a>, Value<'a>>,
    /// What is put into an array that can't be told.
    pub lost: Option<Value<'a>>,
    /// Everything that is an item of some array.
    pub inside: Option<Value<'a>>,
    pub returned: Option<Value<'a>>,
    /// The same for a method that gives back a small number, or yes or no.
    pub answer: Option<Value<'a>>,
}

/// What can happen on the ways through a method that don't get past some places.
#[derive(Default)]
pub(super) struct Ways {
    /// It comes to its end.
    pub escapes: bool,
    pub throws: bool,
}

/// Where an instruction leads to.
pub(super) enum Step {
    Ends,
    Throws,
    /// To any of these.
    Goes(Vec<usize>),
}

/// Follow every way from the start. `step` says what is at a place, and where
/// it goes if that fails.
pub(super) fn ways(
    stops: &[u32],
    budget: &Budget,
    mut step: impl FnMut(usize) -> Option<(Step, Vec<usize>)>,
) -> Option<Ways> {
    let mut found = Ways::default();
    let mut waiting = vec![0];
    let mut seen = BTreeSet::from([0]);
    while let Some(at) = waiting.pop() {
        let (step, mut next) = step(at)?;
        match step {
            Step::Ends => found.escapes = true,
            Step::Throws => found.throws = true,
            Step::Goes(to) => {
                let is_stop = u32::try_from(at).is_ok_and(|at| stops.binary_search(&at).is_ok());
                next.extend(to.into_iter().filter(|_| !is_stop));
            }
        }
        budget.spend(1 + next.len())?;
        waiting.extend(next.into_iter().filter(|next| seen.insert(*next)));
    }
    Some(found)
}

/// The same for the code of a class.
pub(super) fn ways_past(stops: &[u32], code: &Code, budget: &Budget) -> Option<Ways> {
    ways(stops, budget, |at| {
        let mut reader = Reader::new(code.bytes);
        reader.at = at;
        let (opcode, mut to) = instruction(&mut reader, at)?;
        budget.spend(1 + code.handlers.len())?;
        let handlers = code.handlers.iter();
        let around = handlers.filter(|handler| (handler.start..handler.end).contains(&at));
        let fails = around.map(|handler| handler.target).collect();
        let step = match opcode {
            0xac..=0xb1 => Step::Ends,
            0xbf => Step::Throws,
            // Subroutines of old Java aren't followed.
            0xa8 | 0xa9 | 0xc9 => return None,
            0xa7 | 0xaa | 0xab | 0xc8 => Step::Goes(to),
            _ => {
                to.push(reader.at);
                Step::Goes(to)
            }
        };
        Some((step, fails))
    })
}

impl<'a> Flow<'a> {
    /// A value is put into an array.
    fn put(&mut self, array: &Value<'a>, value: &Value<'a>, room: &Room) -> Option<()> {
        room.budget.spend(array.count())?;
        for array in array.sources() {
            match array {
                Source::Made(place) => {
                    self.scattered.insert(place);
                    merge(&mut self.items, place, value, room)?;
                }
                Source::Parameter(_) | Source::Field(..) => {
                    merge(&mut self.puts, array, value, room)?;
                }
                Source::Unknown => merge_one(&mut self.lost, value, room)?,
                Source::Nothing | Source::Text(_) | Source::Number(_) | Source::Class(_) => {}
            }
        }
        Some(())
    }

    /// One value is put into an array, and can be an array itself.
    pub(super) fn store(
        &mut self,
        array: &Value<'a>,
        index: &Value<'a>,
        value: &Value<'a>,
        room: &Room,
    ) -> Option<()> {
        merge_one(&mut self.inside, value, room)?;
        if let (Value::One(Source::Made(place)), Value::One(Source::Number(index))) = (array, index)
        {
            room.take(1)?;
            merge(&mut self.placed, (*place, *index), value, room)?;
            return merge(&mut self.items, *place, value, room);
        }
        self.put(array, value, room)
    }

    /// The platform's methods that write into an array they are given.
    fn puts_into(
        &mut self,
        owner: &str,
        name: &str,
        arguments: &[Value<'a>],
        room: &Room,
    ) -> Option<()> {
        match (owner, name, arguments) {
            ("java/lang/System", "arraycopy", [from, _, to, ..]) => self.put(to, from, room),
            ("java/util/Arrays", "fill", [array, .., value])
            | ("java/lang/reflect/Array", "set", [array, .., value]) => {
                self.store(array, &UNKNOWN, value, room)
            }
            ("java/util/Arrays", "setAll" | "parallelSetAll", [array, ..]) => {
                self.put(array, &UNKNOWN, room)
            }
            // `new URL(context, address)` can have the start in either of them.
            (
                "java/net/URL"
                | "java/net/URI"
                | "org/apache/hc/core5/net/URIBuilder"
                | "org/apache/http/client/utils/URIBuilder",
                "<init>",
                [made, all @ ..],
            ) => {
                for source in made.sources() {
                    if let Source::Made(place) = source {
                        self.addresses.insert(place);
                    }
                }
                for value in all.iter().take(if all.len() == 2 { 2 } else { 1 }) {
                    self.put(made, value, room)?;
                }
                Some(())
            }
            (_, "toArray" | "copyInto", [_, array]) if owner.starts_with("java/") => {
                self.put(array, &UNKNOWN, room)
            }
            _ => Some(()),
        }
    }

    /// A call at a place. It is there once, whatever ways lead to it.
    pub(super) fn called(&mut self, place: u32, call: Call<'a>, room: &Room) -> Option<()> {
        self.puts_into(call.owner, call.name, &call.arguments, room)?;
        if let (
            super::dispatch::GSTRING,
            "<init>",
            "([Ljava/lang/Object;[Ljava/lang/String;)V",
            [Value::One(Source::Made(at)), _, _],
        ) = (call.owner, call.name, call.kind, call.arguments.as_slice())
        {
            room.budget.spend(1)?;
            self.gstrings
                .entry(*at)
                .and_modify(|call| {
                    if *call != Some(place) {
                        *call = None;
                    }
                })
                .or_insert(Some(place));
        }
        if call.owner.is_empty() {
            // The code that is made has them, and does with them what it wants.
            let (parameters, _) = types(call.kind)?;
            for (kind, array) in parameters.iter().zip(&call.arguments) {
                if kind.starts_with('[') {
                    self.put(array, &UNKNOWN, room)?;
                }
            }
        }
        match self.calls.get_mut(&place) {
            Some(known) => {
                for (mine, other) in known.arguments.iter_mut().zip(&call.arguments) {
                    mine.merge(other, room)?;
                }
            }
            None => {
                self.calls.insert(place, call);
            }
        }
        Some(())
    }
}

pub(super) fn merge<'a, K: Ord>(
    into: &mut BTreeMap<K, Value<'a>>,
    key: K,
    value: &Value<'a>,
    room: &Room,
) -> Option<()> {
    match into.get_mut(&key) {
        Some(known) => {
            known.merge(value, room)?;
        }
        None => {
            into.insert(key, value.clone());
        }
    }
    Some(())
}

pub(super) fn merge_one<'a>(
    into: &mut Option<Value<'a>>,
    value: &Value<'a>,
    room: &Room,
) -> Option<()> {
    match into {
        Some(known) => {
            known.merge(value, room)?;
        }
        none => *none = Some(value.clone()),
    }
    Some(())
}

/// How many places on the stack a type takes: two for the long numbers.
pub(super) fn slots(kind: &str) -> usize {
    match kind.as_bytes().first() {
        Some(b'V') | None => 0,
        Some(b'J' | b'D') => 2,
        _ => 1,
    }
}

/// The types of the parameters, and of what is given back.
pub(super) fn types(kind: &str) -> Option<(Vec<&str>, &str)> {
    let (mut rest, back) = kind.strip_prefix('(')?.split_once(')')?;
    let mut parameters = Vec::new();
    while !rest.is_empty() {
        let array = rest.len() - rest.trim_start_matches('[').len();
        let length = if rest[array..].starts_with('L') {
            rest.find(';')? + 1
        } else {
            array + 1
        };
        let (one, after) = rest.split_at_checked(length)?;
        parameters.push(one);
        rest = after;
    }
    Some((parameters, back))
}

struct Run<'a, 'b> {
    room: Room<'b>,
    class: &'b Class<'a>,
    code: &'b Code<'a>,
    /// What is known on arrival at each place that code jumps to.
    arrivals: BTreeMap<usize, State<'a>>,
    waiting: BTreeSet<usize>,
    /// The locals when a subroutine of old Java (before 6) ends, after any of them.
    after: Option<Vec<Value<'a>>>,
    /// The places behind the calls of subroutines.
    behind: BTreeSet<usize>,
    flow: Flow<'a>,
}

/// `None` if the code can't be followed.
pub(super) fn follow<'a>(
    class: &Class<'a>,
    code: &Code<'a>,
    is_static: bool,
    kind: &str,
    budget: &Budget,
) -> Option<Flow<'a>> {
    budget.spend(code.locals)?;
    let mut locals = vec![UNKNOWN; code.locals];
    let (parameters, _) = types(kind)?;
    let own = (!is_static).then_some("L;");
    let mut at = 0;
    for (index, kind) in own.into_iter().chain(parameters).enumerate() {
        let source = Source::Parameter(u16::try_from(index).ok()?);
        *locals.get_mut(at)? = Value::One(source);
        at += slots(kind);
    }
    let mut run = Run {
        room: Room::new(budget),
        class,
        code,
        arrivals: BTreeMap::new(),
        waiting: BTreeSet::from([0]),
        after: None,
        behind: BTreeSet::new(),
        flow: Flow::default(),
    };
    let start = State {
        stack: Vec::new(),
        locals,
    };
    run.arrivals.insert(0, start);
    let mut targets = targets(code)?;
    targets.extend(code.handlers.iter().map(|handler| handler.target));
    while let Some(at) = run.waiting.pop_first() {
        let mut state = run.arrivals.get(&at)?.clone();
        let mut at = at;
        // To the end of the straight stretch.
        loop {
            budget.spend(1 + code.handlers.len())?;
            for handler in &code.handlers {
                if (handler.start..handler.end).contains(&at) {
                    run.caught(handler.target, &state)?;
                }
            }
            let Some(next) = run.step(at, &mut state)? else {
                break;
            };
            at = next;
            if targets.contains(&at) {
                run.arrive(at, &state)?;
                break;
            }
        }
    }
    Some(run.flow)
}

/// Where the code can go other than to the next instruction.
fn targets(code: &Code) -> Option<BTreeSet<usize>> {
    let mut found = BTreeSet::new();
    let mut reader = Reader::new(code.bytes);
    while reader.at < code.bytes.len() {
        let at = reader.at;
        let (opcode, jumps) = instruction(&mut reader, at)?;
        found.extend(jumps);
        if matches!(opcode, 0xa8 | 0xc9) {
            // A subroutine comes back to here.
            found.insert(reader.at);
        }
    }
    Some(found)
}

/// The opcode, and where it can jump to. The reader is after it then.
pub(super) fn instruction(reader: &mut Reader, at: usize) -> Option<(u8, Vec<usize>)> {
    let opcode = reader.u1()?;
    let to = |distance: i32| usize::try_from(i64::try_from(at).ok()? + i64::from(distance)).ok();
    let mut jumps = Vec::new();
    match opcode {
        0x99..=0xa8 | 0xc6 | 0xc7 => jumps.push(to((reader.u2()? as i16).into())?),
        0xc8 | 0xc9 => jumps.push(to(reader.u4()? as i32)?),
        // tableswitch, lookupswitch
        0xaa | 0xab => {
            reader.take((4 - reader.at % 4) % 4)?;
            jumps.push(to(reader.u4()? as i32)?);
            let first = reader.u4()? as i32;
            let entries = if opcode == 0xaa {
                let last = reader.u4()? as i32;
                usize::try_from(i64::from(last) - i64::from(first) + 1).ok()?
            } else {
                usize::try_from(first).ok()?
            };
            if entries > 1 << 16 {
                return None;
            }
            for _ in 0..entries {
                if opcode == 0xab {
                    reader.take(4)?;
                }
                jumps.push(to(reader.u4()? as i32)?);
            }
        }
        // wide
        0xc4 => {
            let longer = reader.u1()? == 0x84;
            reader.take(if longer { 4 } else { 2 })?;
        }
        0x10 | 0x12 | 0x15..=0x19 | 0x36..=0x3a | 0xa9 | 0xbc => {
            reader.take(1)?;
        }
        0x11 | 0x13 | 0x14 | 0x84 | 0xb2..=0xb8 | 0xbb | 0xbd | 0xc0 | 0xc1 => {
            reader.take(2)?;
        }
        0xc5 => {
            reader.take(3)?;
        }
        0xb9 | 0xba => {
            reader.take(4)?;
        }
        0xca.. => return None,
        _ => {}
    }
    Some((opcode, jumps))
}

impl<'a> Run<'a, '_> {
    fn arrive(&mut self, at: usize, state: &State<'a>) -> Option<()> {
        let slots = state.stack.len() + state.locals.len();
        self.room.budget.spend(slots)?;
        let grew = match self.arrivals.get_mut(&at) {
            Some(known) => known.merge(state, &self.room)?,
            None => {
                self.room.take(slots)?;
                self.arrivals.insert(at, state.clone());
                true
            }
        };
        if grew {
            self.waiting.insert(at);
        }
        Some(())
    }

    /// More that the locals can be at a place that was reached before.
    fn adds(&mut self, at: usize, locals: &[Value<'a>]) -> Option<()> {
        self.room.budget.spend(1 + locals.len())?;
        let mut grew = false;
        for (mine, other) in self.arrivals.get_mut(&at)?.locals.iter_mut().zip(locals) {
            grew |= mine.merge(other, &self.room)?;
        }
        if grew {
            self.waiting.insert(at);
        }
        Some(())
    }

    /// A subroutine ends, and can go back to each place behind a call of one.
    fn ends(&mut self, state: &State<'a>) -> Option<()> {
        self.room.budget.spend(state.locals.len())?;
        match &mut self.after {
            Some(known) => {
                for (mine, other) in known.iter_mut().zip(&state.locals) {
                    mine.merge(other, &self.room)?;
                }
            }
            none => *none = Some(state.locals.clone()),
        }
        for at in self.behind.clone() {
            self.adds(at, &state.locals)?;
        }
        Some(())
    }

    /// An exception leaves nothing on the stack but itself.
    fn caught(&mut self, at: usize, state: &State<'a>) -> Option<()> {
        if self.arrivals.contains_key(&at) {
            return self.adds(at, &state.locals);
        }
        let state = State {
            stack: vec![UNKNOWN],
            locals: state.locals.clone(),
        };
        self.arrive(at, &state)
    }

    /// Do one instruction, and say where the next one is unless there is none.
    fn step(&mut self, at: usize, state: &mut State<'a>) -> Option<Option<usize>> {
        let mut reader = Reader::new(self.code.bytes);
        reader.at = at;
        let (opcode, jumps) = instruction(&mut reader, at)?;
        let next = reader.at;
        let byte = |index: usize| self.code.bytes.get(at + index).copied();
        let short = || Some(u16::from_be_bytes([byte(1)?, byte(2)?]));
        // The last operations differ by the type of number, in this order.
        let long = opcode & 1 == 1;
        match opcode {
            0x00 | 0x74..=0x77 | 0x91..=0x93 | 0xc0 => {}
            0x02..=0x08 => state.push(Source::Number(i32::from(opcode) - 3)),
            0x01 => state.push(Source::Nothing),
            0x0b..=0x0d => state.pushes(1),
            0x09 | 0x0a | 0x0e | 0x0f | 0x14 => state.pushes(2),
            0x10 => state.push(Source::Number((byte(1)? as i8).into())),
            0x11 => state.push(Source::Number((short()? as i16).into())),
            0x12 | 0x13 => {
                let index = if opcode == 0x12 {
                    byte(1)?.into()
                } else {
                    short()?
                };
                state.push(match self.class.get(index) {
                    Constant::String(text) => {
                        self.class.text(text).map_or(Source::Unknown, Source::Text)
                    }
                    Constant::Int(number) => Source::Number(number),
                    Constant::Class(name) => {
                        self.class.text(name).map_or(Source::Unknown, Source::Class)
                    }
                    _ => Source::Unknown,
                });
            }
            0x15..=0x19 => self.load(state, opcode - 0x15, byte(1)?.into())?,
            0x1a..=0x2d => {
                let which = opcode - 0x1a;
                self.load(state, which / 4, usize::from(which % 4))?;
            }
            // An array stands for what is in it.
            0x32 => state.pops(1)?,
            0x2e..=0x35 => {
                state.pops(2)?;
                state.pushes(if matches!(opcode, 0x2f | 0x31) { 2 } else { 1 });
            }
            0x36..=0x3a => self.keep(state, opcode - 0x36, byte(1)?.into())?,
            0x3b..=0x4e => {
                let which = opcode - 0x3b;
                self.keep(state, which / 4, usize::from(which % 4))?;
            }
            0x53 => {
                let value = state.stack.pop()?;
                let index = state.stack.pop()?;
                let array = state.stack.pop()?;
                self.flow.store(&array, &index, &value, &self.room)?;
            }
            0x4f..=0x56 => state.pops(if matches!(opcode, 0x50 | 0x52) { 4 } else { 3 })?,
            0x57 => state.pops(1)?,
            0x58 => state.pops(2)?,
            0x59..=0x5e => {
                // How many are copied, and how many they go below.
                let (copied, below) = match opcode {
                    0x59 => (1, 0),
                    0x5a => (1, 1),
                    0x5b => (1, 2),
                    0x5c => (2, 0),
                    0x5d => (2, 1),
                    _ => (2, 2),
                };
                let end = state.stack.len();
                let copy = state.stack.get(end.checked_sub(copied)?..)?.to_vec();
                let place = end.checked_sub(copied + below)?;
                state.stack.splice(place..place, copy);
            }
            0x5f => {
                let end = state.stack.len();
                state.stack.get_mut(end.checked_sub(2)?..)?.swap(0, 1);
            }
            // Arithmetic, on two of a kind.
            0x60..=0x73 | 0x7e..=0x83 => {
                state.pops(if long { 4 } else { 2 })?;
                state.pushes(if long { 2 } else { 1 });
            }
            0x78..=0x7d => {
                state.pops(if long { 3 } else { 2 })?;
                state.pushes(if long { 2 } else { 1 });
            }
            0x84 => state.store(byte(1)?.into(), UNKNOWN)?,
            0x85..=0x90 => {
                let (from, to) = match opcode {
                    0x85 | 0x87 | 0x8c | 0x8d => (1, 2),
                    0x86 | 0x8b => (1, 1),
                    0x8a | 0x8f => (2, 2),
                    _ => (2, 1),
                };
                state.pops(from)?;
                state.pushes(to);
            }
            0x94..=0x98 => {
                state.pops(if matches!(opcode, 0x95 | 0x96) { 2 } else { 4 })?;
                state.pushes(1);
            }
            0x99..=0x9e | 0xaa | 0xab | 0xc2 | 0xc3 | 0xc6 | 0xc7 => state.pops(1)?,
            0x9f..=0xa6 => state.pops(2)?,
            0xa7 | 0xc8 => {}
            0xa8 | 0xc9 => state.pushes(1),
            0xb0 => {
                let value = state.stack.pop()?;
                merge_one(&mut self.flow.returned, &value, &self.room)?;
            }
            0xa9 => self.ends(state)?,
            0xac => {
                let value = state.stack.pop()?;
                merge_one(&mut self.flow.answer, &value, &self.room)?;
            }
            0xad..=0xaf | 0xb1 | 0xbf => {}
            0xb2 | 0xb4 => {
                let (owner, name, kind) = self.class.member(short()?)?;
                if opcode == 0xb4 {
                    state.pops(1)?;
                }
                match slots(kind) {
                    1 => state.push(Source::Field(owner, name, kind)),
                    more => state.pushes(more),
                }
            }
            0xb3 | 0xb5 => {
                let (owner, name, kind) = self.class.member(short()?)?;
                let value = state.stack.last()?.clone();
                state.pops(slots(kind))?;
                if opcode == 0xb5 {
                    state.pops(1)?;
                }
                if slots(kind) == 1 {
                    merge(
                        &mut self.flow.fields,
                        (owner, name, kind),
                        &value,
                        &self.room,
                    )?;
                }
            }
            0xb6..=0xba => self.call(at, opcode, short()?, state)?,
            0xbb => state.push(Source::Made(u32::try_from(at).ok()?)),
            0xbd => {
                let length = match state.stack.pop()? {
                    Value::One(Source::Number(n)) => usize::try_from(n).ok(),
                    _ => None,
                };
                let at = u32::try_from(at).ok()?;
                let slot = self.flow.array_lengths.entry(at);
                match slot {
                    std::collections::btree_map::Entry::Occupied(mut entry) => {
                        if *entry.get() != length {
                            entry.insert(None);
                        }
                    }
                    std::collections::btree_map::Entry::Vacant(entry) => {
                        self.room.take(1)?;
                        entry.insert(length);
                    }
                }
                state.push(Source::Made(at));
            }
            0xbc | 0xbe | 0xc1 => {
                state.pops(1)?;
                state.pushes(1);
            }
            0xc4 => {
                let index = usize::from(u16::from_be_bytes([byte(2)?, byte(3)?]));
                match byte(1)? {
                    load @ 0x15..=0x19 => self.load(state, load - 0x15, index)?,
                    store @ 0x36..=0x3a => self.keep(state, store - 0x36, index)?,
                    0x84 => state.store(index, UNKNOWN)?,
                    0xa9 => return None,
                    _ => {}
                }
            }
            0xc5 => {
                state.pops(byte(3)?.into())?;
                state.pushes(1);
            }
            0xca.. => return None,
        }
        for jump in jumps {
            self.arrive(jump, state)?;
        }
        if matches!(opcode, 0xa8 | 0xc9) {
            // The subroutine has taken the place to go back to from the stack.
            state.pops(1)?;
            self.arrive(next, state)?;
            self.behind.insert(next);
            if let Some(locals) = self.after.clone() {
                self.adds(next, &locals)?;
            }
            return Some(None);
        }
        let ends = matches!(opcode, 0xa7 | 0xa9..=0xb1 | 0xbf | 0xc8);
        Some((!ends).then_some(next))
    }

    /// The kinds are int, long, float, double and object.
    fn load(&self, state: &mut State<'a>, kind: u8, at: usize) -> Option<()> {
        if matches!(kind, 1 | 3) {
            state.pushes(2);
        } else {
            let value = state.locals.get(at)?.clone();
            state.stack.push(value);
        }
        Some(())
    }

    fn keep(&self, state: &mut State<'a>, kind: u8, at: usize) -> Option<()> {
        if matches!(kind, 1 | 3) {
            state.pops(2)?;
            state.store(at + 1, UNKNOWN)?;
            state.store(at, UNKNOWN)
        } else {
            let value = state.stack.pop()?;
            state.store(at, value)
        }
    }

    fn call(&mut self, at: usize, opcode: u8, index: u16, state: &mut State<'a>) -> Option<()> {
        let dynamic = opcode == 0xba;
        let (owner, name, kind) = if dynamic {
            let (name, kind) = self.class.dynamic(index)?;
            ("", name, kind)
        } else {
            self.class.member(index)?
        };
        let (parameters, back) = types(kind)?;
        let mut arguments = Vec::with_capacity(parameters.len() + 1);
        for kind in parameters.iter().rev() {
            arguments.push(state.stack.last()?.clone());
            state.pops(slots(kind))?;
        }
        if !matches!(opcode, 0xb8 | 0xba) {
            arguments.push(state.stack.pop()?);
        }
        arguments.reverse();
        let place = u32::try_from(at).ok()?;
        match slots(back) {
            1 => state.push(Source::Made(place)),
            more => state.pushes(more),
        }
        let call = Call {
            owner,
            name,
            kind,
            index,
            arguments,
        };
        self.flow.called(place, call, &self.room)
    }
}

#[cfg(test)]
mod tests {
    use super::types;

    #[test]
    fn the_types_of_a_method_are_told_apart() {
        let (parameters, back) = types("(Ljava/lang/String;[[IJ[La/B;Z)D").unwrap();
        assert_eq!(
            parameters,
            ["Ljava/lang/String;", "[[I", "J", "[La/B;", "Z"]
        );
        assert_eq!(back, "D");
        for damaged in ["(L)V", "(", "[", "([)V", "", "(é)V"] {
            assert!(types(damaged).is_none_or(|(all, _)| all.len() < 2));
        }
    }
}
