//! What can be in each register of a method when it is used. It is told in the
//! same words as for the code of a class file, whose stack this code doesn't have.

use super::super::{
    flow::{
        merge, merge_one, slots, types, ways, Call, Flow, Room, Source, Step, Value, Ways, UNKNOWN,
    },
    COMPARES,
};
use super::{Names, Reader, Tables, MAX_TEXT};
use std::collections::{BTreeMap, BTreeSet};

/// The code of one method. Places in it count units of two bytes.
struct Code<'a> {
    units: &'a [u8],
    registers: usize,
    /// How many of them, at the end, have the parameters.
    parameters: usize,
    handlers: Vec<Handler>,
}

/// What all handlers of one method catch. No real one has a tenth of that.
const MAX_HANDLED: u32 = 1 << 20;

struct Handler {
    start: usize,
    end: usize,
    targets: Vec<usize>,
}

impl<'a> Code<'a> {
    fn read(tables: &Tables<'a>, bytes: &'a [u8]) -> Option<Self> {
        let mut reader = Reader::new(bytes, 0);
        let (registers, parameters) = (reader.u2()?.into(), reader.u2()?.into());
        reader.u2()?;
        let tries = reader.u2()?;
        reader.u4()?;
        let count = reader.size()?;
        let units = reader.take(count.checked_mul(2)?)?;
        let mut code = Self {
            units,
            registers,
            parameters,
            handlers: Vec::new(),
        };
        if tries == 0 {
            return Some(code);
        }
        if count % 2 == 1 {
            reader.u2()?;
        }
        let list = reader.at + 8 * usize::from(tries);
        let mut handled = 0_u32;
        for _ in 0..tries {
            let start = reader.size()?;
            let end = start.checked_add(reader.u2()?.into())?;
            let mut about = Reader::new(bytes, list + usize::from(reader.u2()?));
            let count = about.sleb()?;
            let mut targets = Vec::new();
            handled = handled.saturating_add(count.unsigned_abs());
            if handled > MAX_HANDLED {
                return None;
            }
            for _ in 0..count.unsigned_abs() {
                tables.budget.spend(1)?;
                about.uleb()?;
                targets.push(usize::try_from(about.uleb()?).ok()?);
            }
            // One for everything comes last, and makes the count negative.
            if count <= 0 {
                targets.push(usize::try_from(about.uleb()?).ok()?);
            }
            code.handlers.push(Handler {
                start,
                end,
                targets,
            });
        }
        // They don't overlap, and are in this order.
        let in_order = |two: &[Handler]| two[0].end <= two[1].start;
        code.handlers.windows(2).all(in_order).then_some(code)
    }

    fn unit(&self, at: usize) -> Option<u16> {
        let at = at.checked_mul(2)?;
        let two = self.units.get(at..at.checked_add(2)?)?;
        Some(u16::from_le_bytes(two.try_into().ok()?))
    }

    fn two(&self, at: usize) -> Option<u32> {
        Some(u32::from(self.unit(at)?) | u32::from(self.unit(at + 1)?) << 16)
    }

    fn handler(&self, at: usize) -> Option<&Handler> {
        let next = self.handlers.partition_point(|handler| handler.end <= at);
        self.handlers
            .get(next)
            .filter(|handler| handler.start <= at)
    }

    /// How many units the instruction at a place takes, and where it can jump to.
    fn instruction(&self, at: usize) -> Option<(usize, Vec<usize>)> {
        let unit = self.unit(at)?;
        let to = |distance: i32| {
            let to = i64::try_from(at).ok()? + i64::from(distance);
            usize::try_from(to).ok()
        };
        let mut jumps = Vec::new();
        let length = match unit as u8 {
            0x00 => match unit {
                0x100 => 4 + 2 * usize::from(self.unit(at + 1)?),
                0x200 => 2 + 4 * usize::from(self.unit(at + 1)?),
                0x300 => {
                    let size = usize::from(self.unit(at + 1)?);
                    let count = usize::try_from(self.two(at + 2)?).ok()?;
                    4 + size.checked_mul(count)?.div_ceil(2)
                }
                _ => 1,
            },
            0x28 => {
                jumps.push(to(i32::from((unit >> 8) as u8 as i8))?);
                1
            }
            0x29 => {
                jumps.push(to(i32::from(self.unit(at + 1)? as i16))?);
                2
            }
            0x2a => {
                jumps.push(to(self.two(at + 1)? as i32)?);
                3
            }
            0x32..=0x3d => {
                jumps.push(to(i32::from(self.unit(at + 1)? as i16))?);
                2
            }
            0x2b | 0x2c => {
                let table = to(self.two(at + 1)? as i32)?;
                let count = usize::from(self.unit(table + 1)?);
                let first = match self.unit(table)? {
                    0x100 => table + 4,
                    0x200 => table + 2 + 2 * count,
                    _ => return None,
                };
                for index in 0..count {
                    jumps.push(to(self.two(first + 2 * index)? as i32)?);
                }
                3
            }
            0x01
            | 0x04
            | 0x07
            | 0x0a..=0x12
            | 0x1d
            | 0x1e
            | 0x21
            | 0x27
            | 0x7b..=0x8f
            | 0xb0..=0xcf => 1,
            0x02
            | 0x05
            | 0x08
            | 0x13
            | 0x15
            | 0x16
            | 0x19
            | 0x1a
            | 0x1c
            | 0x1f
            | 0x20
            | 0x22
            | 0x23
            | 0x2d..=0x31
            | 0x44..=0x6d
            | 0x90..=0xaf
            | 0xd0..=0xe2
            | 0xfe
            | 0xff => 2,
            0x03
            | 0x06
            | 0x09
            | 0x14
            | 0x17
            | 0x1b
            | 0x24..=0x26
            | 0x6e..=0x72
            | 0x74..=0x78
            | 0xfc
            | 0xfd => 3,
            0xfa | 0xfb => 4,
            0x18 => 5,
            _ => return None,
        };
        Some((length, jumps))
    }

    /// Where the code can go other than to the next instruction.
    fn targets(&self, tables: &Tables) -> Option<BTreeSet<usize>> {
        let mut found = BTreeSet::new();
        let mut at = 0;
        while at < self.units.len() / 2 {
            let (length, jumps) = self.instruction(at)?;
            tables.budget.spend(1 + jumps.len())?;
            found.extend(jumps);
            at = at.checked_add(length)?;
        }
        let handlers = self.handlers.iter();
        found.extend(handlers.flat_map(|handler| handler.targets.iter().copied()));
        Some(found)
    }
}

/// Every register, and behind them what the last call gave back.
type State<'a> = Vec<Value<'a>>;

struct Run<'a, 'b> {
    tables: &'a Tables<'a>,
    room: Room<'a>,
    code: Code<'a>,
    /// What is known on arrival at each place that code jumps to.
    arrivals: BTreeMap<usize, State<'a>>,
    waiting: BTreeSet<usize>,
    /// Registers that changed since a handler was last told of them.
    changed: Vec<usize>,
    flow: Flow<'a>,
    names: &'b mut Names<'a>,
}

/// `None` if the code can't be followed.
pub(in crate::crypto::java) fn follow<'a>(
    tables: &'a Tables<'a>,
    bytes: &'a [u8],
    is_static: bool,
    kind: &'a str,
    names: &mut Names<'a>,
) -> Option<Flow<'a>> {
    let code = Code::read(tables, bytes)?;
    tables.budget.spend(code.registers)?;
    let mut state = vec![UNKNOWN; code.registers + 1];
    let (parameters, _) = types(kind)?;
    let own = (!is_static).then_some("L;");
    let mut at = code.registers.checked_sub(code.parameters)?;
    for (index, kind) in own.into_iter().chain(parameters).enumerate() {
        let source = Source::Parameter(u16::try_from(index).ok()?);
        *state[..code.registers].get_mut(at)? = Value::One(source);
        at += slots(kind);
    }
    let targets = code.targets(tables)?;
    let mut run = Run {
        tables,
        room: Room::new(tables.budget),
        code,
        arrivals: BTreeMap::from([(0, state)]),
        waiting: BTreeSet::from([0]),
        changed: Vec::new(),
        flow: Flow::default(),
        names,
    };
    while let Some(at) = run.waiting.pop_first() {
        let mut state = run.arrivals.get(&at)?.clone();
        tables.budget.spend(state.len())?;
        run.stretch(at, &mut state, &targets)?;
    }
    Some(run.flow)
}

/// What can happen on the ways that don't get past the calls at some places.
pub(in crate::crypto::java) fn ways_past(
    stops: &[u32],
    tables: &Tables,
    bytes: &[u8],
) -> Option<Ways> {
    let code = Code::read(tables, bytes)?;
    ways(stops, tables.budget, |at| {
        let (length, mut to) = code.instruction(at)?;
        let fails = code.handler(at).map(|handler| handler.targets.clone());
        let step = match code.unit(at)? as u8 {
            0x0e..=0x11 => Step::Ends,
            0x27 => Step::Throws,
            0x28..=0x2a => Step::Goes(to),
            _ => {
                to.push(at + length);
                Step::Goes(to)
            }
        };
        Some((step, fails.unwrap_or_default()))
    })
}

impl<'a> Run<'a, '_> {
    /// Follow the code to where another way can join, or to its end.
    fn stretch(
        &mut self,
        mut at: usize,
        state: &mut State<'a>,
        targets: &BTreeSet<usize>,
    ) -> Option<()> {
        // Where the handlers start that know all but what changed.
        let mut told = None;
        loop {
            self.tables.budget.spend(1)?;
            let opcode = self.code.unit(at)? as u8;
            // What only moves or compares can't fail.
            let can_fail = !matches!(opcode, 0x00..=0x19 | 0x28..=0x3d | 0x7b..=0x8f);
            let handler = self.code.handler(at).filter(|_| can_fail);
            if let Some((start, targets)) = handler.map(|h| (h.start, h.targets.clone())) {
                let is_told = told == Some(start);
                for target in targets {
                    self.caught(target, state, is_told)?;
                }
                self.changed.clear();
                told = Some(start);
            }
            let Some(next) = self.step(at, state)? else {
                return Some(());
            };
            at = next;
            if targets.contains(&at) {
                return self.arrive(at, state);
            }
        }
    }

    fn arrive(&mut self, at: usize, state: &State<'a>) -> Option<()> {
        self.tables.budget.spend(state.len())?;
        let mut grew = true;
        match self.arrivals.get_mut(&at) {
            Some(known) => {
                grew = false;
                for (mine, other) in known.iter_mut().zip(state) {
                    grew |= mine.merge(other, &self.room)?;
                }
            }
            None => {
                self.room.take(state.len())?;
                self.arrivals.insert(at, state.clone());
            }
        }
        if grew {
            self.waiting.insert(at);
        }
        Some(())
    }

    fn caught(&mut self, at: usize, state: &State<'a>, is_told: bool) -> Option<()> {
        let known = match self.arrivals.get_mut(&at) {
            Some(known) if is_told => known,
            _ => return self.arrive(at, state),
        };
        self.tables.budget.spend(1 + self.changed.len())?;
        let mut grew = false;
        for register in &self.changed {
            grew |= known[*register].merge(&state[*register], &self.room)?;
        }
        if grew {
            self.waiting.insert(at);
        }
        Some(())
    }

    fn set(&mut self, state: &mut State<'a>, register: usize, value: Value<'a>) -> Option<()> {
        // The last one is no register.
        if register >= self.code.registers {
            return None;
        }
        self.changed.push(register);
        state[register] = value;
        Some(())
    }

    /// Also the class that one is written in.
    fn names_class(&mut self, class: Option<&'a str>) {
        if let Some(class) = class.filter(|class| (1..MAX_TEXT).contains(&class.len())) {
            self.names.classes.insert(class);
            let outer = class.split_once('$').map(|(outer, _)| outer);
            self.names.classes.extend(outer);
        }
    }

    fn get(&self, state: &State<'a>, register: usize) -> Option<Value<'a>> {
        state[..self.code.registers].get(register).cloned()
    }

    /// Do one instruction, and say where the next one is unless there is none.
    fn step(&mut self, at: usize, state: &mut State<'a>) -> Option<Option<usize>> {
        let (length, jumps) = self.code.instruction(at)?;
        let first = self.code.unit(at)?;
        let second = if length > 1 {
            self.code.unit(at + 1)?
        } else {
            0
        };
        let opcode = first as u8;
        // The registers of an instruction are in one of these places.
        let wide = usize::from(first >> 8);
        let (low, high) = (wide & 0xf, wide >> 4);
        let last = self.code.registers;
        let tables = self.tables;
        let place = Value::One(Source::Made(u32::try_from(at).ok()?));
        let number = |number: i32| match number {
            // It is written like this too.
            0 => Value::One(Source::Nothing),
            number => Value::One(Source::Number(number)),
        };
        match opcode {
            0x01 | 0x07 => self.set(state, low, self.get(state, high)?)?,
            0x02 | 0x08 => self.set(state, wide, self.get(state, second.into())?)?,
            0x03 | 0x09 => {
                let from = self.get(state, self.code.unit(at + 2)?.into())?;
                self.set(state, second.into(), from)?;
            }
            0x0a | 0x0c => self.set(state, wide, state[last].clone())?,
            0x12 => {
                let value = i32::from((first as i16) >> 12);
                self.set(state, low, number(value))?;
            }
            0x13 => self.set(state, wide, number((second as i16).into()))?,
            0x14 => self.set(state, wide, number(self.code.two(at + 1)? as i32))?,
            0x15 => self.set(state, wide, number(i32::from(second as i16) << 16))?,
            0x1a | 0x1b => {
                let text = match opcode {
                    0x1a => second.into(),
                    _ => self.code.two(at + 1)?,
                };
                let text = tables.text(text);
                self.names
                    .texts
                    .extend(text.filter(|text| text.len() < MAX_TEXT));
                let value = text.map_or(UNKNOWN, |text| Value::One(Source::Text(text)));
                self.set(state, wide, value)?;
            }
            0x22 => {
                self.names_class(tables.class(second.into()));
                self.set(state, wide, place)?;
            }
            0x23 => self.set(state, low, place)?,
            // An array that is made with what is in it.
            0x24 | 0x25 => {
                for (index, register) in (0..).zip(self.given(at, first, opcode == 0x25)?) {
                    let value = self.get(state, register)?;
                    let index = Value::One(Source::Number(index));
                    self.flow.store(&place, &index, &value, &self.room)?;
                }
                state[last] = place;
            }
            0x0f => {
                let value = self.get(state, wide)?;
                merge_one(&mut self.flow.answer, &value, &self.room)?;
            }
            0x11 => {
                let value = self.get(state, wide)?;
                merge_one(&mut self.flow.returned, &value, &self.room)?;
            }
            // It is another type, and still the same.
            0x1f => {}
            // An array stands for what is in it.
            0x46 => {
                let array = self.get(state, usize::from(second & 0xff))?;
                self.set(state, wide, array)?;
            }
            0x4d => {
                let array = self.get(state, usize::from(second & 0xff))?;
                let index = match self.get(state, usize::from(second >> 8))? {
                    Value::One(Source::Nothing) => Value::One(Source::Number(0)),
                    index => index,
                };
                let value = self.get(state, wide)?;
                self.flow.store(&array, &index, &value, &self.room)?;
            }
            0x52..=0x58 | 0x60..=0x66 => {
                let to = if opcode < 0x60 { low } else { wide };
                let (class, name, kind) = tables.field(second.into())?;
                self.names_class(Some(class));
                self.names.constant(class, name);
                if matches!(opcode, 0x53 | 0x61) {
                    self.set(state, to + 1, UNKNOWN)?;
                    self.set(state, to, UNKNOWN)?;
                } else {
                    self.set(state, to, Value::One(Source::Field(class, name, kind)))?;
                }
            }
            0x59..=0x5f | 0x67..=0x6d => {
                let from = if opcode < 0x67 { low } else { wide };
                let field = tables.field(second.into())?;
                self.names_class(Some(field.0));
                if !matches!(opcode, 0x5a | 0x68) {
                    let value = self.get(state, from)?;
                    merge(&mut self.flow.fields, field, &value, &self.room)?;
                }
            }
            0x6e..=0x72 | 0x74..=0x78 | 0xfa..=0xfd => {
                state[last] = place;
                self.call(at, first, state)?;
            }
            // Everything else gives back a number, in one register or in two.
            0x04..=0x06
            | 0x0b
            | 0x16..=0x19
            | 0x45
            | 0x7d
            | 0x7e
            | 0x80
            | 0x81
            | 0x83
            | 0x86
            | 0x88
            | 0x89
            | 0x8b
            | 0x9b..=0xa5
            | 0xab..=0xaf
            | 0xbb..=0xc5
            | 0xcb..=0xcf => {
                let to = match opcode {
                    0x04 | 0x7b..=0x8f | 0xb0..=0xcf => low,
                    0x06 => second.into(),
                    _ => wide,
                };
                self.set(state, to + 1, UNKNOWN)?;
                self.set(state, to, UNKNOWN)?;
            }
            0x20 | 0x21 | 0x7b..=0x8f | 0xb0..=0xd7 => self.set(state, low, UNKNOWN)?,
            0x0d | 0x1c | 0x2d..=0x31 | 0x44..=0x4a | 0x90..=0xaf | 0xd8..=0xe2 | 0xfe | 0xff => {
                let class = tables.class(second.into()).filter(|_| opcode == 0x1c);
                if opcode == 0x1c {
                    self.names_class(class);
                }
                let value = class.map_or(UNKNOWN, |class| Value::One(Source::Class(class)));
                self.set(state, wide, value)?;
            }
            _ => {}
        }
        for jump in jumps {
            self.arrive(jump, state)?;
        }
        let ends = matches!(opcode, 0x0e..=0x11 | 0x27..=0x2a);
        Some((!ends).then_some(at + length))
    }

    /// The registers that a call is given.
    fn given(&self, at: usize, first: u16, is_range: bool) -> Option<Vec<usize>> {
        let third = self.code.unit(at + 2)?;
        if is_range {
            let count = usize::from(first >> 8);
            self.tables.budget.spend(count)?;
            return Some((third.into()..usize::from(third) + count).collect());
        }
        let count = usize::from(first >> 12);
        let all = [
            third & 0xf,
            third >> 4 & 0xf,
            third >> 8 & 0xf,
            third >> 12,
            first >> 8 & 0xf,
        ];
        Some(all.get(..count)?.iter().map(|one| (*one).into()).collect())
    }

    fn call(&mut self, at: usize, first: u16, state: &State<'a>) -> Option<()> {
        let opcode = first as u8;
        let is_range = matches!(opcode, 0x74..=0x78 | 0xfb | 0xfd);
        let which = self.code.unit(at + 1)?.into();
        let (owner, name, kind) = match opcode {
            0xfc | 0xfd => {
                let (name, kind) = self.tables.site(which)?;
                ("", name, kind)
            }
            _ => self.tables.method(which)?,
        };
        let kind = match opcode {
            0xfa | 0xfb => self.tables.kind(self.code.unit(at + 3)?)?,
            _ => kind,
        };
        if (owner, name) != COMPARES {
            self.names_class(Some(owner));
        }
        let own = !matches!(opcode, 0x71 | 0x77 | 0xfc | 0xfd);
        let registers = self.given(at, first, is_range)?;
        let (parameters, _) = types(kind)?;
        let mut arguments = Vec::with_capacity(parameters.len() + 1);
        let mut next = 0;
        for kind in own.then_some("L;").into_iter().chain(parameters) {
            arguments.push(self.get(state, *registers.get(next)?)?);
            next += slots(kind);
        }
        let call = Call {
            owner,
            name,
            kind,
            index: 0,
            arguments,
        };
        self.flow.called(u32::try_from(at).ok()?, call, &self.room)
    }
}
