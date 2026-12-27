use super::format::{Bytes, Target, MAX_ROWS};
use crate::{Budget, SPENT};
use std::str;

#[derive(Clone, Copy, Default)]
pub(super) enum Value<'a> {
    #[default]
    Unknown,
    Nil,
    Atom(&'a str),
    Integer(usize),
    Binary(&'a [u8]),
    String(&'a [u8]),
    Remote(Target<'a>),
    Local,
    Node(usize),
}

impl<'a> Value<'a> {
    pub fn atom(self) -> Option<&'a str> {
        match self {
            Self::Atom(atom) => Some(atom),
            _ => None,
        }
    }

    pub fn integer(self) -> Option<usize> {
        match self {
            Self::Integer(number) => Some(number),
            _ => None,
        }
    }

    pub fn text(self) -> Option<&'a str> {
        match self {
            Self::Atom(atom) => Some(atom),
            Self::String(bytes) | Self::Binary(bytes) if bytes.len() <= 1024 => {
                str::from_utf8(bytes).ok()
            }
            _ => None,
        }
    }
}

enum Node<'a> {
    Cons(Value<'a>, Value<'a>),
    Tuple(Box<[Value<'a>]>),
    Map(Box<[Value<'a>]>),
}

/// Values shared by moves and aggregate construction are immutable. A list
/// made by repeated cons instructions occupies one node for each instruction.
#[derive(Default)]
pub(super) struct Terms<'a> {
    nodes: Vec<(Node<'a>, bool)>,
    slots: usize,
    limited: bool,
}

impl<'a> Terms<'a> {
    fn add(&mut self, node: Node<'a>, external: bool) -> Value<'a> {
        if self.nodes.len() == MAX_ROWS {
            self.limited = true;
            return Value::Unknown;
        }
        let index = self.nodes.len();
        self.nodes.push((node, external));
        Value::Node(index)
    }

    pub fn cons(&mut self, head: Value<'a>, tail: Value<'a>) -> Value<'a> {
        self.add(
            Node::Cons(head, tail),
            self.external(head) || self.external(tail),
        )
    }

    pub fn tuple(&mut self, items: Box<[Value<'a>]>) -> Value<'a> {
        if !self.reserve(items.len()) {
            return Value::Unknown;
        }
        self.tuple_reserved(items)
    }

    fn tuple_reserved(&mut self, items: Box<[Value<'a>]>) -> Value<'a> {
        let external = items.iter().copied().any(|value| self.external(value));
        self.add(Node::Tuple(items), external)
    }

    fn reserve(&mut self, slots: usize) -> bool {
        if slots > MAX_ROWS - self.slots {
            self.limited = true;
            return false;
        }
        self.slots += slots;
        true
    }

    pub fn limited(&self) -> bool {
        self.limited
    }

    pub fn external(&self, value: Value<'a>) -> bool {
        match value {
            Value::Remote(target) => super::calls::relevant(target),
            Value::Node(index) => self.nodes[index].1,
            _ => false,
        }
    }

    fn get(&self, value: Value<'a>) -> Option<&Node<'a>> {
        match value {
            Value::Node(index) => Some(&self.nodes.get(index)?.0),
            _ => None,
        }
    }

    pub fn elements(&self, value: Value<'a>) -> Option<&[Value<'a>]> {
        match self.get(value)? {
            Node::Tuple(items) => Some(items),
            _ => None,
        }
    }

    pub fn map(&self, value: Value<'a>) -> Option<&[Value<'a>]> {
        match self.get(value)? {
            Node::Map(items) => Some(items),
            _ => None,
        }
    }

    pub fn pair(&self, value: Value<'a>) -> Option<(Value<'a>, Value<'a>)> {
        match self.get(value)? {
            Node::Cons(head, tail) => Some((*head, *tail)),
            _ => None,
        }
    }

    pub fn list(&self, value: Value<'a>, limit: usize, budget: &Budget) -> Option<Vec<Value<'a>>> {
        if let Value::String(bytes) = value {
            if bytes.len() > limit {
                return None;
            }
            budget.spend(bytes.len())?;
            return Some(
                bytes
                    .iter()
                    .map(|&byte| Value::Integer(byte.into()))
                    .collect(),
            );
        }
        let mut values = Vec::new();
        let mut tail = value;
        while !matches!(tail, Value::Nil) {
            if values.len() == limit {
                return None;
            }
            budget.spend(1)?;
            let (head, rest) = self.pair(tail)?;
            values.push(head);
            tail = rest;
        }
        Some(values)
    }

    pub fn literals(
        &mut self,
        bytes: &'a [u8],
        budget: &Budget,
    ) -> Result<Vec<Value<'a>>, &'static str> {
        const BAD: &str = "has a malformed BEAM literal table";
        let mut bytes = Bytes(bytes);
        let count = bytes.word().ok_or(BAD)?;
        if count > MAX_ROWS || count > bytes.0.len() / 5 {
            return Err(BAD);
        }
        budget.spend(count).ok_or(SPENT)?;
        let mut values = Vec::with_capacity(count);
        for _ in 0..count {
            let mut item = Bytes(bytes.sized().ok_or(BAD)?);
            if item.byte() != Some(131) {
                return Err(BAD);
            }
            // An ETF shape that cannot be followed remains unknown at its uses.
            let value = self.etf(&mut item, budget, 0).filter(|_| item.0.is_empty());
            values.push(value.unwrap_or_default());
            if budget.is_spent() {
                return Err(SPENT);
            }
        }
        if !bytes.0.is_empty() {
            return Err(BAD);
        }
        Ok(values)
    }

    fn etf(&mut self, bytes: &mut Bytes<'a>, budget: &Budget, depth: usize) -> Option<Value<'a>> {
        if depth == 32 {
            self.limited = true;
            return None;
        }
        budget.spend(1)?;
        let tag = bytes.byte()?;
        let value = match tag {
            97 => Value::Integer(bytes.byte()?.into()),
            98 => {
                let integer = bytes.word()?;
                if integer <= i32::MAX as usize {
                    Value::Integer(integer)
                } else {
                    Value::Unknown
                }
            }
            100 | 115 | 118 | 119 => {
                let len = if matches!(tag, 100 | 118) {
                    bytes.short()?
                } else {
                    bytes.byte()?.into()
                };
                let name = bytes.take(len)?;
                if len <= 4 * 255 {
                    str::from_utf8(name).map_or(Value::Unknown, Value::Atom)
                } else {
                    Value::Unknown
                }
            }
            106 => Value::Nil,
            107 => {
                let len = bytes.short()?;
                Value::String(bytes.take(len)?)
            }
            109 => Value::Binary(bytes.sized()?),
            113 => {
                let module = self.etf(bytes, budget, depth + 1)?.atom()?;
                let function = self.etf(bytes, budget, depth + 1)?.atom()?;
                let arity = self.etf(bytes, budget, depth + 1)?.integer()?;
                if arity > 255 {
                    return None;
                }
                Value::Remote(Target {
                    module,
                    function,
                    arity,
                })
            }
            104 | 105 | 108 | 116 => {
                let len = match tag {
                    104 => bytes.byte()?.into(),
                    116 => bytes.word()?.checked_mul(2)?,
                    _ => bytes.word()?,
                };
                if len > bytes.0.len() || !self.reserve(len) {
                    return None;
                }
                budget.spend(len)?;
                let items: Vec<_> = (0..len)
                    .map(|_| self.etf(bytes, budget, depth + 1))
                    .collect::<Option<_>>()?;
                match tag {
                    108 => {
                        let tail = self.etf(bytes, budget, depth + 1)?;
                        items
                            .into_iter()
                            .rev()
                            .fold(tail, |tail, head| self.cons(head, tail))
                    }
                    116 => {
                        let external = items.iter().copied().any(|value| self.external(value));
                        self.add(Node::Map(items.into_boxed_slice()), external)
                    }
                    _ => self.tuple_reserved(items.into_boxed_slice()),
                }
            }
            tag => {
                let len = match tag {
                    70 => 8,                               // NEW_FLOAT_EXT
                    99 => 31,                              // FLOAT_EXT
                    77 => bytes.word()?.checked_add(1)?,   // BIT_BINARY_EXT
                    110 => usize::from(bytes.byte()?) + 1, // SMALL_BIG_EXT
                    111 => bytes.word()?.checked_add(1)?,  // LARGE_BIG_EXT
                    112 => bytes.word()?.checked_sub(4)?,  // NEW_FUN_EXT
                    _ => return None,
                };
                bytes.take(len)?;
                Value::Unknown
            }
        };
        Some(value)
    }
}
