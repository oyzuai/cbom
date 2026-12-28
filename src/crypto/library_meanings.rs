//! A library type and its named methods and constants. A method can have a
//! known return type even when its algorithm depends on settings or arguments.

use super::algorithms::{named, ssh, token, Algorithm};

pub(super) struct Class {
    pub owners: &'static [&'static [u8]],
    pub methods: &'static [Rule],
    pub constants: &'static [Rule],
}

pub(super) struct Rule {
    pub symbols: &'static [&'static [u8]],
    pub uses: Meaning,
    pub returns: Option<&'static [u8]>,
}

#[derive(Clone, Copy)]
pub(super) enum Meaning {
    Unknown,
    Partial(&'static [&'static str]),
    Algorithms(&'static [&'static str]),
    Token(&'static str),
}

impl Meaning {
    pub fn algorithms(self) -> Option<Vec<Algorithm>> {
        match self {
            Self::Unknown => None,
            Self::Token(name) => Some(token(name)),
            Self::Algorithms(names) | Self::Partial(names) => Some(
                names
                    .iter()
                    .map(|name| match *name {
                        "SSH" => ssh(),
                        name => named(name).expect("library table has known algorithms"),
                    })
                    .collect(),
            ),
        }
    }
}

impl Rule {
    pub const fn new(symbols: &'static [&'static [u8]], uses: Meaning) -> Self {
        Self {
            symbols,
            uses,
            returns: None,
        }
    }

    pub const fn returning(mut self, owner: &'static [u8]) -> Self {
        self.returns = Some(owner);
        self
    }
}

pub(super) fn matches(symbols: &[&[u8]], name: &str) -> bool {
    symbols.iter().any(|symbol| {
        symbol.len() == name.len()
            && std::hint::black_box(*symbol)
                .iter()
                .zip(name.bytes())
                .all(|(byte, found)| !byte == found)
    })
}

pub(super) fn reveal(symbol: &[u8]) -> String {
    std::hint::black_box(symbol)
        .iter()
        .map(|byte| char::from(!byte))
        .collect()
}
