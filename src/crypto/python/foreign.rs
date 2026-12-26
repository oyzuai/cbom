//! Functions of C libraries that a program calls without anything between, as with
//! `ctypes.CDLL("libcrypto.so").MD5(…)`. They mean what they mean in a C program.

use super::{
    super::{
        algorithms::{named, tls},
        dotnet::is_native,
        native::{by_argument, function, By, Meaning, LATER},
        settings, shortened, Evidence, MAX_NAME,
    },
    ask::Asker,
    flow::{Term, Terms},
    libraries::Arg,
};

/// What gives a library. What follows it is a function in there.
const OPENED: &[&str] = &[
    "ctypes.CDLL()",
    "ctypes.OleDLL()",
    "ctypes.PyDLL()",
    "ctypes.WinDLL()",
    "ctypes.cdll.LoadLibrary()",
    "ctypes.oledll.LoadLibrary()",
    "ctypes.pydll.LoadLibrary()",
    "ctypes.windll.LoadLibrary()",
    "ctypes.LibraryLoader().LoadLibrary()",
    "cffi.FFI().dlopen()",
    "cffi.FFI().verify()",
];
/// These have each library by its name, as in `ctypes.windll.bcrypt`.
const LOADERS: &[&str] = &[
    "ctypes.cdll.",
    "ctypes.oledll.",
    "ctypes.pydll.",
    "ctypes.windll.",
    "ctypes.LibraryLoader().",
];
/// What makes a function of C from `("MD5", library)`.
const PROTOTYPES: &[&str] = &[
    "ctypes.CFUNCTYPE()",
    "ctypes.PYFUNCTYPE()",
    "ctypes.WINFUNCTYPE()",
];
/// These have a compiler make a part of the program from C that is in a text.
const COMPILED: &[&str] = &["cffi.FFI().set_source", "cffi.FFI().verify"];
const IN_C: &str = "has a part in C that is compiled by cffi, which is not read";
const CHOSEN: &str =
    "calls functions of a C library for cryptography whose names are only known when it runs";
/// The names of libraries that have no other word for cryptography in them.
const NAMES: &[&str] = &["nettle", "hogweed", "oqs", "gcrypt", "mbedtls", "advapi32"];

/// Names of a library that are looked at to know what it is for.
const MAX_NAMES: usize = 64;

/// Whether this is a library in C, and not something in it.
pub(super) fn is_library(path: &str) -> bool {
    let loaded = LOADERS.iter().find_map(|start| path.strip_prefix(start));
    OPENED.contains(&path)
        || loaded.is_some_and(|name| !name.contains(['.', '(']) && name != "LoadLibrary")
}

/// Whether something is taken out of this by a name in brackets.
pub(super) fn has_items(path: &str) -> bool {
    is_library(path)
        || LOADERS
            .iter()
            .any(|start| start.strip_suffix('.') == Some(path))
}

pub(super) fn is_prototype(path: &str) -> bool {
    PROTOTYPES.contains(&path)
}

/// Whether `from ctypes import *` and its like give this name.
pub(super) fn is_listed(path: &str) -> bool {
    let is_start = |known: &&str| {
        let rest = known.strip_prefix(path);
        rest.is_some_and(|rest| rest.starts_with(['.', '(']))
    };
    path == "ctypes.util.find_library"
        || path.starts_with("ctypes.c_")
        || [OPENED, LOADERS, PROTOTYPES]
            .into_iter()
            .flatten()
            .any(is_start)
}

/// The library and the function that a path is made of.
fn split(path: &str) -> Option<(&str, &str)> {
    let (library, name) = path.rsplit_once('.')?;
    (is_library(library) && !name.contains('(')).then_some((library, name))
}

impl Asker<'_, '_> {
    /// A function in C is called, or handed on if there is no call. `from` is the
    /// call that gave the library. Says whether it was one.
    pub(super) fn foreign(
        &mut self,
        path: &str,
        from: Option<(u32, u32)>,
        call: Option<(u32, u32)>,
    ) -> bool {
        if COMPILED.contains(&path) && call.is_some() {
            self.missed(IN_C);
        }
        let Some((library, name)) = split(path) else {
            return false;
        };
        let (start, is_part) = match name.strip_suffix('*') {
            Some(start) => (start, true),
            None => (name, false),
        };
        let symbol = &*shortened(start, MAX_NAME);
        match function(start) {
            Some(Meaning::Uses(all)) => {
                for (algorithm, function) in all {
                    self.found(algorithm, function, symbol, Evidence::OwnCall);
                }
            }
            Some(Meaning::Tls(version)) => {
                self.place(tls(), None, symbol, Evidence::OwnCall, version);
            }
            Some(Meaning::Version(_)) => self.found(tls(), None, symbol, Evidence::OwnCall),
            Some(Meaning::Unread(what)) => self.missed(what),
            Some(Meaning::Later) => self.missed(LATER),
            Some(Meaning::Chooses(at, by)) => match call {
                Some(call) => self.chosen(call, usize::from(at), by, symbol),
                None => self.missed(LATER),
            },
            Some(Meaning::Control) => {}
            None if is_part && self.is_for_cryptography(library, from, 0, &mut { MAX_NAMES }) => {
                self.missed(CHOSEN)
            }
            None => {}
        }
        true
    }

    /// The algorithm is one of the arguments.
    fn chosen(&mut self, call: (u32, u32), at: usize, by: By, symbol: &str) {
        let mut terms = self.given(call, at);
        let (mut at, mut by) = (at, by);
        if by == By::NameAndMore {
            let is = |name: &str, terms: &Terms| matches!(terms[..], [Term::Text(text)] if self.program.names.text(text) == name);
            (at, by) = match () {
                () if is("EC", &terms) => (at + 1, By::Curve),
                () if is("RSA", &terms) => (at + 1, By::Bits("RSA")),
                () => (at, By::Name),
            };
            terms = self.given(call, at);
        }
        let mut is_told = false;
        let mut is_open = false;
        for term in terms.iter() {
            let known = match term {
                Term::Text(text) => by_argument(Err(self.program.names.text(*text)), by),
                Term::Bytes(_, said) => by_argument(Err(self.program.names.text(*said)), by),
                Term::Int(number) => by_argument(Ok(*number), by),
                _ => Vec::new(),
            };
            is_open |= known.is_empty();
            for (algorithm, function) in known {
                is_told = true;
                self.found(algorithm, function, symbol, Evidence::OwnCall);
            }
        }
        if let (By::Bits(name), false) = (by, is_told) {
            if let Some(algorithm) = named(name) {
                self.found(algorithm, Some("keygen"), symbol, Evidence::OwnCall);
            }
        }
        if is_open {
            self.missed(LATER);
        }
    }

    /// What this argument can be, without what only makes it a value of C, as in
    /// `ctypes.c_int(6)` and `ctypes.c_char_p("SHA256")`.
    fn given(&mut self, call: (u32, u32), at: usize) -> Terms {
        let open = || Terms::from(vec![Term::Open]);
        let terms = self.arg(call, Arg(at, "")).unwrap_or_else(open);
        let [Term::Library {
            path,
            from: Some(from),
        }] = terms[..]
        else {
            return terms;
        };
        match self.program.names.text(path).starts_with("ctypes.c_") {
            true => self.arg(from, Arg(0, "value")).unwrap_or_else(open),
            false => terms,
        }
    }

    /// Whether the name of the library says so.
    fn is_for_cryptography(
        &mut self,
        library: &str,
        from: Option<(u32, u32)>,
        depth: usize,
        left: &mut usize,
    ) -> bool {
        let is = |name: &str| {
            let name = name.rsplit(['/', '\\']).next().unwrap_or(name);
            let small = name.to_ascii_lowercase();
            settings::word(name.as_bytes()).is_some()
                || is_native(name)
                || NAMES.iter().any(|known| small.contains(known))
        };
        if LOADERS.iter().any(|start| library.starts_with(start)) && !library.ends_with("()") {
            return is(library);
        }
        let Some(from) = from.filter(|_| depth < 4) else {
            return false;
        };
        let terms = self.arg(from, Arg(0, "name"));
        for term in terms.iter().flat_map(|terms| terms.iter()) {
            if *left == 0 {
                return false;
            }
            *left -= 1;
            let is_one = match term {
                Term::Text(text) => is(self.program.names.text(*text)),
                // `ctypes.util.find_library("crypto")`
                Term::Library {
                    path,
                    from: Some(from),
                } => {
                    let path = self.program.names.text(*path).to_owned();
                    self.is_for_cryptography(&path, Some(*from), depth + 1, left)
                }
                _ => false,
            };
            if is_one {
                return true;
            }
        }
        false
    }
}
