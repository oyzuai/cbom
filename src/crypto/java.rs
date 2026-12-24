//! Java classes, from any language that compiles to them. The platform's
//! cryptography is asked for by name, `Cipher.getInstance("AES/GCM/NoPadding")`,
//! so what matters is which names can get to which call. Each method is followed
//! by itself (`flow`), and then the program as a whole (`program`).

mod class;
mod flow;
mod names;
mod parse;
mod program;
mod source;

pub(super) use source::read as source;

use super::{
    algorithms::{bouncy_castle, curve, named, size, tink, Algorithm},
    archives, name, shortened, Cryptography, Evidence, File, Occurrence, LIBRARY,
};
use crate::SPENT;
use class::{Class, Code, Constant, Member};
use flow::{follow, types, Call, Flow, Source, Value};
use names::{asked_of, choice, meaning, padding, says_enough};
use program::{Name, Part, Piece, Place, Program, Written, MAX_LENGTH};
use std::{
    cell::{Cell, OnceCell},
    collections::{BTreeMap, BTreeSet},
};

/// These contain every algorithm they offer, which says nothing about use.
const LIBRARIES: &[&str] = &[
    "org/bouncycastle/",
    "com/google/crypto/tink/",
    "org/conscrypt/",
];

const DAMAGED: &str = "is not a class that can be read";
const CURVE: &str = "Curve";
const CHOSEN_CURVE: &str = "a curve is chosen when it runs";
const CHOSEN: &str = "an algorithm is chosen when it runs";
const TEXT: &str = "Ljava/lang/String;";
const TEXTS: &str = "[Ljava/lang/String;";

/// Everything that has to wait until all classes are known.
#[derive(Default)]
pub(super) struct Later {
    program: Program,
    /// Calls that take a name from somewhere else.
    asks: Vec<Ask>,
    /// The classes that these are in.
    files: Vec<String>,
    /// Where names of algorithms are written.
    origins: Vec<Occurrence>,
    /// The call that the last one of these is for.
    last_call: Option<u32>,
    /// Names of algorithms that each archive's code has, for whatever is asked
    /// for a name that can't be told.
    choices: BTreeMap<String, BTreeSet<(Algorithm, Name, u32)>>,
    /// Archives with code that asks for a name that can't be told.
    open: BTreeSet<String>,
    /// Source, until all types are known.
    sources: source::Files,
}

struct Ask {
    /// The last part of the class that is asked.
    on: &'static str,
    from: Vec<Place>,
    parameters: BTreeSet<&'static str>,
    symbol: &'static str,
    /// The number of the class's path.
    file: usize,
}

const MAX_CHOICES: usize = 10_000;

pub(super) fn read(into: &mut Cryptography, file: &File) -> Result<(), &'static str> {
    let class = Class::read(file.bytes, file.budget);
    let class = class.ok_or(if file.budget.is_spent() {
        SPENT
    } else {
        DAMAGED
    })?;
    if LIBRARIES
        .iter()
        .any(|library| class.name.starts_with(library))
    {
        into.missed(file.path, LIBRARY);
        return Ok(());
    }
    let evidence = if into.is_dependency(file.path, class.name) {
        Evidence::DependencyCall
    } else {
        Evidence::OwnCall
    };
    let mut reader = Reading {
        file,
        class: &class,
        evidence,
        method: "",
        depth: Cell::new(0),
        recipes: OnceCell::new(),
    };
    reader.declare(&mut into.java.program);
    for method in &class.methods {
        let Some(code) = &method.code else { continue };
        reader.method = method.name;
        match follow(&class, code, method.is_static(), method.kind, file.budget) {
            Some(flow) => reader.method(into, method, code, &flow).ok_or(SPENT)?,
            None => into.missed(file.path, "has a method that could not be followed"),
        }
    }
    reader.choices(into);
    reader.classes(into);
    Ok(())
}

impl Cryptography {
    /// A jar in a jar holds a dependency. Classes that were copied into the
    /// project's own jar are told apart by the group of a known package.
    fn is_dependency(&self, path: &str, class: &str) -> bool {
        let nested = archives(path, &[".jar", ".war", ".ear"]) > 1;
        let class = class.replace('/', ".").to_lowercase();
        nested
            || self.packages.iter().any(|package| {
                let group = package.split_once(':').map(|(group, _)| group);
                group.is_some_and(|group| {
                    let rest = class.strip_prefix(group);
                    rest.is_some_and(|rest| rest.starts_with('.'))
                })
            })
    }
}

/// The archive a class is in.
fn archive(path: &str) -> &str {
    path.rsplit_once("!/").map_or("", |(archive, _)| archive)
}

/// What a call does with the name it is given.
struct Asked {
    on: &'static str,
    /// Which of its arguments the name is, with the object itself as the first.
    argument: usize,
    symbol: &'static str,
}

/// Whether a call is given the name of an algorithm.
fn asks(owner: &str, name: &str, kind: &str) -> Option<Asked> {
    const FACTORIES: &[(&str, &str, &str)] = &[
        ("javax/crypto/Cipher", "Cipher", "Cipher.getInstance"),
        ("javax/crypto/KEM", "KEM", "KEM.getInstance"),
        (
            "javax/crypto/KeyAgreement",
            "KeyAgreement",
            "KeyAgreement.getInstance",
        ),
        (
            "javax/crypto/KeyGenerator",
            "KeyGenerator",
            "KeyGenerator.getInstance",
        ),
        ("javax/crypto/Mac", "Mac", "Mac.getInstance"),
        (
            "javax/crypto/SecretKeyFactory",
            "SecretKeyFactory",
            "SecretKeyFactory.getInstance",
        ),
        (
            "javax/net/ssl/SSLContext",
            "SSLContext",
            "SSLContext.getInstance",
        ),
        (
            "java/security/KeyFactory",
            "KeyFactory",
            "KeyFactory.getInstance",
        ),
        (
            "java/security/KeyPairGenerator",
            "KeyPairGenerator",
            "KeyPairGenerator.getInstance",
        ),
        (
            "java/security/MessageDigest",
            "MessageDigest",
            "MessageDigest.getInstance",
        ),
        (
            "java/security/Signature",
            "Signature",
            "Signature.getInstance",
        ),
    ];
    // Others that take a name, by class and method.
    const OTHERS: &[(&str, &str, &str, &str)] = &[
        (
            "java/security/spec/ECGenParameterSpec",
            "<init>",
            CURVE,
            "ECGenParameterSpec",
        ),
        (
            "java/security/spec/NamedParameterSpec",
            "<init>",
            CURVE,
            "NamedParameterSpec",
        ),
        (
            "org/bouncycastle/operator/jcajce/JcaContentSignerBuilder",
            "<init>",
            "Signature",
            "JcaContentSignerBuilder",
        ),
        (
            "javax/net/ssl/SSLSocket",
            "setEnabledProtocols",
            "SSLContext",
            "SSLSocket.setEnabledProtocols",
        ),
        (
            "javax/net/ssl/SSLServerSocket",
            "setEnabledProtocols",
            "SSLContext",
            "SSLServerSocket.setEnabledProtocols",
        ),
        (
            "javax/net/ssl/SSLEngine",
            "setEnabledProtocols",
            "SSLContext",
            "SSLEngine.setEnabledProtocols",
        ),
        (
            "javax/net/ssl/SSLParameters",
            "setProtocols",
            "SSLContext",
            "SSLParameters.setProtocols",
        ),
    ];
    if name == "getInstance" && kind.starts_with("(Ljava/lang/String;") {
        let factory = FACTORIES.iter().find(|(class, ..)| *class == owner);
        return factory.map(|(_, on, symbol)| Asked {
            on,
            argument: 0,
            symbol,
        });
    }
    let other = OTHERS
        .iter()
        .find(|(class, method, ..)| (*class, *method) == (owner, name));
    let (.., on, symbol) = other?;
    let first = kind[1..].starts_with(TEXT) || kind[1..].starts_with(TEXTS);
    first.then_some(Asked {
        on,
        argument: 1,
        symbol,
    })
}

/// One name for a call, and what it means there. `None` if it means nothing.
fn uses(
    into: &mut Cryptography,
    on: &str,
    name: &str,
    parameters: &BTreeSet<&'static str>,
    at: &Occurrence,
) {
    let mut sizes: Vec<_> = parameters.iter().copied().map(Some).collect();
    if sizes.is_empty() {
        sizes.push(None);
    }
    for algorithm in meaning(on, name) {
        for size in &sizes {
            let function = on.ends_with("Generator").then_some("keygen");
            let finding = into.found(algorithm.with(*size), function, at.clone());
            if on == "Cipher" {
                finding.paddings.extend(padding(name));
            }
            if on == "SSLContext" {
                finding.versions.extend(version(name));
            }
        }
    }
}

/// The version that the name of a protocol says.
fn version(name: &str) -> Option<&'static str> {
    Some(match name {
        "SSLv3" => "SSL 3.0",
        "TLSv1" => "1.0",
        "TLSv1.1" => "1.1",
        "TLSv1.2" => "1.2",
        "TLSv1.3" => "1.3",
        _ => return None,
    })
}

/// Whether a text can only be the name of an algorithm or protocol.
fn is_name(text: &str) -> bool {
    text.len() < 64
        && (!choice(text).is_empty() || version(text).is_some() || matches!(text, "TLS" | "SSL"))
}

/// Whether a text can be a piece of such a name: `cipher + "/" + mode`.
fn is_piece(text: &str) -> bool {
    const PIECES: &[&str] = &[
        "128",
        "192",
        "224",
        "256",
        "384",
        "512",
        "CBC",
        "CCM",
        "CFB",
        "CFB8",
        "CTR",
        "EAX",
        "ECB",
        "GCM",
        "None",
        "NoPadding",
        "OFB",
        "PKCS1Padding",
        "PKCS5Padding",
        "PKCS7Padding",
        "SIC",
    ];
    PIECES.contains(&text)
        || curve(text).is_some()
        || text.len() < 64 && !meaning("Cipher", text).is_empty()
}

/// Methods that give back a text they were given, and which one. Some give back
/// something else if there is one, and those are open.
fn passes(owner: &str, name: &str, arguments: usize) -> Option<(usize, bool)> {
    Some(match (owner, name, arguments) {
        (
            "java/lang/String",
            "toString" | "trim" | "strip" | "intern" | "toUpperCase" | "toLowerCase",
            1..=2,
        )
        | ("java/lang/String", "valueOf", 1)
        | ("java/util/Objects", "requireNonNull", 1..=2)
        | ("java/util/Objects", "toString", 1)
        | ("java/lang/Object", "clone" | "toString", 1)
        | (TEXTS, "clone", 1) => (0, false),
        ("java/lang/System", "getProperty", 2)
        | ("java/util/Objects", "requireNonNullElse" | "toString", 2) => (1, true),
        ("java/util/Properties", "getProperty", 3) | ("java/util/Map", "getOrDefault", 3) => {
            (2, true)
        }
        _ => return None,
    })
}

/// Reads one class.
struct Reading<'a, 'b> {
    file: &'b File<'b>,
    class: &'b Class<'a>,
    evidence: Evidence,
    /// The method that is being read.
    method: &'a str,
    /// How many texts are being put together out of each other.
    depth: Cell<usize>,
    /// The parts of the class's texts that have marks for others in them.
    recipes: OnceCell<Vec<&'a str>>,
}

/// Texts that are put together out of others that are put together are followed
/// this far.
const MAX_DEPTH: usize = 4;
/// Real ones have three or five pieces.
const MAX_PIECES: usize = 32;

/// A text that is put together, and the place that stands for it.
struct Whole<'a> {
    place: Place,
    pieces: Vec<Section<'a>>,
}

/// A piece of such a text.
enum Section<'a> {
    Text(String),
    From(From<'a>),
}

/// Where in a method a name is written.
#[derive(Clone, Copy, Default)]
struct Spot {
    line: Option<u32>,
    /// The call it is for, where that gets more than one.
    call: Option<u32>,
}

impl Spot {
    fn of(line: Option<u32>) -> Self {
        Self { line, call: None }
    }
}

/// Where the texts of a value come from.
#[derive(Default)]
struct From<'a> {
    texts: BTreeSet<&'a str>,
    /// And whether each is an array.
    places: BTreeSet<(Place, bool)>,
    open: bool,
    /// Those of the places that are put together here, and what their pieces
    /// say by themselves.
    wholes: Vec<Whole<'a>>,
    parts: BTreeSet<&'a str>,
}

/// A method, and what is known of its arrays.
struct Followed<'a, 'b> {
    of: &'b Member<'a>,
    flow: &'b Flow<'a>,
    /// The types of its parameters, with the object itself as the first.
    parameters: Vec<&'a str>,
    /// Where arrays that were made here are given to, by where they were made.
    /// Others can put something into them there.
    given: BTreeMap<u32, BTreeSet<Place>>,
    /// Arrays that something unknown can write into.
    loose: BTreeSet<u32>,
}

impl<'a> Reading<'a, '_> {
    fn seen(&self, symbol: &str, line: Option<u32>) -> Occurrence {
        let class = name(self.class.name).replace('/', ".");
        let caller = match self.method {
            "" => class,
            method => format!("{class}.{}", name(method)),
        };
        Occurrence {
            evidence: self.evidence,
            location: self.file.path.to_owned(),
            line,
            symbol: symbol.to_owned(),
            caller: Some(caller),
            source: None,
        }
    }

    /// `None` when nothing more is kept.
    fn place(
        &self,
        program: &mut Program,
        (class, name, kind): (&str, &str, &str),
        part: Part,
    ) -> Option<Place> {
        let budget = self.file.budget;
        budget.spend(1 + (class.len() + name.len() + kind.len()) / 4)?;
        if program.is_full() {
            return None;
        }
        Some(Place {
            class: program.number(class),
            name: program.number(name),
            kind: program.number(kind),
            part,
        })
    }

    fn declare(&self, program: &mut Program) {
        if program.is_full() {
            return;
        }
        let class = program.number(self.class.name);
        let above = self.class.above.iter().map(|name| program.number(name));
        let above = above.collect();
        program.class(class, above);
        for member in self.class.fields.iter().chain(&self.class.methods) {
            let about_texts = ["String;", "CharSequence;", "Object;"]
                .iter()
                .any(|end| member.kind.contains(end));
            if about_texts && !program.is_full() {
                let (name, kind) = (program.number(member.name), program.number(member.kind));
                let is_field = !member.kind.starts_with('(');
                program.declare(class, name, kind, !is_field && member.is_open());
                // Whoever starts the program calls this one.
                if member.name == "main" && member.kind == "([Ljava/lang/String;)V" {
                    program.opens(Place {
                        class,
                        name,
                        kind,
                        part: Part::Parameter(0),
                    });
                }
            }
        }
        // A method that is passed on is called with who knows what.
        for constant in &self.class.constants {
            let Constant::Handle(member) = constant else {
                continue;
            };
            let Some((owner, name, kind)) = self.class.member(*member) else {
                continue;
            };
            // What makes it knows a part of what it gets, see `binds`.
            if self.is_inner(owner, name) {
                continue;
            }
            for (index, _) in texts_of(kind) {
                // It isn't known here whether there is an object before them.
                for index in [index, index + 1] {
                    let part = Part::Parameter(index);
                    let Some(place) = self.place(program, (owner, name, kind), part) else {
                        return;
                    };
                    program.opens(place);
                }
            }
        }
    }

    /// Whether a method is the body of a function without a name.
    fn is_inner(&self, owner: &str, name: &str) -> bool {
        owner == self.class.name && name.starts_with("lambda$")
    }

    /// The body of a function without a name gets what it uses of the method
    /// around it, and after that whatever it is called with.
    fn binds(
        &self,
        into: &mut Cryptography,
        method: &Followed<'a, '_>,
        call: &Call<'a>,
        spot: Spot,
    ) -> Option<()> {
        let given = self.class.binding(call.index).unwrap_or_default();
        self.file.budget.spend(given.len())?;
        for constant in given {
            let Constant::Handle(member) = self.class.get(*constant) else {
                continue;
            };
            let Some(inner) = self.class.member(member) else {
                continue;
            };
            if !self.is_inner(inner.0, inner.1) {
                continue;
            }
            self.file.budget.spend(inner.2.len())?;
            let methods = &self.class.methods;
            self.file.budget.spend(methods.len())?;
            let of = methods
                .iter()
                .find(|own| (own.name, own.kind) == (inner.1, inner.2));
            // The object itself is counted if there is one.
            let own = u16::from(of.is_some_and(|of| !of.is_static()));
            for (index, kind) in texts_of(inner.2) {
                let index = index + own;
                let program = &mut into.java.program;
                let Some(to) = self.place(program, inner, Part::Parameter(index)) else {
                    break;
                };
                match call.arguments.get(usize::from(index)) {
                    Some(value) => self.flows(into, method, value, (to, kind == TEXTS), spot),
                    None => program.opens(to),
                }
            }
        }
        Some(())
    }

    /// Everything a value can be, seen from outside of its method.
    fn from(
        &self,
        into: &mut Cryptography,
        method: &Followed<'a, '_>,
        value: &Value<'a>,
        spot: Spot,
    ) -> From<'a> {
        let mut from = self.of(&mut into.java.program, method, value);
        let parts = std::mem::take(&mut from.parts);
        for whole in std::mem::take(&mut from.wholes) {
            self.joins(into, whole, &parts, spot);
        }
        if from.open {
            from.texts.extend(parts);
        }
        from
    }

    fn of(&self, program: &mut Program, method: &Followed<'a, '_>, value: &Value<'a>) -> From<'a> {
        let mut from = From::default();
        let whole = self.sources(program, method, value, &mut from);
        from.open |= whole.is_none();
        from
    }

    /// Have the program put a text together, with the texts of its pieces
    /// written here.
    fn joins(&self, into: &mut Cryptography, whole: Whole<'a>, parts: &BTreeSet<&str>, spot: Spot) {
        if into.java.program.is_full() {
            return;
        }
        let write = |into: &mut Cryptography, texts: &BTreeSet<&str>| {
            let mut written = Vec::new();
            for text in texts {
                if let Some(origin) = self.origin(into, spot) {
                    written.push((into.java.program.number(text), origin));
                }
            }
            written
        };
        let mut pieces = Vec::new();
        for piece in whole.pieces {
            pieces.push(match piece {
                Section::Text(text) => Piece::Text(text.into()),
                Section::From(from) => {
                    for inner in from.wholes {
                        self.joins(into, inner, parts, spot);
                    }
                    let places = from.places.into_iter().map(|(place, _)| place);
                    Piece::Any(write(into, &from.texts), places.collect())
                }
            });
        }
        // Something in it has to say where it is written.
        pieces.push(Piece::Any(write(into, &BTreeSet::from([""])), Vec::new()));
        let otherwise = write(into, parts);
        into.java.program.joins(whole.place, pieces, otherwise);
    }

    /// `None` when that is too much work.
    fn sources(
        &self,
        program: &mut Program,
        method: &Followed<'a, '_>,
        value: &Value<'a>,
        from: &mut From<'a>,
    ) -> Option<()> {
        let budget = self.file.budget;
        let mut waiting: Vec<Source> = value.sources().collect();
        let mut seen = BTreeSet::new();
        budget.spend(waiting.len())?;
        while let Some(source) = waiting.pop() {
            if !seen.insert(source) {
                continue;
            }
            match source {
                Source::Nothing => {}
                Source::Unknown | Source::Number(_) => from.open = true,
                Source::Text(text) => {
                    from.texts.insert(text);
                }
                Source::Parameter(_) | Source::Field(..) => {
                    from.places.insert(self.held(program, method, source)?);
                }
                Source::Made(at) => {
                    let given = method.given.get(&at).into_iter().flatten();
                    from.places.extend(given.map(|place| (*place, false)));
                    from.open |= method.loose.contains(&at);
                    let items = method.flow.items.get(&at);
                    if let Some(items) = items {
                        let before = waiting.len();
                        waiting.extend(items.sources());
                        budget.spend(waiting.len() - before)?;
                    }
                    let Some(call) = method.flow.calls.get(&at) else {
                        from.open |= items.is_none();
                        continue;
                    };
                    if let Some(known) = self.put_together(method.flow, call) {
                        from.parts.extend(known);
                        match self.whole(program, method, at, call) {
                            Some(whole) => {
                                from.places.insert((whole.place, false));
                                from.wholes.push(whole);
                            }
                            None => from.open = true,
                        }
                        continue;
                    }
                    if call.owner.is_empty() {
                        from.open = true;
                        continue;
                    }
                    if let Some((index, open)) = passes(call.owner, call.name, call.arguments.len())
                    {
                        from.open |= open;
                        let before = waiting.len();
                        waiting.extend(call.arguments[index].sources());
                        budget.spend(waiting.len() - before)?;
                        continue;
                    }
                    from.places.insert(self.returned(program, call)?);
                }
            }
        }
        Some(())
    }

    /// A text that is put together out of pieces that can all be followed.
    fn whole(
        &self,
        program: &mut Program,
        method: &Followed<'a, '_>,
        at: u32,
        call: &Call<'a>,
    ) -> Option<Whole<'a>> {
        if self.depth.get() >= MAX_DEPTH {
            return None;
        }
        let pieces = if call.owner.is_empty() {
            self.recipe(call)?
        } else if call.name == "concat" {
            call.arguments.iter().cloned().map(Err).collect()
        } else {
            self.builder(method.flow, at, call)?
        };
        if pieces.len() > MAX_PIECES {
            return None;
        }
        self.depth.set(self.depth.get() + 1);
        let pieces = pieces.into_iter().map(|piece| match piece {
            Ok(text) => Some(Section::Text(text)),
            Err(value) => {
                if let Value::One(Source::Number(number)) = value {
                    return Some(Section::Text(number.to_string()));
                }
                let from = self.of(program, method, &value);
                (!from.open).then_some(Section::From(from))
            }
        });
        let pieces: Option<Vec<_>> = pieces.collect();
        self.depth.set(self.depth.get() - 1);
        let own = format!("{}+{at}", method.of.kind);
        let place = self.place(
            program,
            (self.class.name, method.of.name, &own),
            Part::Returned,
        )?;
        Some(Whole {
            place,
            pieces: pieces?,
        })
    }

    /// The pieces that newer compilers write as one text with marks in it.
    fn recipe(&self, call: &Call<'a>) -> Option<Vec<Result<String, Value<'a>>>> {
        if call.name != "makeConcatWithConstants" {
            return None;
        }
        let mut given = self.class.binding(call.index)?.iter().map(|constant| {
            match self.class.get(*constant) {
                Constant::String(text) => self.class.text(text),
                _ => None,
            }
        });
        let recipe = given.next()??;
        let mut arguments = call.arguments.iter();
        let mut pieces = Vec::new();
        let mut text = String::new();
        for c in recipe.chars() {
            // No name is as long, and few constants can make a very long text.
            if text.len() > MAX_LENGTH || pieces.len() > MAX_PIECES {
                return None;
            }
            match c {
                '\u{1}' => {
                    if !text.is_empty() {
                        pieces.push(Ok(std::mem::take(&mut text)));
                    }
                    pieces.push(Err(arguments.next()?.clone()));
                }
                '\u{2}' => text.push_str(given.next()??),
                _ => text.push(c),
            }
        }
        pieces.push(Ok(text));
        Some(pieces)
    }

    /// The pieces that a `StringBuilder` was given one after the other. `None`
    /// if something else could have been done with it.
    fn builder(
        &self,
        flow: &Flow<'a>,
        at: u32,
        call: &Call<'a>,
    ) -> Option<Vec<Result<String, Value<'a>>>> {
        self.file.budget.spend(flow.calls.len())?;
        let only = |value: &Value<'a>| match value {
            Value::One(source) => Some(*source),
            Value::Many(_) => None,
        };
        let mut chain = BTreeSet::from([at]);
        let mut pieces = Vec::new();
        let mut on = only(call.arguments.first()?)?;
        loop {
            let Source::Made(place) = on else {
                return None;
            };
            if !chain.insert(place) || chain.len() > MAX_PIECES + 2 {
                return None;
            }
            let Some(earlier) = flow.calls.get(&place) else {
                break;
            };
            if !is_builder(earlier) || earlier.name != "append" {
                return None;
            }
            let part = earlier.arguments.get(1)?;
            let kind = &earlier.kind[..earlier.kind.find(')')?];
            pieces.push(match (kind, part) {
                ("(C", Value::One(Source::Number(number))) => {
                    Ok(char::from_u32(u32::try_from(*number).ok()?)?.to_string())
                }
                ("(I" | "(Ljava/lang/String;" | "(Ljava/lang/Object;", _)
                | ("(Ljava/lang/CharSequence;", _) => Err(part.clone()),
                _ => return None,
            });
            on = only(earlier.arguments.first()?)?;
        }
        // The text itself is anyone's.
        let is_own = |made| made != at && chain.contains(&made);
        // Others can find it in a field or an array.
        let shared = flow.fields.values().chain(&flow.inside);
        for value in shared.chain(&flow.returned).chain(&flow.lost) {
            self.file.budget.spend(value.sources().count())?;
            let mut sources = value.sources();
            if sources.any(|source| matches!(source, Source::Made(made) if is_own(made))) {
                return None;
            }
        }
        // Whatever else has it could change it, except for what makes it.
        for (place, other) in &flow.calls {
            for (index, value) in other.arguments.iter().enumerate() {
                self.file.budget.spend(1)?;
                let has = value.sources().any(|source| match source {
                    Source::Made(made) => is_own(made),
                    _ => false,
                });
                if !has || chain.contains(place) {
                    continue;
                }
                if index > 0 || !is_builder(other) || other.name != "<init>" {
                    return None;
                }
                match other.kind {
                    "()V" | "(I)V" => {}
                    "(Ljava/lang/String;)V" => pieces.push(Err(other.arguments.get(1)?.clone())),
                    _ => return None,
                }
            }
        }
        pieces.reverse();
        Some(pieces)
    }

    /// The parts of a text that is put together when it runs which say by
    /// themselves what it names. `None` if it is another call.
    fn put_together(&self, flow: &Flow<'a>, call: &Call<'a>) -> Option<Vec<&'a str>> {
        if call.owner.is_empty() {
            // The text has a mark for each part that comes later. Which text is
            // meant is left out here, since few classes have more than one.
            return (call.name == "makeConcatWithConstants").then(|| {
                let recipes = self.recipes.get_or_init(|| self.recipes());
                // Whoever has nothing left to spend says so by itself.
                let is_paid = self.file.budget.spend(recipes.len()).is_some();
                recipes.iter().copied().filter(|_| is_paid).collect()
            });
        }
        if (call.owner, call.name) == ("java/lang/String", "concat") {
            return Some(Vec::new());
        }
        if !is_builder(call) || call.name != "toString" {
            return None;
        }
        // From the last part back to the first.
        let (mut call, mut parts) = (call, Vec::new());
        for _ in 0..100 {
            if let Some(part) = call.arguments.get(1).filter(|_| call.name == "append") {
                // They are looked at twice, one by one.
                if self.file.budget.spend(part.sources().count() * 4).is_none() {
                    break;
                }
                parts.extend(part.sources().filter_map(|source| match source {
                    Source::Text(text) if says_enough(text) => Some(text),
                    _ => None,
                }));
            }
            let before = call.arguments.first().and_then(|on| on.sources().next());
            let Some(Source::Made(at)) = before else {
                break;
            };
            match flow.calls.get(&at).filter(|earlier| is_builder(earlier)) {
                Some(earlier) => call = earlier,
                None => break,
            }
        }
        Some(parts)
    }

    fn recipes(&self) -> Vec<&'a str> {
        let constants = &self.class.constants;
        if self.file.budget.spend(constants.len()).is_none() {
            return Vec::new();
        }
        let texts = constants.iter().filter_map(|constant| match constant {
            Constant::String(text) => self.class.text(*text),
            _ => None,
        });
        let parts = texts.filter(|text| text.len() < 200 && text.contains('\u{1}'));
        parts
            .flat_map(|text| text.split('\u{1}'))
            .filter(|part| says_enough(part))
            .collect()
    }

    /// The place of a parameter or a field, and whether it is an array.
    fn held(
        &self,
        program: &mut Program,
        method: &Followed<'a, '_>,
        source: Source<'a>,
    ) -> Option<(Place, bool)> {
        match source {
            Source::Parameter(index) => {
                let own = (self.class.name, method.of.name, method.of.kind);
                let place = self.place(program, own, Part::Parameter(index))?;
                let kind = method.parameters.get(usize::from(index));
                Some((place, kind == Some(&TEXTS)))
            }
            Source::Field(class, name, kind) => {
                let place = self.place(program, (class, name, kind), Part::Field)?;
                Some((place, kind == TEXTS))
            }
            _ => None,
        }
    }

    /// The place of what a call gives back, and whether it is an array.
    fn returned(&self, program: &mut Program, call: &Call) -> Option<(Place, bool)> {
        let of = (call.owner, call.name, call.kind);
        let place = self.place(program, of, Part::Returned)?;
        Some((place, call.kind.ends_with(")[Ljava/lang/String;")))
    }

    /// The parameters of a call that get texts, or arrays of them.
    fn given(&self, program: &mut Program, call: &Call<'a>) -> Option<Vec<(usize, Place, bool)>> {
        self.file.budget.spend(1 + call.kind.len() / 4)?;
        // The types leave out the object itself.
        let offset = call.arguments.len() - types(call.kind).map_or(0, |(all, _)| all.len());
        let mut given = Vec::new();
        for (index, kind) in texts_of(call.kind) {
            let index = index + u16::try_from(offset).ok()?;
            let of = (call.owner, call.name, call.kind);
            let place = self.place(program, of, Part::Parameter(index))?;
            given.push((usize::from(index), place, kind == TEXTS));
        }
        Some(given)
    }

    /// `None` when it is too much work.
    fn method(
        &self,
        into: &mut Cryptography,
        of: &Member<'a>,
        code: &Code,
        flow: &Flow<'a>,
    ) -> Option<()> {
        let budget = self.file.budget;
        budget.spend(of.kind.len())?;
        let (parameters, back) = types(of.kind)?;
        let own = (!of.is_static()).then_some("L;");
        let mut method = Followed {
            of,
            flow,
            parameters: own.into_iter().chain(parameters).collect(),
            given: BTreeMap::new(),
            loose: BTreeSet::new(),
        };
        self.arrays(into, &mut method)?;
        let method = method;
        let parameters = parameters_of(flow);
        let line = |at: u32| line(code, at);
        for (at, call) in &flow.calls {
            if into.java.program.is_full() {
                break;
            }
            budget.spend(1 + self.file.path.len() / 16)?;
            if call.owner.is_empty() {
                self.binds(into, &method, call, Spot::of(line(*at)))?;
                // It makes an object for an interface, with one method.
                let made = call.kind.rsplit_once(")L").map(|(_, made)| made);
                if let Some(made) = made.and_then(|made| made.strip_suffix(';')) {
                    let program = &mut into.java.program;
                    let (class, name) = (program.number(made), program.number(call.name));
                    program.made_later(class, name);
                }
                continue;
            }
            if let Some(asked) = asks(call.owner, call.name, call.kind) {
                let value = &call.arguments[asked.argument];
                let from = self.from(into, &method, value, Spot::of(line(*at)));
                // One that is written here is told with what it is for.
                if asked.on == CURVE && from.places.is_empty() && !from.open {
                    let is_curve = |text: &&str| curve(text).is_some();
                    if from.texts.iter().all(is_curve) {
                        continue;
                    }
                }
                let parameters = parameters.get(at).cloned().unwrap_or_default();
                let at = self.seen(asked.symbol, line(*at));
                let texts: Vec<_> = from.texts.into_iter().collect();
                let places = from.places.into_iter().map(|(place, _)| place).collect();
                ask(into, &asked, (&texts, places, from.open), parameters, &at);
                continue;
            }
            if is_platform(call.owner) {
                continue;
            }
            let given = self.given(&mut into.java.program, call)?;
            let spot = Spot {
                line: line(*at),
                call: (given.len() > 1).then_some(*at),
            };
            for (index, to, is_array) in given {
                let value = &call.arguments[index];
                self.flows(into, &method, value, (to, is_array), spot);
            }
        }
        for ((class, name, kind), value) in &flow.fields {
            budget.spend(1 + self.file.path.len() / 16)?;
            if is_text(kind) {
                let program = &mut into.java.program;
                let Some(to) = self.place(program, (class, name, kind), Part::Field) else {
                    break;
                };
                self.flows(into, &method, value, (to, *kind == TEXTS), Spot::default());
            }
        }
        self.puts(into, &method);
        if let Some(value) = flow.returned.as_ref().filter(|_| is_text(back)) {
            let own = (self.class.name, of.name, of.kind);
            if let Some(to) = self.place(&mut into.java.program, own, Part::Returned) {
                self.flows(into, &method, value, (to, back == TEXTS), Spot::default());
            }
        }
        (!budget.is_spent()).then_some(())
    }

    /// See who else has the arrays of a method, and can put something into them.
    fn arrays(&self, into: &mut Cryptography, method: &mut Followed<'a, '_>) -> Option<()> {
        let program = &mut into.java.program;
        let flow = method.flow;
        let mut give = |value: &Value, place: Place| {
            self.file.budget.spend(value.sources().count())?;
            for source in value.sources() {
                if let Source::Made(at) = source {
                    method.given.entry(at).or_default().insert(place.put());
                }
            }
            Some(())
        };
        let mut loose = Vec::new();
        // An array in another array, or in anything else that isn't known for one,
        // is where others can find it.
        loose.extend(&flow.inside);
        let returns = types(method.of.kind).map_or("", |(_, back)| back);
        loose.extend(flow.returned.iter().filter(|_| hides_array(returns)));
        let others = flow.fields.iter();
        loose.extend(
            others
                .filter(|((.., kind), _)| hides_array(kind))
                .map(|(_, value)| value),
        );
        let views = self.views(flow)?;
        for (at, call) in &flow.calls {
            if call.owner.is_empty() || program.is_full() {
                continue;
            }
            if is_platform(call.owner) {
                if !only_reads(call) && !views.contains(at) {
                    loose.extend(&call.arguments);
                }
                continue;
            }
            for (index, place, is_array) in self.given(program, call)? {
                if is_array {
                    give(&call.arguments[index], place)?;
                }
            }
            // What gets it as something else can still know it for an array.
            let kinds = types(call.kind).map_or(Vec::new(), |(kinds, _)| kinds);
            let own = call.arguments.len() - kinds.len();
            for (kind, value) in kinds.iter().zip(&call.arguments[own..]) {
                if hides_array(kind) {
                    loose.push(value);
                }
            }
        }
        for ((class, name, kind), value) in &flow.fields {
            if program.is_full() {
                break;
            }
            if *kind == TEXTS {
                give(
                    value,
                    self.place(program, (class, name, kind), Part::Field)?,
                )?;
            }
        }
        for value in loose {
            self.file.budget.spend(value.sources().count())?;
            for source in value.sources() {
                match source {
                    Source::Made(at) => {
                        // What a call gives back is a text, unless it says so.
                        let call = flow.calls.get(&at);
                        if call.is_none_or(|call| call.kind.contains(")[")) {
                            method.loose.insert(at);
                        }
                    }
                    Source::Parameter(_) | Source::Field(..) if !program.is_full() => {
                        let (place, is_array) = self.held(program, method, source)?;
                        if is_array {
                            program.opens(place);
                            program.opens(place.put());
                        }
                    }
                    _ => {}
                }
            }
        }
        Some(())
    }

    /// Lists that are made of an array and only read. What is written into any
    /// other is written into its array.
    fn views(&self, flow: &Flow<'a>) -> Option<BTreeSet<u32>> {
        let made = flow
            .calls
            .iter()
            .filter(|(_, call)| (call.owner, call.name) == ("java/util/Arrays", "asList"));
        let mut views: BTreeSet<u32> = made.map(|(at, _)| *at).collect();
        if views.is_empty() {
            return Some(views);
        }
        let mut lose = |value: &Value| {
            self.file.budget.spend(value.sources().count())?;
            for source in value.sources() {
                if let Source::Made(at) = source {
                    views.remove(&at);
                }
            }
            Some(())
        };
        for call in flow.calls.values() {
            for (index, value) in call.arguments.iter().enumerate() {
                if !reads_list(call, index) {
                    lose(value)?;
                }
            }
        }
        for value in flow
            .fields
            .values()
            .chain(&flow.inside)
            .chain(&flow.returned)
        {
            lose(value)?;
        }
        Some(views)
    }

    /// What the method puts into arrays that others have too.
    fn puts(&self, into: &mut Cryptography, method: &Followed<'a, '_>) {
        let mut puts = Vec::new();
        for (array, value) in &method.flow.puts {
            let to = self.held(&mut into.java.program, method, *array);
            puts.extend(to.map(|to| (to, value)));
        }
        for (at, value) in &method.flow.items {
            let Some(call) = method.flow.calls.get(at) else {
                continue;
            };
            match passes(call.owner, call.name, call.arguments.len()) {
                // It has the array that it gives back from somewhere else.
                Some((index, _)) if call.name != "clone" => {
                    let from = self.from(into, method, &call.arguments[index], Spot::default());
                    puts.extend(from.places.into_iter().map(|to| (to, value)));
                }
                Some(_) => {}
                None if is_platform(call.owner) => {}
                None => {
                    let to = self.returned(&mut into.java.program, call);
                    puts.extend(to.map(|to| (to, value)));
                }
            }
        }
        for ((place, is_array), value) in puts {
            if is_array {
                self.flows(into, method, value, (place, false), Spot::default());
                self.flows(into, method, value, (place.put(), false), Spot::default());
            }
        }
        if let Some(value) = &method.flow.lost {
            let from = self.from(into, method, value, Spot::default());
            if from.texts.iter().any(|text| is_name(text)) {
                chosen(into, self.file.path);
            }
        }
    }

    /// A value gets to a place outside of its method, which can be an array.
    fn flows(
        &self,
        into: &mut Cryptography,
        method: &Followed<'a, '_>,
        value: &Value<'a>,
        (to, is_array): (Place, bool),
        spot: Spot,
    ) {
        if into.java.program.is_full() {
            return;
        }
        let from = self.from(into, method, value, spot);
        for (place, was_array) in from.places {
            let program = &mut into.java.program;
            program.flows(place, to);
            if is_array && was_array {
                // Both have the same array.
                program.flows(to.put(), place);
                program.flows(to.put(), place.put());
            }
        }
        let mut open = from.open;
        for text in from.texts {
            if !is_name(text) && !is_piece(text) {
                open = true;
                continue;
            }
            if let Some(origin) = self.origin(into, spot) {
                let text = into.java.program.number(text);
                into.java.program.writes((text, origin), to);
            }
        }
        if open {
            into.java.program.opens(to);
        }
    }

    /// A number for where the names in this method are written.
    fn origin(&self, into: &mut Cryptography, spot: Spot) -> Option<u32> {
        let seen = self.seen("", spot.line);
        // Names in one line that are for different calls don't belong together.
        let is_other = spot.call.is_some() && spot.call != into.java.last_call;
        if is_other || into.java.origins.last() != Some(&seen) {
            let size = seen.location.len() + seen.caller.as_ref().map_or(0, String::len);
            if !into.keep(size + size_of::<Occurrence>()) {
                into.missed(self.file.path, super::MORE_PLACES);
                return None;
            }
            into.java.origins.push(seen);
            into.java.last_call = spot.call;
        }
        u32::try_from(into.java.origins.len() - 1).ok()
    }

    /// Texts that something else in the archive can take for a name.
    fn choices(&mut self, into: &mut Cryptography) {
        self.method = "";
        for constant in &self.class.constants {
            let Constant::String(text) = constant else {
                continue;
            };
            let Some(text) = self.class.text(*text).filter(|text| text.len() < 64) else {
                continue;
            };
            for algorithm in choice(text) {
                let archive = archive(self.file.path);
                let known = into.java.choices.get(archive).map_or(0, BTreeSet::len);
                if known >= MAX_CHOICES || !into.keep(archive.len() + 32) {
                    into.missed(self.file.path, "names more algorithms than are listed");
                    return;
                }
                if let Some(origin) = self.origin(into, Spot::default()) {
                    let text = into.java.program.number(text);
                    let choices = into.java.choices.entry(archive.to_owned()).or_default();
                    choices.insert((algorithm, text, origin));
                }
            }
        }
    }

    /// The classes of Bouncy Castle and Tink are algorithms by themselves.
    fn classes(&self, into: &mut Cryptography) {
        for constant in &self.class.constants {
            let Constant::Class(name) = constant else {
                continue;
            };
            let Some(name) = self.class.text(*name) else {
                continue;
            };
            let last = name.rsplit('/').next().unwrap_or(name);
            if let Some((algorithm, function)) = by_class(name) {
                into.found(algorithm, function, self.seen(last, None));
            }
        }
    }
}

/// See to a call that takes a name: what is known of it by now, and what has to
/// wait until all is known. It is given these texts, whatever is in these places,
/// and maybe something else.
fn ask(
    into: &mut Cryptography,
    asked: &Asked,
    (texts, places, open): (&[&str], Vec<Place>, bool),
    parameters: BTreeSet<&'static str>,
    at: &Occurrence,
) {
    let path = &at.location;
    for text in texts {
        if is_unknown(asked.on, text) {
            into.missed(path, not_known(text));
        } else {
            uses(into, asked.on, text, &parameters, at);
        }
    }
    if places.is_empty() && !open && !texts.is_empty() {
        return;
    }
    let mut size = places.len() * size_of::<Place>() + size_of::<Ask>();
    let is_new = into.java.files.last() != Some(path);
    if is_new {
        size += path.len();
    }
    let is_kept = !places.is_empty() && into.keep(size);
    if open || !is_kept {
        match asked.on {
            CURVE => into.missed(path, CHOSEN_CURVE),
            _ => chosen(into, path),
        }
    }
    if !is_kept {
        return;
    }
    if is_new {
        into.java.files.push(path.clone());
    }
    into.java.asks.push(Ask {
        on: asked.on,
        from: places,
        parameters,
        symbol: asked.symbol,
        file: into.java.files.len() - 1,
    });
}

fn chosen(into: &mut Cryptography, path: &str) {
    into.missed(path, CHOSEN);
    let archive = archive(path);
    if !into.java.open.contains(archive) && into.keep(archive.len()) {
        into.java.open.insert(archive.to_owned());
    }
}

/// The classes of some libraries are algorithms by themselves.
fn by_class(name: &str) -> Option<(Algorithm, Option<&'static str>)> {
    let last = name.rsplit('/').next().unwrap_or(name);
    if name.starts_with("org/bouncycastle/") {
        bouncy_castle(last)
    } else if name.starts_with("com/google/crypto/tink/") {
        tink(last)
    } else if name.ends_with("/BCryptPasswordEncoder") || name == "org/mindrot/jbcrypt/BCrypt" {
        named("bcrypt").map(|algorithm| (algorithm, None))
    } else {
        None
    }
}

/// Real names are short, and longer ones are only named as not known.
fn is_unknown(on: &str, name: &str) -> bool {
    name.len() > 200 || meaning(on, name).is_empty()
}

fn not_known(name: &str) -> String {
    let name = shortened(name, 200);
    format!("asks for {name:?}, which is not a known algorithm")
}

fn is_text(kind: &str) -> bool {
    matches!(
        kind,
        TEXT | TEXTS | "Ljava/lang/CharSequence;" | "Ljava/lang/Object;"
    )
}

fn is_builder(call: &Call) -> bool {
    matches!(
        call.owner,
        "java/lang/StringBuilder" | "java/lang/StringBuffer"
    )
}

/// The parameters that are texts, by their place among all.
fn texts_of(kind: &str) -> Vec<(u16, &str)> {
    let parameters = types(kind).map(|(parameters, _)| parameters);
    let all = (0..).zip(parameters.into_iter().flatten());
    all.filter(|(_, kind)| is_text(kind)).collect()
}

/// Whether something of this type can be an array of texts without saying so.
fn hides_array(kind: &str) -> bool {
    matches!(
        kind,
        "Ljava/lang/Object;" | "Ljava/lang/Cloneable;" | "Ljava/io/Serializable;"
    ) || kind.starts_with('[') && kind != TEXTS
}

/// The platform's methods that don't write into an array they are given, or
/// whose writing is followed (`Run::puts_into`), and that don't keep it. What
/// isn't here is taken to do anything with it.
fn only_reads(call: &Call) -> bool {
    if call.owner.starts_with("java/util/")
        && matches!(call.name, "of" | "ofEntries" | "equals" | "deepEquals")
    {
        return true;
    }
    if call.owner.starts_with("javax/net/ssl/") || call.name == "getInstance" {
        return true;
    }
    match call.owner {
        "java/lang/String" | "java/lang/StringBuilder" | "java/lang/StringBuffer" => true,
        "java/lang/System" => matches!(call.name, "arraycopy" | "identityHashCode"),
        "java/lang/reflect/Array" => matches!(call.name, "get" | "getLength" | "set"),
        "java/util/Arrays" => call.name != "asList",
        "java/util/Objects" => true,
        "java/util/stream/Stream" => call.name == "of",
        "java/util/Collections" => call.name == "addAll",
        "java/io/PrintStream" => matches!(call.name, "print" | "println" | "printf" | "format"),
        "java/lang/Object" => matches!(call.name, "clone" | "equals" | "hashCode" | "getClass"),
        TEXTS => call.name == "clone",
        _ => matches!(call.name, "toArray" | "copyInto"),
    }
}

/// Whether a call only reads the list that it has as this argument.
fn reads_list(call: &Call, index: usize) -> bool {
    if index == 0 {
        return is_platform(call.owner)
            && matches!(
                call.name,
                "contains"
                    | "containsAll"
                    | "equals"
                    | "forEach"
                    | "get"
                    | "hashCode"
                    | "indexOf"
                    | "isEmpty"
                    | "lastIndexOf"
                    | "size"
                    | "stream"
                    | "toArray"
                    | "toString"
            );
    }
    // These copy it.
    call.owner.starts_with("java/util/")
        && matches!(call.name, "<init>" | "addAll" | "containsAll" | "copyOf")
}

/// Nothing of the platform keeps a name and gives it back later.
fn is_platform(class: &str) -> bool {
    ["java/", "javax/", "kotlin/", "scala/"]
        .iter()
        .any(|platform| class.starts_with(platform))
}

/// The line of the source that a place in the code is from.
fn line(code: &Code, at: u32) -> Option<u32> {
    let after = code
        .lines
        .partition_point(|(start, _)| u32::from(*start) <= at);
    let (_, line) = code.lines.get(after.checked_sub(1)?)?;
    Some((*line).into())
}

/// The sizes and curves that are set on what each call made.
fn parameters_of(flow: &Flow) -> BTreeMap<u32, BTreeSet<&'static str>> {
    let mut found: BTreeMap<u32, BTreeSet<&'static str>> = BTreeMap::new();
    // Curves and sizes that are objects of their own.
    let mut objects: BTreeMap<u32, BTreeSet<&'static str>> = BTreeMap::new();
    let made = |value: &Value| -> Vec<u32> {
        let places = value.sources().filter_map(|source| match source {
            Source::Made(at) => Some(at),
            _ => None,
        });
        places.collect()
    };
    let sizes = |value: &Value| -> BTreeSet<&'static str> {
        let known = value.sources().filter_map(|source| match source {
            Source::Number(number) => size(number),
            Source::Text(text) => curve(text),
            _ => None,
        });
        known.collect()
    };
    for call in flow.calls.values() {
        let known = matches!(
            call.owner,
            "java/security/spec/ECGenParameterSpec" | "java/security/spec/RSAKeyGenParameterSpec"
        );
        if known && call.name == "<init>" && call.arguments.len() > 1 {
            for at in made(&call.arguments[0]) {
                objects
                    .entry(at)
                    .or_default()
                    .extend(sizes(&call.arguments[1]));
            }
        }
    }
    for call in flow.calls.values() {
        let sets = matches!(
            (call.owner, call.name),
            ("java/security/KeyPairGenerator", "initialize")
                | ("javax/crypto/KeyGenerator", "init")
        );
        if !sets || call.arguments.len() < 2 {
            continue;
        }
        let mut all = sizes(&call.arguments[1]);
        for object in made(&call.arguments[1]) {
            all.extend(objects.get(&object).into_iter().flatten());
        }
        for at in made(&call.arguments[0]) {
            found.entry(at).or_default().extend(&all);
        }
    }
    found
}

/// Once all classes are known, see which names get to the calls that take one.
pub(super) fn finish(into: &mut Cryptography) {
    source::follow(into);
    let later = std::mem::take(&mut into.java);
    let mut followed = later.program.follow();
    let mut open = later.open;
    // Some libraries send every name through one method that can call any of
    // Java's classes. Which of them gets it can't be told there.
    let mut asked: BTreeMap<Written, BTreeSet<&str>> = BTreeMap::new();
    for ask in &later.asks {
        for place in &ask.from {
            let written = followed.texts(*place).written;
            // What is too much here is too much below as well, and is open there.
            if followed.spend(written.len()).is_none() {
                break;
            }
            for written in written {
                asked.entry(written).or_default().insert(ask.on);
            }
        }
    }
    asked.retain(|_, classes| classes.len() > 2);
    for ask in &later.asks {
        let file = &later.files[ask.file];
        let (mut is_open, mut is_unclear) = (false, false);
        for place in &ask.from {
            let texts = followed.texts(*place);
            is_open |= texts.open;
            for written in texts.written {
                let (text, origin) = written;
                // Each is written down with its whole path.
                let origin = &later.origins[origin as usize];
                if followed.spend(64 + origin.location.len()).is_none() {
                    is_open = true;
                    break;
                }
                let at = Occurrence {
                    symbol: ask.symbol.to_owned(),
                    ..origin.clone()
                };
                let name = followed.name(text).to_owned();
                let name = &*name;
                if followed.spend(name.len()).is_none() {
                    is_open = true;
                    break;
                }
                match asked.get(&written) {
                    None if is_unknown(ask.on, name) => into.missed(file, not_known(name)),
                    None => uses(into, ask.on, name, &ask.parameters, &at),
                    Some(classes) => {
                        let likely = asked_of(name).unwrap_or(ask.on);
                        let is_told = likely != ask.on && classes.contains(likely);
                        if !is_told && is_unknown(likely, name) {
                            into.missed(file, not_known(name));
                            continue;
                        }
                        if !is_told {
                            uses(into, likely, name, &BTreeSet::new(), &at);
                        }
                        // It means something else to this class: `RSA` is a key
                        // to most, and an encryption to `Cipher`.
                        if meaning(ask.on, name)
                            .iter()
                            .any(|other| !meaning(likely, name).contains(other))
                        {
                            let at = Occurrence {
                                evidence: Evidence::LibraryName,
                                ..at
                            };
                            uses(into, ask.on, name, &BTreeSet::new(), &at);
                            is_unclear = true;
                        }
                    }
                }
            }
        }
        if is_open || is_unclear {
            let reason = if ask.on == CURVE {
                CHOSEN_CURVE
            } else {
                CHOSEN
            };
            into.missed(file, reason);
        }
        if is_open && ask.on != CURVE {
            open.insert(archive(file).to_owned());
        }
    }
    // The names in the same archive are what such a call can be given. They are
    // there, and their use isn't shown.
    for (algorithm, text, origin) in open
        .iter()
        .filter_map(|archive| later.choices.get(archive))
        .flatten()
    {
        let place = Occurrence {
            evidence: Evidence::LibraryName,
            symbol: format!("\"{}\"", later.program.name(*text)),
            ..later.origins[*origin as usize].clone()
        };
        into.found(*algorithm, None, place);
    }
}
