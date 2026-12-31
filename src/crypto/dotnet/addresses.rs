//! Where the addresses that a .NET program connects to come from. `HttpClient`
//! names nothing of cryptography, and uses TLS if its address starts with
//! `https:`. Each address is followed from where it is written, through
//! variables, fields and methods of the assembly, to the call that opens it.

use super::{
    super::address::{of, Address},
    commands::{Kind, Notes, Text, INTERACTION},
    step_at, u32_at, Assembly, Member, MEMBER, METHOD,
};
use crate::{crypto::settings::Start, Budget};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    rc::Rc,
};

/// What a value can be, as bits, since it can be more than one of them.
const TLS: u8 = 1;
const PLAIN: u8 = 2;
const OPEN: u8 = 4;
/// A text that says nothing by itself, but may begin an address: `http`.
const WORD: u8 = 8;
/// `https`, as in `new UriBuilder("https", host)`.
const SCHEME: u8 = 16;
/// It begins with what `Format` puts there: `{0}://…`.
const HOLE: u8 = 32;
/// It has no scheme, so what it is relative to decides: `/items`.
const REST: u8 = 64;

/// More places than this for one value are as good as any.
const MAX_PLACES: usize = 16;
/// Compilers rarely make this deeper than ten.
const MAX_STACK: usize = 1 << 10;
/// Methods that take more are told as not known. People write under a hundred.
const MAX_ARGUMENTS: usize = 1 << 10;
/// How much may be remembered of one assembly: places, ways between them, and
/// what is on the stack where jumps lead to.
const MAX_KEPT: usize = 1 << 21;

/// Which argument of a call is an address that it opens. The object itself is
/// the first. A name with a star is the start of several.
const OPENS: &[(&str, &str, &[&str], usize)] = &[
    ("Flurl.Http", "FlurlClient", &[".ctor"], 1),
    ("Flurl.Http", "GeneratedExtensions", FLURL, 0),
    ("Grpc.Net.Client", "GrpcChannel", &["ForAddress"], 0),
    (
        "Microsoft.AspNetCore.SignalR.Client",
        "HubConnectionBuilderHttpExtensions",
        &["WithUrl"],
        1,
    ),
    ("Refit", "RestService", &["For"], 0),
    ("RestSharp", "RestClient", &[".ctor"], 1),
    ("RestSharp", "RestClientOptions", &[".ctor"], 1),
    ("System.Net", "WebClient", WEB_CLIENT, 1),
    ("System.Net", "WebRequest", &["Create*"], 0),
    ("System.Net.Http", "HttpClient", HTTP_CLIENT, 1),
    ("System.Net.Http", "HttpRequestMessage", &[".ctor"], 2),
    (
        "System.Net.Http",
        "HttpRequestMessage",
        &["set_RequestUri"],
        1,
    ),
    (
        "System.Net.Http.Json",
        "HttpClientJsonExtensions",
        &["*"],
        1,
    ),
    (
        "System.Net.WebSockets",
        "ClientWebSocket",
        &["ConnectAsync"],
        1,
    ),
];
const FLURL: &[&str] = &[
    "Delete*",
    "Download*",
    "Get*",
    "Head*",
    "Options*",
    "Patch*",
    "Post*",
    "Put*",
    "Send*",
];
const HTTP_CLIENT: &[&str] = &[
    "Delete*",
    "Get*",
    "Patch*",
    "Post*",
    "Put*",
    "set_BaseAddress",
];
const WEB_CLIENT: &[&str] = &["Download*", "Open*", "Upload*", "set_BaseAddress"];

/// Methods that only they have, whatever type the source doesn't tell.
const CLIENT: &[&str] = &[
    "GetByteArrayAsync",
    "GetStreamAsync",
    "GetStringAsync",
    "set_BaseAddress",
];
const JSON: &[&str] = &[
    "DeleteFromJsonAsync",
    "GetFromJsonAsync",
    "PatchAsJsonAsync",
    "PostAsJsonAsync",
    "PutAsJsonAsync",
];
const FLURL_JSON: &[&str] = &[
    "GetJsonAsync",
    "PatchJsonAsync",
    "PostJsonAsync",
    "PutJsonAsync",
];

/// Whether source with this name in it may connect to something.
pub(super) fn is_telling(name: &str) -> bool {
    matches!(
        name,
        "BaseAddress" | "FtpWebRequest" | "HttpWebRequest" | "HubConnectionBuilder"
    ) || [CLIENT, JSON, FLURL_JSON]
        .iter()
        .any(|all| all.contains(&name))
        || OPENS.iter().any(|(_, kind, ..)| *kind == name)
}

/// The argument of a method of others that is an address it opens.
pub(super) fn opened(namespace: &str, kind: &str, name: &str) -> Option<usize> {
    let is = |known: &str| match known.strip_suffix('*') {
        Some(start) => name.starts_with(start) && name != ".ctor",
        None => name == known,
    };
    OPENS
        .iter()
        .find(|(space, of, names, _)| {
            *space == namespace && *of == kind && names.iter().any(|known| is(known))
        })
        .map(|(.., argument)| *argument)
}

/// Whether something that isn't known sounds like it connects to what it is
/// made with.
pub(super) fn may_connect(kind: &str) -> bool {
    ["Client", "Channel", "Connection", "Service"]
        .iter()
        .any(|end| kind.ends_with(end))
}

fn is_client(member: &Member) -> bool {
    member.name == ".ctor"
        && may_connect(&member.kind)
        && opened(&member.namespace, &member.kind, ".ctor").is_none()
}

/// The same for source, which doesn't always say where something is from, and
/// has extensions as if they were the type's own.
pub(super) fn opened_by(kind: &str, name: &str) -> Option<usize> {
    let (space, kind) = match kind {
        "HttpClient" if name.ends_with("JsonAsync") => {
            ("System.Net.Http.Json", "HttpClientJsonExtensions")
        }
        "HubConnectionBuilder" => (
            "Microsoft.AspNetCore.SignalR.Client",
            "HubConnectionBuilderHttpExtensions",
        ),
        "FileWebRequest" | "FtpWebRequest" | "HttpWebRequest" => ("System.Net", "WebRequest"),
        "String" | "Url" => ("Flurl.Http", "GeneratedExtensions"),
        // Nothing else has these.
        "" if CLIENT.contains(&name) => ("System.Net.Http", "HttpClient"),
        "" if JSON.contains(&name) => ("System.Net.Http.Json", "HttpClientJsonExtensions"),
        "" if FLURL_JSON.contains(&name) => ("Flurl.Http", "GeneratedExtensions"),
        "" => return None,
        _ => (OPENS.iter().find(|(_, of, ..)| *of == kind)?.0, kind),
    };
    opened(space, kind, name)
}

/// What a method of others makes of an address that it is given.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Gives {
    /// This argument, with the object itself as the first.
    Same(usize),
    /// What begins with it.
    Begins(usize),
    /// Something of it was changed, which can be the beginning.
    Changed(usize),
}

/// How a value goes to a place.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum How {
    Same,
    /// As the first piece of a text.
    Piece,
    /// As the text that says how others are put together.
    Format,
    Changed,
}

impl How {
    fn of(self, bits: u8) -> u8 {
        let hole = if bits & HOLE != 0 { OPEN } else { 0 };
        match self {
            Self::Same => bits,
            Self::Piece => begun(bits),
            Self::Format => begun(bits) | hole,
            Self::Changed if bits & !TLS != 0 => bits & TLS | OPEN,
            Self::Changed => bits,
        }
    }
}

/// Whether a method changes how the object begins that it is called on.
/// Gives how the argument behind it goes there, if that says it.
pub(super) fn changes(kind: &str, name: &str) -> Option<Option<How>> {
    match (kind, name) {
        ("UriBuilder", "set_Scheme") => Some(Some(How::Piece)),
        (
            "StringBuilder",
            "Clear" | "Insert" | "Remove" | "Replace" | "set_Chars" | "set_Length",
        ) => Some(None),
        _ => None,
    }
}

pub(super) fn gives(kind: &str, name: &str, count: usize) -> Option<Gives> {
    Some(match (kind, name) {
        ("String", "Concat" | "Format" | "Join") => Gives::Begins(0),
        // The object that is made, and then the scheme.
        ("UriBuilder", ".ctor") if count > 2 => Gives::Begins(1),
        ("RestClientOptions" | "StringBuilder" | "Uri" | "UriBuilder" | "Url", ".ctor") => {
            Gives::Same(1)
        }
        // It can have got more since `new StringBuilder("http")`.
        ("StringBuilder", "ToString") => Gives::Begins(0),
        ("StringBuilder", "Append" | "Insert" | "Replace") | ("Object", "ToString") => {
            Gives::Same(0)
        }
        ("String", "Replace") => Gives::Changed(0),
        // `"https://…".AppendPathSegment("items").WithHeader(…)`
        ("GeneratedExtensions" | "StringExtensions" | "String" | "Url", _)
            if name.starts_with("AppendPath")
                || name.starts_with("SetQueryParam")
                || name.starts_with("With") =>
        {
            Gives::Same(0)
        }
        (
            "String",
            "ToLower" | "ToLowerInvariant" | "ToString" | "Trim" | "TrimEnd" | "TrimStart",
        )
        | (
            "Uri" | "UriBuilder" | "Url",
            "get_AbsoluteUri" | "get_OriginalString" | "get_Uri" | "ToString",
        ) => Gives::Same(0),
        _ => return None,
    })
}

/// How many arguments a method takes and whether it gives something back.
#[derive(Clone, Default)]
pub(super) struct Shape {
    pub has_object: bool,
    /// The first byte of each argument's type.
    pub arguments: Vec<u8>,
    pub returns: bool,
    /// The first byte of what it gives back.
    pub returns_first: u8,
}

const TEXT: u8 = 0x0e;
const CLASS: u8 = 0x12;

impl Shape {
    /// ECMA-335, II.23.2.
    fn arguments_start(signature: &[u8]) -> Option<(u8, usize, u8, &[u8])> {
        let first = *signature.first()?;
        // A field takes nothing.
        if first & 0xf == 6 {
            return None;
        }
        let mut rest = &signature[1..];
        if first & 0x10 != 0 {
            number(&mut rest)?;
        }
        let count = number(&mut rest)?;
        let returns_first = skip(&mut rest, 0)?;
        // Each takes at least a byte.
        if count > rest.len().min(MAX_ARGUMENTS) {
            return None;
        }
        Some((first, count, returns_first, rest))
    }

    /// The TypeDefOrRef at a value-type parameter, if it is present in the signature.
    pub(super) fn value_type_at(signature: &[u8], index: usize) -> Option<usize> {
        let (_, count, _, mut rest) = Self::arguments_start(signature)?;
        if index >= count {
            return None;
        }
        for _ in 0..index {
            skip(&mut rest, 0)?;
        }
        number(&mut rest.strip_prefix(&[0x11])?)
    }

    pub(super) fn read(signature: &[u8]) -> Option<Self> {
        let (first, count, returns_first, mut rest) = Self::arguments_start(signature)?;
        let mut arguments = Vec::new();
        for _ in 0..count {
            // The ones after it are only there when it is called.
            if rest.first() == Some(&0x41) {
                rest = &rest[1..];
            }
            arguments.push(skip(&mut rest, 0)?);
        }
        Some(Self {
            has_object: first & 0x20 != 0,
            arguments,
            returns: returns_first != 0x01,
            returns_first,
        })
    }
}

fn number(rest: &mut &[u8]) -> Option<usize> {
    let (length, number) = super::compressed(rest)?;
    *rest = rest.get(length..)?;
    Some(number)
}

/// A MethodSpec or generic TypeSpec gives a count, then that many types.
/// Only a direct TypeRef can name a framework constructor. Skip each whole
/// type so a numeric operand cannot be mistaken for a class marker.
pub(super) fn type_arguments(mut rest: &[u8], mut visit: impl FnMut(u32)) -> Option<()> {
    let count = number(&mut rest)?;
    if count == 0 || count > rest.len() {
        return None;
    }
    for _ in 0..count {
        if let [0x11 | 0x12, token @ ..] = rest {
            let (_, coded) = super::compressed(token)?;
            if coded & 3 == 3 || !(1..=0x00ff_ffff).contains(&(coded >> 2)) {
                return None;
            }
            if coded & 3 == 1 {
                visit(super::TYPE | (coded >> 2) as u32);
            }
        }
        skip(&mut rest, 0)?;
    }
    rest.is_empty().then_some(())
}

/// Go over a type, and give its first byte.
fn skip(rest: &mut &[u8], depth: usize) -> Option<u8> {
    if depth > 32 {
        return None;
    }
    let first = *rest.first()?;
    *rest = &rest[1..];
    match first {
        // Something is known about the type behind it, which isn't changed.
        0x1f | 0x20 => {
            number(rest)?;
            return skip(rest, depth + 1);
        }
        0x45 => return skip(rest, depth + 1),
        0x0f | 0x10 | 0x1d => {
            skip(rest, depth + 1)?;
        }
        0x11..=0x13 | 0x1e => {
            number(rest)?;
        }
        0x14 => {
            skip(rest, depth + 1)?;
            number(rest)?;
            for _ in 0..2 {
                for _ in 0..number(rest)? {
                    number(rest)?;
                }
            }
        }
        0x15 => {
            skip(rest, depth + 1)?;
            for _ in 0..number(rest)? {
                skip(rest, depth + 1)?;
            }
        }
        0x1b => {
            let kind = *rest.first()?;
            *rest = &rest[1..];
            if kind & 0x10 != 0 {
                number(rest)?;
            }
            for _ in 0..=number(rest)? {
                skip(rest, depth + 1)?;
            }
        }
        // Primitive types, typed references, native integers and object.
        // A reserved byte has no known width, so the next type cannot be located.
        0x01..=0x0e | 0x16 | 0x18 | 0x19 | 0x1c => {}
        _ => return None,
    }
    Some(first)
}

/// Where the members of these may be from.
const SPACES: &[&str] = &["Flurl", "Flurl.Http", "RestSharp", "System", "System.Text"];

/// The same for what is of interest in a command.
const NOTED: &[&str] = &[
    "System",
    "System.Collections.Generic",
    "System.Diagnostics",
    "System.Linq",
    "System.Text",
];

fn is_vb_shell(member: &Member) -> bool {
    member.namespace == "Microsoft.VisualBasic"
        && member.kind == "Interaction"
        && member.name == "Shell"
}

fn command_member(member: &Member) -> Option<(&str, &str)> {
    if is_vb_shell(member) {
        return Some((INTERACTION, &member.name));
    }
    NOTED
        .contains(&&*member.namespace)
        .then_some((&member.kind, &member.name))
}

/// Something in a file, by its number there.
type At = (usize, usize);

/// Something that keeps a value, in all of the assembly or checkout.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum Place {
    /// By the method's index.
    Variable(u32, u32),
    Argument(u32, u32),
    Returned(u32),
    Field(u32),
    /// What is made by the instruction here.
    Made(u32, u32),
    /// What a method of the source is given, by its file, its number there and
    /// the argument's.
    Taken(At, usize),
    /// What it gives back.
    Given(At),
    /// A field or property of the source.
    Holds(At),
}

#[derive(Clone, Default, Debug)]
pub(super) struct Value {
    bits: u8,
    places: Vec<u32>,
    number: Option<i32>,
    digest: Option<DigestArgument>,
    /// It is the address of this variable or field, and not what is in it.
    variable: Option<u32>,
    /// The same as a text or an object, for what may be a command.
    pub(super) text: Text,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DigestArgument {
    Name(&'static str),
    Typed(&'static str),
}

impl Value {
    /// A text that is written there.
    pub(super) fn text(text: &str) -> Self {
        Self::bits(of_text(text)).told(Text::whole(text))
    }

    /// `Uri.UriSchemeHttps`
    pub(super) fn scheme() -> Self {
        Self::bits(SCHEME | WORD).told(Text::whole("https"))
    }

    fn bits(bits: u8) -> Self {
        Self {
            bits,
            text: match bits & OPEN != 0 {
                true => Text::Open,
                false => Text::Nothing,
            },
            ..Self::default()
        }
    }

    pub(super) fn told(self, text: Text) -> Self {
        Self { text, ..self }
    }

    pub(super) fn open() -> Self {
        Self::bits(OPEN)
    }

    /// Nothing that comes to it later says more.
    pub(super) fn is_open(&self) -> bool {
        self.bits & OPEN != 0 && !self.text.is_told()
    }

    fn place(place: u32) -> Self {
        Self {
            places: vec![place],
            text: Text::In(place),
            ..Self::default()
        }
    }

    pub(super) fn merge(&mut self, other: &Self) {
        self.bits |= other.bits;
        self.text.merge(&other.text);
        self.number = None;
        if self.digest != other.digest {
            self.digest = None;
        }
        self.variable = None;
        for place in &other.places {
            if !self.places.contains(place) {
                self.places.push(*place);
            }
        }
        if self.places.len() > MAX_PLACES {
            *self = Self::open();
        }
    }
}

/// A call that opens an address.
pub(super) struct Opening {
    /// The index of the method that has it.
    pub method: usize,
    pub member: u32,
    pub address: Address,
}

#[derive(Default)]
pub(super) struct Program {
    places: HashMap<Place, u32>,
    /// What each place can have by itself.
    bits: Vec<u8>,
    /// Where it goes from there, and how.
    goes: Vec<Vec<(u32, How)>>,
    /// Whether anything is ever put there.
    is_set: Vec<bool>,
    kept: usize,
    /// What is known of commands.
    pub(super) notes: Notes,
}

impl Program {
    fn number(&mut self, place: Place) -> u32 {
        let next = self.bits.len() as u32;
        let number = *self.places.entry(place).or_insert(next);
        if number == next {
            self.kept += 4;
            self.bits.push(0);
            self.goes.push(Vec::new());
            self.is_set.push(false);
        }
        number
    }

    /// What is in a place of the source.
    pub(super) fn value(&mut self, place: Place) -> Value {
        match self.kept > MAX_KEPT {
            true => Value::open(),
            false => Value::place(self.number(place)),
        }
    }

    pub(super) fn puts(&mut self, place: Place, value: &Value) {
        if self.kept <= MAX_KEPT {
            let place = self.number(place);
            self.put(place, value, How::Same);
        }
    }

    /// Something else can put anything there, if it is of interest at all.
    pub(super) fn opens(&mut self, place: Place) {
        if let Some(place) = self.places.get(&place) {
            self.is_set[*place as usize] = true;
            self.bits[*place as usize] |= OPEN;
            self.notes.put(*place, &Text::Open);
        }
    }

    /// A place of its own for something that can get more later.
    pub(super) fn fresh(&mut self, value: &Value, how: How) -> Value {
        // Only what is in a variable can change.
        if value.places.is_empty() && how != How::Same {
            return Value::bits(how.of(value.bits));
        }
        if self.kept > MAX_KEPT {
            return Value::open();
        }
        let place = self.number(Place::Made(u32::MAX, self.bits.len() as u32));
        self.put(place, value, how);
        Value::place(place)
    }

    /// Whatever is in the places of one gets the other as well.
    pub(super) fn adds(&mut self, to: &Value, value: &Value, how: How) {
        if self.kept <= MAX_KEPT {
            for place in &to.places {
                self.put(*place, value, how);
            }
        }
    }

    /// A variable gets something else as well.
    pub(super) fn gets(&mut self, variable: &mut Value, value: &Value) {
        match variable.places.is_empty() {
            true => variable.merge(value),
            false => self.adds(variable, value, How::Same),
        }
    }

    /// What is known by now.
    pub(super) fn is_tls(&self, value: &Value) -> bool {
        let mut places = value.places.iter();
        value.bits & TLS != 0 || places.any(|place| self.bits[*place as usize] & TLS != 0)
    }

    /// One more call is remembered until all addresses are known.
    pub(super) fn keeps_opening(&mut self) {
        self.kept += 8;
    }

    /// What begins with this.
    pub(super) fn begins(&mut self, value: &Value) -> Value {
        self.fresh(value, How::Piece)
    }

    /// Once everything is where it goes: how this one starts, unless it is
    /// known to be nothing of interest. `is_based` says that a part of an address
    /// is no reason to ask, since what it belongs to is told elsewhere.
    pub(super) fn address(&self, value: &Value, is_based: bool) -> Option<Address> {
        let places = value.places.iter().map(|at| self.bits[*at as usize]);
        match places.fold(value.bits, |all, bits| all | bits) {
            bits if bits & TLS != 0 => Some(Address::Tls),
            bits if bits & OPEN != 0 => Some(Address::Open),
            // A part that was put together in a way that isn't followed.
            bits if bits & (WORD | REST) == WORD => Some(Address::Open),
            bits if bits & REST != 0 && !is_based => Some(Address::Open),
            _ => None,
        }
    }

    fn put(&mut self, to: u32, value: &Value, how: How) {
        self.is_set[to as usize] = true;
        self.bits[to as usize] |= how.of(value.bits);
        self.kept += value.places.len();
        self.notes.put(
            to,
            match how {
                How::Same => &value.text,
                // Whoever puts it together knows more.
                _ => &Text::Open,
            },
        );
        for from in &value.places {
            self.goes[*from as usize].push((to, how));
        }
    }

    /// Bring everything to where it goes. `None` when that is too much work.
    pub(super) fn solve(&mut self, budget: &Budget) -> Option<()> {
        if self.kept > MAX_KEPT {
            return None;
        }
        for (bits, is_set) in self.bits.iter_mut().zip(&self.is_set) {
            // Whoever sets it isn't in here.
            if !is_set {
                *bits |= OPEN;
            }
        }
        let mut waiting: Vec<u32> = (0..self.bits.len() as u32).collect();
        while let Some(from) = waiting.pop() {
            let bits = self.bits[from as usize];
            budget.spend(1 + self.goes[from as usize].len())?;
            for (to, how) in &self.goes[from as usize] {
                let bits = how.of(bits);
                let there = &mut self.bits[*to as usize];
                if bits & !*there != 0 {
                    *there |= bits;
                    waiting.push(*to);
                }
            }
        }
        Some(())
    }
}

/// What a text is that begins with these.
fn begun(bits: u8) -> u8 {
    let mut out = bits & (TLS | PLAIN | OPEN | REST);
    if bits & WORD != 0 {
        out |= OPEN;
    }
    if bits & SCHEME != 0 {
        out |= TLS;
    }
    out
}

fn of_text(text: &str) -> u8 {
    if matches!(text, "https" | "wss") {
        return SCHEME | WORD;
    }
    let hole = if text.starts_with('{') { HOLE } else { 0 };
    match of(text, &[]) {
        Address::Tls => TLS,
        _ if text.is_empty() => WORD | REST,
        // What comes after it can make it one.
        _ if "https:".starts_with(text) || "wss:".starts_with(text) => WORD,
        _ if text[..text.find(['/', '?', '#']).unwrap_or(text.len())].contains(':') => PLAIN | hole,
        _ => PLAIN | REST | hole,
    }
}

pub(super) struct PasswordArguments {
    pub iterations: Option<i32>,
    pub prf: Option<i32>,
}

/// What an assembly connects to.
#[derive(Default)]
pub(super) struct Openings {
    pub calls: Vec<Opening>,
    pub password: BTreeMap<(usize, usize), PasswordArguments>,
    pub signature_hashes: Vec<(usize, u32, Option<&'static str>)>,
    pub protocols: Vec<(usize, u32, Option<i32>)>,
    pub protocol_arguments_unread: bool,
    /// Something that isn't known is made with an address that uses TLS.
    pub is_handed: bool,
    /// The programs that it starts, with the index of the method.
    pub commands: Vec<(u32, Option<Rc<Start>>)>,
}

/// Every call that opens an address, and what is known of that. `None` when it
/// is too much work.
pub(super) fn openings(assembly: &Assembly, budget: &Budget) -> Option<Openings> {
    let opens = |member: &Member| opened(&member.namespace, &member.kind, &member.name);
    let starts = |member: &Member| {
        let is_process = matches!(&*member.kind, "Process" | "ProcessStartInfo");
        (is_process && member.namespace == "System.Diagnostics") || is_vb_shell(member)
    };
    let mut members = assembly.members.values();
    let is_started = assembly.members.values().any(starts);
    if !is_started
        && !members.any(|member| {
            opens(member).is_some()
                || is_client(member)
                || super::is_password_call(member)
                || super::key_derivation(member)
                || super::takes_signature_hash(member)
                || super::is_tls_protocol_setting(member)
                || super::is_tls_authentication(member)
        })
    {
        return Some(Openings::default());
    }
    let mut program = Program::default();
    program.notes.is_on = is_started;
    let mut found = Vec::new();
    let mut reached = Vec::new();
    let mut handed = Vec::new();
    let mut password = BTreeMap::new();
    let mut signature_hashes = Vec::new();
    let mut protocols = Vec::new();
    let mut protocol_arguments_unread = false;
    for (index, method) in assembly.methods.iter().enumerate() {
        budget.spend(8 * method.code.len())?;
        let mut run = Run {
            assembly,
            budget,
            program: &mut program,
            method: index,
            stack: Vec::new(),
            later: BTreeMap::new(),
            texts: BTreeMap::new(),
            new_text: None,
            read: HashMap::new(),
            found: &mut found,
            reached: &mut reached,
            handed: &mut handed,
            password: &mut password,
            signature_hashes: &mut signature_hashes,
            protocols: &mut protocols,
            protocol_arguments_unread: &mut protocol_arguments_unread,
        };
        run.follow(method.code, method.token)?;
    }
    let mut opens = |token: u32| {
        let count = assembly
            .shapes
            .get(&token)
            .map_or(0, |of| of.arguments.len());
        for index in 0..=count as u32 {
            program.opens(Place::Argument(token, index));
        }
        budget.spend(1 + count)
    };
    for token in reached {
        opens(token)?;
    }
    for method in &assembly.methods {
        // Others can call it through what it is declared in.
        let is_virtual = method.flags & 0x40 != 0;
        // Settings are filled from files by whoever finds the property.
        let is_setting = method.flags & 7 == 6 && method.name.starts_with("set_");
        if is_virtual || is_setting {
            opens(method.token)?;
        }
    }
    for method in &assembly.methods {
        // Compilers write a private setter also where nothing sets it.
        if method.flags & 7 == 1 && method.name.starts_with("set_") {
            let place = Place::Argument(method.token, 1);
            if let Some(place) = program.places.get(&place) {
                program.is_set[*place as usize] = true;
            }
        }
        // One below it can give something else back.
        if method.flags & 0x60 == 0x40 {
            program.opens(Place::Returned(method.token));
        }
    }
    program.solve(budget)?;
    let commands = program.notes.commands();
    let is_http = |member: &u32| {
        let member = &assembly.members[member];
        member.namespace.starts_with("System.Net.Http")
    };
    let has_base = found.iter().any(|(_, member, _)| {
        let member = &assembly.members[member];
        member.name == "set_BaseAddress"
    });
    let known = found.into_iter().filter_map(|(method, member, value)| {
        Some(Opening {
            method,
            member,
            address: program.address(&value, has_base || !is_http(&member))?,
        })
    });
    Some(Openings {
        calls: known.collect(),
        password,
        signature_hashes,
        protocols,
        protocol_arguments_unread,
        is_handed: handed.iter().any(|value| program.is_tls(value)),
        commands,
    })
}

/// Follows the code of one method from its first instruction to the last.
struct Run<'a, 'b> {
    assembly: &'b Assembly<'a>,
    budget: &'b Budget,
    program: &'b mut Program,
    method: usize,
    stack: Vec<Value>,
    /// What is on the stack where a jump leads to.
    later: BTreeMap<usize, Vec<Value>>,
    /// The places that put a text together out of pieces, and what for.
    texts: BTreeMap<u32, (u32, bool, Text)>,
    /// One of these that is made, and not in a variable yet.
    new_text: Option<(u32, Text)>,
    /// The texts in the code that were read already.
    read: HashMap<u32, Text>,
    found: &'b mut Vec<(usize, u32, Value)>,
    /// Methods that are handed on, to be called by anyone.
    reached: &'b mut Vec<u32>,
    /// What is given to something that may connect to it.
    handed: &'b mut Vec<Value>,
    password: &'b mut BTreeMap<(usize, usize), PasswordArguments>,
    signature_hashes: &'b mut Vec<(usize, u32, Option<&'static str>)>,
    protocols: &'b mut Vec<(usize, u32, Option<i32>)>,
    protocol_arguments_unread: &'b mut bool,
}

impl Run<'_, '_> {
    fn pop(&mut self) -> Value {
        // What an exception leaves there isn't known here.
        self.stack.pop().unwrap_or_else(Value::open)
    }

    fn variable(&mut self, variable: u32) -> u32 {
        self.program
            .number(Place::Variable(self.method as u32, variable))
    }

    fn made(&mut self, at: usize) -> u32 {
        self.program
            .number(Place::Made(self.method as u32, at as u32))
    }

    fn follow(&mut self, code: &[u8], token: u32) -> Option<()> {
        let mut at = 0;
        while at < code.len() {
            if let Some(there) = self.later.remove(&at) {
                self.arrive(&there);
            }
            let Some(next) = step_at(code, at).filter(|next| *next <= code.len()) else {
                // The reader of the calls says so.
                return Some(());
            };
            self.budget.spend(1 + self.stack.len() / 64)?;
            self.one(code, at, next, token)?;
            if self.stack.len() > MAX_STACK {
                self.stack.clear();
            }
            if self.program.kept > MAX_KEPT {
                return None;
            }
            at = next;
        }
        Some(())
    }

    fn arrive(&mut self, there: &[Value]) {
        if self.stack.len() < there.len() {
            self.stack = there.to_vec();
            return;
        }
        for (here, there) in self.stack.iter_mut().zip(there) {
            here.merge(there);
        }
    }

    /// Some jump leads there with what is on the stack now.
    fn jump(&mut self, from: usize, to: usize) -> Option<()> {
        if to <= from || self.stack.is_empty() {
            return Some(());
        }
        let places = self.stack.iter().map(|value| 4 + value.places.len());
        let size = places.sum::<usize>();
        // Each is looked for among those that are there.
        self.budget.spend(size)?;
        match self.later.get_mut(&to) {
            Some(there) => {
                for (there, here) in there.iter_mut().zip(&self.stack) {
                    there.merge(here);
                }
            }
            None => {
                self.program.kept += size;
                self.later.insert(to, self.stack.clone());
            }
        }
        Some(())
    }

    fn pops(&mut self, count: usize) {
        self.stack.truncate(self.stack.len().saturating_sub(count));
    }

    fn one(&mut self, code: &[u8], at: usize, next: usize, token: u32) -> Option<()> {
        let byte = |at: usize| code.get(at).copied().map(u32::from);
        let short = |at: usize| Some(byte(at)? | byte(at + 1)? << 8);
        let long = |at: usize| Some(u32_at(code, at)? as u32);
        let opcode = code[at];
        match opcode {
            0x02..=0x05 => self.argument(token, u32::from(opcode) - 2),
            0x0e => self.argument(token, byte(at + 1)?),
            0x06..=0x09 => self.load(u32::from(opcode) - 6),
            0x11 => self.load(byte(at + 1)?),
            0x0a..=0x0d => self.store(u32::from(opcode) - 0xa),
            0x13 => self.store(byte(at + 1)?),
            0x12 => self.reference(byte(at + 1)?),
            0x10 => self.set_argument(token, byte(at + 1)?),
            0x14 => self.stack.push(Value::default()),
            0x15..=0x1e => self.push_number(i32::from(opcode) - 0x16),
            0x1f => self.push_number((byte(at + 1)? as u8 as i8).into()),
            0x20 => self.push_number(long(at + 1)? as i32),
            0x0f | 0x21..=0x23 | 0xd0 => self.stack.push(Value::open()),
            0x25 => {
                let top = self.pop();
                self.budget.spend(top.places.len())?;
                self.stack.push(top.clone());
                self.stack.push(top);
            }
            0x26 => self.pops(1),
            0x28 | 0x6f | 0x73 => self.call(at, long(at + 1)?, opcode == 0x73)?,
            // What is called isn't written there, and neither is what it takes.
            0x29 => self.stack.clear(),
            0x2a => {
                let value = self.pop();
                let place = self.program.number(Place::Returned(token));
                self.program.put(place, &value, How::Same);
                self.stack.clear();
            }
            0x2b | 0x38 => {
                let to = target(code, at, next, opcode == 0x2b)?;
                self.jump(at, to)?;
                self.stack.clear();
            }
            0x27 | 0x7a | 0xdc..=0xde => self.stack.clear(),
            0x2c | 0x2d | 0x39 | 0x3a => {
                self.pops(1);
                self.jump(at, target(code, at, next, opcode < 0x38)?)?;
            }
            0x2e..=0x37 | 0x3b..=0x44 => {
                self.pops(2);
                self.jump(at, target(code, at, next, opcode < 0x38)?)?;
            }
            0x45 => {
                self.pops(1);
                if !self.stack.is_empty() {
                    let mut seen = HashSet::new();
                    self.budget.spend((next - at) * 4)?;
                    for case in (at + 5..next).step_by(4) {
                        let to = next.checked_add_signed(long(case)? as i32 as isize)?;
                        if seen.insert(to) {
                            self.jump(at, to)?;
                        }
                    }
                }
            }
            0x72 => {
                let token = long(at + 1)?;
                let text = self.assembly.start(token);
                self.budget.spend(32)?;
                let whole = self.text(token)?;
                let mut value = Value::bits(of_text(&text)).told(whole);
                if self.assembly.whole(token).len() <= 64 {
                    value.digest = super::hash(&text).map(|hash| DigestArgument::Name(hash.name));
                }
                self.stack.push(value);
            }
            // A field of its own, or of a type of others.
            0x7b | 0x7c => {
                self.pops(1);
                self.field(long(at + 1)?, opcode == 0x7c);
            }
            0x7e | 0x7f => self.field(long(at + 1)?, opcode == 0x7f),
            0x7d | 0x80 => {
                let value = self.pop();
                self.pops(usize::from(opcode == 0x7d));
                let place = self.program.number(Place::Field(long(at + 1)?));
                self.program.put(place, &value, How::Same);
            }
            0x8d => {
                self.pops(1);
                let place = self.made(at);
                let array = self.program.notes.object(self.method as u32);
                self.stack.push(Value::place(place).told(array));
            }
            // Only the first of the pieces that are put into an array counts.
            0x9b..=0xa2 | 0xa4 => {
                let (value, index, array) = (self.pop(), self.pop(), self.pop());
                let notes = &mut self.program.notes;
                notes.sets(&array.text, index.number, &value.text);
                if index.number == Some(0) {
                    for place in array.places {
                        self.program.put(place, &value, How::Same);
                    }
                }
            }
            0x51..=0x57 | 0x70 | 0x81 | 0xdf => self.pops(2),
            // One of an array.
            0x9a | 0xa3 => {
                self.pops(1);
                let each = self.pop().text.each();
                self.stack.push(Value::open().told(each));
            }
            0x58..=0x64 | 0x8f..=0x99 | 0xd6..=0xdb => {
                self.pops(2);
                self.stack.push(Value::open());
            }
            // The same object, seen as another type.
            0x74 | 0x75 | 0x79 | 0x8c | 0xa5 => {}
            0x46..=0x50
            | 0x65..=0x6e
            | 0x71
            | 0x76
            | 0x82..=0x8b
            | 0x8e
            | 0xb3..=0xba
            | 0xc2
            | 0xc3
            | 0xc6
            | 0xd1..=0xd5
            | 0xe0 => {
                self.pops(1);
                self.stack.push(Value::open());
            }
            0xfe => match code.get(at + 1)? {
                0x09 => self.argument(token, short(at + 2)?),
                0x0b => self.set_argument(token, short(at + 2)?),
                0x0c => self.load(short(at + 2)?),
                0x0d => self.reference(short(at + 2)?),
                0x0e => self.store(short(at + 2)?),
                0x06 | 0x07 => {
                    let method = self.assembly.meant(long(at + 2)?);
                    if method >> 24 == METHOD >> 24 {
                        self.program.kept += 1;
                        self.reached.push(method);
                    }
                    self.hands_on(method);
                    self.pops(usize::from(code[at + 1] == 7));
                    self.stack.push(Value::open());
                }
                0x00 | 0x0a | 0x1c => self.stack.push(Value::open()),
                0x01..=0x05 => {
                    self.pops(2);
                    self.stack.push(Value::open());
                }
                0x0f | 0x1d => {
                    self.pops(1);
                    self.stack.push(Value::open());
                }
                0x11 | 0x15 => self.pops(1),
                0x17 | 0x18 => self.pops(3),
                0x1a => self.stack.clear(),
                _ => {}
            },
            _ => {}
        }
        Some(())
    }

    fn push_number(&mut self, number: i32) {
        self.stack.push(Value {
            bits: OPEN,
            number: Some(number),
            text: match self.program.notes.is_on {
                true => Text::whole(&number.to_string()),
                false => Text::Open,
            },
            ..Value::default()
        });
    }

    fn argument(&mut self, token: u32, index: u32) {
        let place = self.program.number(Place::Argument(token, index));
        self.stack.push(Value::place(place));
    }

    fn set_argument(&mut self, token: u32, index: u32) {
        let value = self.pop();
        let place = self.program.number(Place::Argument(token, index));
        // Whoever calls it gives it something too.
        self.program.put(place, &value, How::Same);
        self.program.bits[place as usize] |= OPEN;
    }

    fn load(&mut self, variable: u32) {
        let place = self.variable(variable);
        self.stack.push(Value::place(place));
    }

    fn store(&mut self, variable: u32) {
        let value = self.pop();
        let is_new = |(text, _): &mut (u32, Text)| value.places == [*text];
        if let Some((text, builder)) = self.new_text.take_if(is_new) {
            let place = self.variable(variable);
            self.texts.insert(place, (text, false, builder));
        }
        let place = self.variable(variable);
        self.program.put(place, &value, How::Same);
    }

    fn reference(&mut self, variable: u32) {
        let place = self.variable(variable);
        self.stack.push(Value {
            places: vec![place],
            variable: Some(place),
            ..Value::default()
        });
    }

    fn field(&mut self, token: u32, is_address: bool) {
        let value = match self.assembly.members.get(&token) {
            Some(member) if member.kind == "Uri" && member.name == "UriSchemeHttps" => {
                Value::bits(SCHEME | WORD)
            }
            Some(_) => Value::open(),
            None if token & 0xff00_0000 == MEMBER => Value::open(),
            None => {
                let place = self.program.number(Place::Field(token));
                Value {
                    variable: is_address.then_some(place),
                    ..Value::place(place)
                }
            }
        };
        self.stack.push(value);
    }

    fn call(&mut self, at: usize, token: u32, is_new: bool) -> Option<()> {
        let token = self.assembly.meant(token);
        let Some(shape) = self.assembly.shapes.get(&token) else {
            // How much it takes from the stack isn't known.
            if let Some(member) = self.assembly.members.get(&token) {
                if super::is_tls_protocol_setting(member) || super::is_tls_authentication(member) {
                    *self.protocol_arguments_unread = true;
                    self.budget.spend(64)?;
                    self.protocols.push((self.method, token, None));
                }
                if opened(&member.namespace, &member.kind, &member.name).is_some() {
                    self.program.kept += 8;
                    self.found.push((self.method, token, Value::open()));
                }
            }
            self.stack.clear();
            self.stack.push(Value::open());
            return Some(());
        };
        let count = shape.arguments.len() + usize::from(shape.has_object && !is_new);
        self.budget.spend(1 + 16 * count)?;
        let mut given: Vec<_> = (0..count).map(|_| self.pop()).collect();
        if is_new {
            // The object comes first, as in any other call.
            given.push(Value::default());
        }
        given.reverse();
        let value = match self.assembly.members.get(&token) {
            Some(member) => {
                if super::is_tls_protocol_setting(member) {
                    self.budget.spend(64)?;
                    let number = given.last().and_then(|value| value.number);
                    self.protocols.push((self.method, token, number));
                }
                if super::is_tls_authentication(member) {
                    self.budget.spend(64)?;
                    let number = match member.protocol_argument {
                        Some(index) => given
                            .get(given.len() - shape.arguments.len() + index)
                            .and_then(|value| value.number),
                        None if shape.arguments.len() < 4 => Some(0),
                        None => None,
                    };
                    self.protocols.push((self.method, token, number));
                }
                if super::takes_signature_hash(member) {
                    self.budget.spend(64)?;
                    let digest = if let Some(index) = super::legacy_signature_index(member) {
                        let offset = given.len() - shape.arguments.len();
                        given
                            .get(offset + index)
                            .and_then(|value| match value.digest {
                                Some(DigestArgument::Name(name)) => Some(name),
                                _ => None,
                            })
                    } else {
                        let mut digests = given.iter().filter_map(|value| match value.digest {
                            Some(DigestArgument::Typed(name)) => Some(name),
                            _ => None,
                        });
                        digests
                            .next()
                            .filter(|first| digests.all(|next| next == *first))
                    };
                    self.signature_hashes.push((self.method, token, digest));
                }
                if super::key_derivation(member) {
                    if !is_new
                        && !shape.has_object
                        && shape.arguments == [TEXT, 0x1d, 0x11, 0x08, 0x08]
                        && shape.returns_first == 0x1d
                    {
                        let prf = given[2].number;
                        let iterations = given[3].number;
                        if prf.is_some() || iterations.is_some() {
                            self.budget.spend(64)?;
                            self.password
                                .insert((self.method, at), PasswordArguments { iterations, prf });
                        }
                    }
                } else if super::is_password_call(member) {
                    let index = if super::bcrypt_password(member) {
                        if is_new || shape.has_object || shape.returns_first != TEXT {
                            None
                        } else {
                            match (member.name.as_str(), shape.arguments.as_slice()) {
                                ("EnhancedHashPassword", [TEXT, 0x11, 0x08]) => Some(2),
                                ("EnhancedHashPassword", [TEXT, 0x08] | [TEXT, 0x08, 0x11])
                                | ("HashPassword", [TEXT, 0x08] | [TEXT, 0x08, 0x02])
                                | ("HashString", [TEXT, 0x08]) => Some(1),
                                _ => None,
                            }
                        }
                    } else if member.name == "set_IterationCount" {
                        Some(0)
                    } else if member.name == ".ctor" || shape.arguments.get(2) == Some(&0x08) {
                        Some(2)
                    } else {
                        Some(3)
                    };
                    if let Some(index) =
                        index.filter(|&index| shape.arguments.get(index) == Some(&0x08))
                    {
                        let own = given.len() - shape.arguments.len();
                        if let Some(number) = given.get(own + index).and_then(|value| value.number)
                        {
                            self.budget.spend(64)?;
                            self.password.insert(
                                (self.method, at),
                                PasswordArguments {
                                    iterations: Some(number),
                                    prf: None,
                                },
                            );
                        }
                    }
                }
                let text = match command_member(member) {
                    Some(called) if self.program.notes.is_on => self.noted(called, shape, &given),
                    _ => Text::Open,
                };
                let mut value = self.outside(at, token, member, shape, &given);
                if member.namespace == super::CRYPTOGRAPHY && member.kind == "HashAlgorithmName" {
                    value.digest = member
                        .name
                        .strip_prefix("get_")
                        .and_then(super::hash)
                        .map(|hash| DigestArgument::Typed(hash.name));
                }
                match &*member.kind {
                    "DefaultInterpolatedStringHandler" => value,
                    _ => value.told(text),
                }
            }
            None if token & 0xff00_0000 == METHOD => {
                for (index, value) in (0..).zip(&given) {
                    let place = self.program.number(Place::Argument(token, index));
                    self.program.put(place, value, How::Same);
                }
                self.loses(&given);
                Value::place(self.program.number(Place::Returned(token)))
            }
            None => {
                self.loses(&given);
                let text = match self.assembly.generic.get(&token) {
                    Some((kind, name)) => self.noted((kind, name), shape, &given),
                    None => Text::Open,
                };
                Value::open().told(text)
            }
        };
        if is_new && token & 0xff00_0000 == METHOD {
            self.stack.push(Value::open());
        } else if is_new || shape.returns {
            self.stack.push(value);
        }
        Some(())
    }

    /// `Task.Run(process.Start)`: whoever is given it calls it, with who knows what.
    fn hands_on(&mut self, method: u32) {
        if !self.program.notes.is_on {
            return;
        }
        let Some(shape) = self.assembly.shapes.get(&method) else {
            return;
        };
        let member = self.assembly.members.get(&method).and_then(command_member);
        let (kind, name) = match (member, self.assembly.generic.get(&method)) {
            (Some(called), _) => called,
            (None, Some((kind, name))) => (&**kind, &**name),
            (None, None) => return,
        };
        let object = self.stack.last().filter(|_| shape.has_object).cloned();
        let name = match (kind, name) {
            ("Process", "Start") | (INTERACTION, "Shell") => name,
            // `more.ForEach(words.Add)`
            _ if name.starts_with("Add") && object.is_some() => "Insert",
            _ => return,
        };
        let count = shape.arguments.len();
        if self.budget.spend(1 + 16 * count).is_none() {
            return;
        }
        let mut given: Vec<_> = object.into_iter().collect();
        given.extend((0..count).map(|_| Value::open()));
        self.noted((kind, name), shape, &given);
    }

    /// What a call says about commands, and about what it gives back.
    fn noted(&mut self, called: (&str, &str), shape: &Shape, given: &[Value]) -> Text {
        let own = given.len() - shape.arguments.len();
        let kinds: Vec<_> = (0..given.len())
            .map(
                |at| match at.checked_sub(own).map(|at| shape.arguments[at]) {
                    Some(TEXT) => Kind::Text,
                    Some(0x02..=0x0b) => Kind::Number,
                    _ => Kind::Other,
                },
            )
            .collect();
        let is_letter = |at: usize| at >= own && shape.arguments[at - own] == 0x03;
        let of = |(at, value): (usize, &Value)| match value.number {
            // `line.Append(' ')`
            Some(number) if is_letter(at) => {
                let letter = u32::try_from(number).ok().and_then(char::from_u32);
                letter.map_or(Text::Open, |letter| Text::whole(&letter.to_string()))
            }
            _ => value.text.clone(),
        };
        let given: Vec<_> = given.iter().enumerate().map(of).collect();
        let notes = &mut self.program.notes;
        notes.called(self.method as u32, called, &given, &kinds)
    }

    /// All of a text in the code.
    fn text(&mut self, token: u32) -> Option<Text> {
        if !self.program.notes.is_on {
            return Some(Text::Open);
        }
        if let Some(text) = self.read.get(&token) {
            return Some(text.clone());
        }
        let bytes = self.assembly.whole(token);
        self.budget.spend(bytes.len())?;
        let units = bytes.as_chunks::<2>().0.iter();
        let units = units.map(|unit| u16::from_le_bytes(*unit));
        let text: String = char::decode_utf16(units)
            .map(|letter| letter.unwrap_or('?'))
            .collect();
        self.program.kept += text.len() / 64;
        let text = Text::whole(&text);
        self.read.insert(token, text.clone());
        Some(text)
    }

    /// Others can put anything into the variables that they are given.
    fn loses(&mut self, given: &[Value]) {
        for variable in given.iter().filter_map(|value| value.variable) {
            self.program.put(variable, &Value::open(), How::Same);
        }
    }

    fn outside(
        &mut self,
        at: usize,
        token: u32,
        member: &Member,
        shape: &Shape,
        given: &[Value],
    ) -> Value {
        let (namespace, kind, name) = (&*member.namespace, &*member.kind, &*member.name);
        let own = given.len() - shape.arguments.len();
        if let Some(index) = opened(namespace, kind, name) {
            // The others have the object in front.
            let kind = index
                .checked_sub(own)
                .and_then(|at| shape.arguments.get(at));
            if matches!(kind, Some(&(TEXT | CLASS))) {
                self.program.kept += 8;
                self.found.push((self.method, token, given[index].clone()));
            }
        }
        if is_client(member) {
            for (value, kind) in given[own..].iter().zip(&shape.arguments) {
                if matches!(*kind, TEXT | CLASS) {
                    self.program.kept += 8;
                    self.handed.push(value.clone());
                }
            }
        }
        // `$"https://{host}/"`
        if kind == "DefaultInterpolatedStringHandler" {
            let variable = given.first().and_then(|value| value.variable);
            let Some(variable) = variable else {
                if name == ".ctor" {
                    let place = self.made(at);
                    let builder = self.program.notes.builder(self.method as u32);
                    self.new_text = Some((place, builder.clone()));
                    return Value::place(place).told(builder);
                }
                return Value::open();
            };
            if name == ".ctor" {
                let place = self.made(at);
                let builder = self.program.notes.builder(self.method as u32);
                self.texts.insert(variable, (place, false, builder));
            } else if name.starts_with("Append") {
                if let Some((place, is_begun, builder)) = self.texts.get_mut(&variable) {
                    let piece = given.get(1).map_or(&Text::Open, |value| &value.text);
                    self.program.notes.appends(builder, piece);
                    if !*is_begun {
                        *is_begun = true;
                        let value = given.get(1).cloned().unwrap_or_default();
                        self.program.put(*place, &value, How::Piece);
                    }
                }
            } else if let Some((place, _, builder)) = self.texts.get(&variable) {
                return Value::place(*place).told(builder.clone());
            }
            return Value::open();
        }
        if (namespace, kind, name) == ("System", "Uri", "TryCreate") {
            // Its last argument is the variable that gets it.
            if let Some(variable) = given.last().and_then(|value| value.variable) {
                self.program.put(variable, &given[0], How::Same);
            }
            return Value::open();
        }
        self.loses(given);
        let gives = SPACES
            .contains(&namespace)
            .then(|| gives(kind, name, given.len()));
        if let (Some(how), true) = (changes(kind, name), SPACES.contains(&namespace)) {
            let value = how.and_then(|_| given.get(1)).cloned();
            let value = value.unwrap_or_else(Value::open);
            if let Some(object) = given.first() {
                self.program.adds(object, &value, how.unwrap_or(How::Same));
            }
        }
        // These can get more, or something else, once they are made.
        if gives.flatten() == Some(Gives::Same(1)) && matches!(kind, "StringBuilder" | "UriBuilder")
        {
            let place = self.made(at);
            let value = given.get(1).cloned().unwrap_or_else(Value::open);
            self.program.put(place, &value, How::Same);
            return Value::place(place);
        }
        match gives.flatten() {
            // Between the language and the text, as in `Format(culture, text, …)`.
            Some(Gives::Begins(index)) => {
                let is_other = |at: usize| {
                    let kind = at.checked_sub(own).and_then(|at| shape.arguments.get(at));
                    name == "Format" && kind != Some(&TEXT)
                };
                let index = index + usize::from(is_other(index));
                // `Join` has what is between them in front.
                let index = index + usize::from(name == "Join");
                let place = self.made(at);
                let value = given.get(index).cloned().unwrap_or_else(Value::open);
                let how = match name {
                    "Format" => How::Format,
                    _ => How::Piece,
                };
                self.program.put(place, &value, how);
                Value::place(place)
            }
            Some(Gives::Changed(index)) => {
                let place = self.made(at);
                let value = given.get(index).cloned().unwrap_or_else(Value::open);
                self.program.put(place, &value, How::Changed);
                Value::place(place)
            }
            Some(Gives::Same(index)) => given.get(index).cloned().unwrap_or_else(Value::open),
            None => Value::open(),
        }
    }
}

/// Where a jump leads to.
pub(super) fn target(code: &[u8], at: usize, next: usize, is_short: bool) -> Option<usize> {
    let by = match is_short {
        true => isize::from(*code.get(at + 1)? as i8),
        false => u32_at(code, at + 1)? as u32 as i32 as isize,
    };
    next.checked_add_signed(by)
}
