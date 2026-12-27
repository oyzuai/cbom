//! What Java source uses. A file is parsed when it is seen, and once all are
//! known the names in them are told apart and handed to the same [`Program`]
//! that follows them for classes.
//!
//! What a name stands for is told by the rules of the language as far as the
//! checkout allows. A dependency's types are only names here, so what comes back
//! from one is not known, and a call on something of an unknown type is taken to
//! reach every method of that name.

use super::{
    archive, ask, asks, by_class, checks, choice, chosen, commands, connecting, curve, is_inside,
    is_key_builder, is_name, is_piece, is_text, keep_command, libraries, library, names, numbers,
    opened, parse,
    parse::{is_named, Id, Node, Type, Unit},
    passes, plain_tls,
    program::{Name, Part, Piece, Place, Program, Written, MAX_LENGTH},
    says_enough, size, Asked, ADDRESS_BUILDERS, COMPARES, CONNECTION, CURVE, HASHES, LIBRARY, MAC,
    MAX_CHOICES, MAX_DEPTH, MAX_PIECES, OPEN, TEXT, TEXTS,
};
use crate::{
    crypto::{
        algorithms::tls,
        checks::{Checks, MAYBE},
        derivations, ended,
        rust::algorithm,
        Cryptography, Evidence, Occurrence, MORE_PLACES,
    },
    Budget, File, SPENT,
};
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    rc::Rc,
};

/// What is asked of everything of an unknown type is asked of this.
const ANYTHING: &str = "?";
/// More classes above each other than this are not looked through.
const MAX_LINE: usize = 100;
/// How deep constants are made of others.
const MAX_CONSTANTS: usize = 8;
/// What all files may take once they are known, beside what their size allows.
/// Each unit is a look into a table here, which takes far longer than a byte.
const WORK: u64 = 1 << 27;
const WORK_PER_BYTE: u64 = 4;
/// The type of a method that takes one text.
const TAKES: &str = "(Ljava/lang/String;)V";

struct Source {
    path: String,
    unit: Unit,
}

/// The files that were read.
#[derive(Default)]
pub(super) struct Files(Vec<Source>);

pub(in crate::crypto) fn read(into: &mut Cryptography, file: &File) -> Result<(), &'static str> {
    let bytes = ended(file.bytes);
    let text = std::str::from_utf8(&bytes);
    let text = text.map_err(|_| "is not text that can be read")?;
    if into.java.program.is_full() {
        return Err(MORE_PLACES);
    }
    let name = file.name();
    let name = name.strip_suffix(".java").unwrap_or(name);
    let unit = parse::parse(text, name, file.budget, &mut into.java.program)?;
    if library(&unit.package).is_some() {
        into.missed(file.path, LIBRARY);
        return Ok(());
    }
    if !into.keep(file.path.len() + 2 * unit.size()) {
        return Err(MORE_PLACES);
    }
    into.java.sources.0.push(Source {
        path: file.path.to_owned(),
        unit,
    });
    Ok(())
}

/// What a value is, as far as its type goes.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind {
    Unknown,
    /// Something of this type, and how many brackets it has.
    Of(Name, u8),
    /// The type itself, as in `Cipher.getInstance`.
    Class(Name),
    Package(Name),
}

/// A field, method or class by its file and its number there.
type At = (usize, u32);

/// What a call can reach.
enum Target {
    Methods(Vec<At>),
    /// A method of this type, which isn't in the checkout. The type is empty
    /// when not even that is known.
    Outside(Name),
    /// Whatever has a method of that name.
    Anything,
}

struct Index<'a> {
    files: &'a [Source],
    classes: HashMap<Name, At>,
    above: HashMap<Name, Vec<Name>>,
    fields: HashMap<(Name, Name), At>,
    methods: HashMap<(Name, Name), Vec<At>>,
    /// The methods of each class that have no code.
    missing: HashMap<Name, Vec<Name>>,
}

/// What is known of the values of one file.
#[derive(Default)]
struct Known {
    kinds: Vec<Kind>,
    /// The fields that names stand for.
    fields: Vec<Option<At>>,
}

struct Follower<'a> {
    all: Index<'a>,
    /// Those of the [`LIBRARIES`] that the checkout has the code of.
    libraries: BTreeSet<&'static str>,
    known: Vec<Known>,
    budget: Budget,
    types: RefCell<HashMap<(usize, u32, Name), Option<Name>>>,
    lines: RefCell<HashMap<Name, Rc<Vec<Name>>>>,
    /// The types of each method's parameters and what it gives back, as the
    /// program has them.
    signatures: Vec<Vec<Signature>>,
    /// Names that something of an unknown type was asked for, with how much
    /// they are given.
    anything: BTreeSet<(Name, Name)>,
    joined: HashSet<Place>,
    /// It is known what is above each class.
    is_placed: bool,
    last: Option<Spot>,
    /// The fields that something is put into after their start, or into the array that
    /// they have. It is made when it is first needed.
    changed: Option<HashSet<At>>,
}

struct Signature {
    kind: Name,
    /// Whether each parameter can be a text.
    texts: Vec<bool>,
    gives_text: bool,
}

/// Where the texts of a value come from.
#[derive(Default)]
struct Origins {
    texts: BTreeSet<Name>,
    places: BTreeSet<Place>,
    open: bool,
    wholes: Vec<(Place, Vec<Section>)>,
    /// What the pieces of those say by themselves.
    parts: BTreeSet<Name>,
}

enum Section {
    Text(String),
    From(Origins),
}

/// Who writes a name, and for which call if that gets several.
#[derive(Clone, Copy, PartialEq)]
struct Spot {
    file: usize,
    method: u32,
    line: Option<u32>,
    call: Option<u32>,
    /// Only the class is told, as for the constants of a built one.
    is_class: bool,
}

enum Constant {
    Text(String),
    Number(i32),
}

/// Types of `java.lang` that code names without saying where they are from.
const LANGUAGE: &[&str] = &[
    "AutoCloseable",
    "Boolean",
    "Byte",
    "CharSequence",
    "Character",
    "Class",
    "ClassLoader",
    "Cloneable",
    "Comparable",
    "Double",
    "Enum",
    "Error",
    "Exception",
    "Float",
    "IllegalArgumentException",
    "IllegalStateException",
    "Integer",
    "Iterable",
    "Long",
    "Math",
    "Number",
    "Object",
    "Override",
    "Process",
    "ProcessBuilder",
    "Record",
    "Runnable",
    "Runtime",
    "RuntimeException",
    "Short",
    "String",
    "StringBuffer",
    "StringBuilder",
    "System",
    "Thread",
    "ThreadLocal",
    "Throwable",
    "UnsupportedOperationException",
    "Void",
];

/// Types in packages of the platform that are asked for something here, for
/// `import java.security.*`.
const PLATFORM: &[&str] = &[
    "java/io/Closeable",
    "java/io/File",
    "java/io/Serializable",
    "java/net/URI",
    "java/net/URL",
    "java/net/http/HttpClient",
    "java/net/http/HttpRequest",
    "java/net/http/HttpRequest$Builder",
    "java/net/http/WebSocket$Builder",
    "java/nio/file/Path",
    "java/security/AlgorithmParameterGenerator",
    "java/security/AlgorithmParameters",
    "java/security/KeyFactory",
    "java/security/KeyPairGenerator",
    "java/security/KeyStore",
    "java/security/MessageDigest",
    "java/security/SecureRandom",
    "java/security/Signature",
    "java/security/spec/ECGenParameterSpec",
    "java/security/spec/NamedParameterSpec",
    "java/security/spec/RSAKeyGenParameterSpec",
    "java/util/ArrayList",
    "java/util/Arrays",
    "java/util/Collections",
    "java/util/Enumeration",
    "java/util/Iterator",
    "java/util/LinkedList",
    "java/util/List",
    "java/util/Map",
    "java/util/Objects",
    "java/util/Properties",
    "java/util/concurrent/Callable",
    "javax/crypto/Cipher",
    "javax/crypto/KDF",
    "javax/crypto/KEM",
    "javax/crypto/KeyAgreement",
    "javax/crypto/KeyGenerator",
    "javax/crypto/Mac",
    "javax/crypto/SecretKeyFactory",
    "javax/net/ssl/HttpsURLConnection",
    "javax/net/ssl/SSLContext",
    "javax/net/ssl/SSLEngine",
    "javax/net/ssl/SSLParameters",
    "javax/net/ssl/SSLServerSocket",
    "javax/net/ssl/SSLServerSocketFactory",
    "javax/net/ssl/SSLSocket",
    "javax/net/ssl/SSLSocketFactory",
];

fn is_builder(owner: &str) -> bool {
    matches!(owner, "java/lang/StringBuilder" | "java/lang/StringBuffer")
}

const TEXT_CLASS: &str = "java/lang/String";
const URI_BUILDER: &str = "org/apache/http/client/utils/URIBuilder";
const URI_BUILDER_5: &str = "org/apache/hc/core5/net/URIBuilder";
const WEB_CLIENT: &str = "org/springframework/web/reactive/function/client/WebClient";

/// The class of what a call on the way to an address gives back.
fn made_by(owner: &str, name: &str) -> Option<&'static str> {
    Some(match (owner, name) {
        ("java/net/URI", "create" | "normalize" | "resolve" | "relativize")
        | ("java/net/URL", "toURI") => "java/net/URI",
        ("java/net/URI", "toURL") => "java/net/URL",
        ("java/net/http/HttpRequest", "newBuilder") => "java/net/http/HttpRequest$Builder",
        ("java/net/http/HttpClient", "newHttpClient") => "java/net/http/HttpClient",
        ("java/net/http/HttpClient", "newWebSocketBuilder") => "java/net/http/WebSocket$Builder",
        ("feign/Feign", "builder") => "feign/Feign$Builder",
        ("org/springframework/web/client/RestClient", "builder" | "mutate") => {
            "org/springframework/web/client/RestClient$Builder"
        }
        (WEB_CLIENT, "builder" | "mutate") => {
            "org/springframework/web/reactive/function/client/WebClient$Builder"
        }
        (WEB_CLIENT, "create") => WEB_CLIENT,
        (
            WEB_CLIENT,
            "get" | "head" | "post" | "put" | "patch" | "delete" | "options" | "method",
        ) => "org/springframework/web/reactive/function/client/WebClient$UriSpec",
        (
            "org/springframework/web/client/RestClient",
            "get" | "head" | "post" | "put" | "patch" | "delete" | "options" | "method",
        ) => "org/springframework/web/client/RestClient$UriSpec",
        ("okhttp3/HttpUrl", "get" | "parse" | "resolve") => "okhttp3/HttpUrl",
        ("okhttp3/HttpUrl", "newBuilder") => "okhttp3/HttpUrl$Builder",
        ("okhttp3/HttpUrl$Builder", "build") => "okhttp3/HttpUrl",
        ("android/net/Uri", "parse") => "android/net/Uri",
        ("android/net/Uri", "buildUpon") => "android/net/Uri$Builder",
        ("android/net/Uri$Builder", "build") => "android/net/Uri",
        ("org/springframework/web/util/UriComponentsBuilder", "build" | "buildAndExpand") => {
            "org/springframework/web/util/UriComponents"
        }
        ("org/springframework/web/util/UriComponentsBuilder", "toUriString") => TEXT_CLASS,
        ("org/springframework/web/util/UriComponents", "toUri") => "java/net/URI",
        ("org/springframework/web/util/UriComponents", "toUriString") => TEXT_CLASS,
        (URI_BUILDER | URI_BUILDER_5, "build") => "java/net/URI",
        ("java/lang/Runtime", "getRuntime") => "java/lang/Runtime",
        _ if ADDRESS_BUILDERS.contains(&owner) => {
            ADDRESS_BUILDERS.iter().find(|class| **class == owner)?
        }
        // Each of their methods gives back the builder, except for the last.
        (_, "build" | "buildAsync" | "target") => return None,
        _ => OPEN
            .iter()
            .map(|(class, ..)| *class)
            .find(|class| *class == owner && class.ends_with("$Builder"))?,
    })
}

/// `T`, `KEY`: what stands for any type.
fn is_variable(name: &str) -> bool {
    let is_capital = |c: char| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_';
    name.chars().all(is_capital)
}

/// `java/util/Map$Entry` of `java.util.Map.Entry`, by how types are called.
fn by_custom(name: &str) -> Option<String> {
    let mut out = String::new();
    let mut is_type = false;
    for part in name.split('.') {
        if !out.is_empty() {
            out.push(if is_type { '$' } else { '/' });
        }
        is_type |= part.starts_with(|c: char| c.is_uppercase());
        out.push_str(part);
    }
    is_type.then_some(out)
}

impl<'a> Index<'a> {
    fn new(files: &'a [Source]) -> Self {
        let mut all = Self {
            files,
            classes: HashMap::new(),
            above: HashMap::new(),
            fields: HashMap::new(),
            methods: HashMap::new(),
            missing: HashMap::new(),
        };
        for (file, Source { unit, .. }) in files.iter().enumerate() {
            let path = |class: u32| unit.classes[class as usize].path;
            for (at, class) in (0..).zip(&unit.classes) {
                all.classes.insert(class.path, (file, at));
            }
            for (at, field) in (0..).zip(&unit.fields) {
                all.fields
                    .insert((path(field.class), field.name), (file, at));
            }
            for (at, method) in (0..).zip(&unit.methods) {
                if !method.is_made_up {
                    let methods = all.methods.entry((path(method.class), method.name));
                    methods.or_default().push((file, at));
                }
                if !method.has_code {
                    let missing = all.missing.entry(path(method.class));
                    missing.or_default().push(method.name);
                }
            }
        }
        all
    }

    fn unit(&self, file: usize) -> &'a Unit {
        &self.files[file].unit
    }

    fn class(&self, (file, class): At) -> &'a parse::Class {
        &self.unit(file).classes[class as usize]
    }

    fn method(&self, (file, method): At) -> &'a parse::Method {
        &self.unit(file).methods[method as usize]
    }

    fn field(&self, (file, field): At) -> &'a parse::Field {
        &self.unit(file).fields[field as usize]
    }

    /// The class and those around it, nearest first.
    fn around(&self, at: At) -> impl Iterator<Item = &'a parse::Class> {
        let unit = self.unit(at.0);
        let first = unit.classes.get(at.1 as usize);
        std::iter::successors(first, |class| {
            class.outer.map(|outer| &unit.classes[outer as usize])
        })
    }
}

/// Libraries that use cryptography for who calls them, or are for nothing else.
/// Their classes say what they do, and source that only names them doesn't.
const LIBRARIES: &[&str] = &[
    "at.favre.lib.crypto",
    "cn.hutool.crypto",
    "com.amazonaws.encryptionsdk",
    "com.auth0.jwt",
    "com.google.common.hash",
    "com.jcraft.jsch",
    "com.nimbusds.jose",
    "com.nimbusds.jwt",
    "com.password4j",
    "de.mkammerer.argon2",
    "io.jsonwebtoken",
    "io.netty.handler.ssl",
    "javax.xml.crypto",
    "net.schmizz.sshj",
    "org.apache.commons.codec.digest",
    "org.apache.commons.crypto",
    "org.apache.shiro.crypto",
    "org.apache.sshd",
    "org.apache.wss4j",
    "org.apache.xml.security",
    "org.jasypt",
    "org.jose4j",
    "org.mindrot.jbcrypt",
    "org.springframework.security.crypto",
    "org.springframework.util.DigestUtils",
    "software.amazon.cryptography",
];

/// The one of these that a class is of, by its path with slashes.
pub(super) fn library_of(class: &str) -> Option<&'static str> {
    let is_of = |library: &&&str| {
        let mut rest = class.bytes();
        library.bytes().all(|part| match rest.next() {
            Some(b'/') => part == b'.',
            byte => byte == Some(part),
        }) && matches!(rest.next(), None | Some(b'/' | b'$'))
    };
    LIBRARIES.iter().find(is_of).copied()
}

/// What is only asked of a hash or HMAC, or of something as it.
const HASHED: &[&str] = &["digest", "doFinal"];

/// Whoever makes a class of these has an algorithm, or a way to one, of its own.
const PARTS: &[&str] = &[
    "AlgorithmParameterGeneratorSpi",
    "CipherSpi",
    "KeyAgreementSpi",
    "KeyGeneratorSpi",
    "KeyPairGenerator",
    "KeyPairGeneratorSpi",
    "MacSpi",
    "MessageDigest",
    "MessageDigestSpi",
    "Provider",
    "SecretKeyFactorySpi",
    "Signature",
    "SignatureSpi",
];

/// Whether a class of a library, or one inside of it, opens addresses or puts them
/// together, for `import okhttp3.*`.
fn is_to_connect(class: &str) -> bool {
    connecting().any(|known| {
        let rest = known.strip_prefix(class);
        rest.is_some_and(|rest| rest.is_empty() || rest.starts_with('$'))
    }) || opened(class, "<init>").is_some()
}

/// Whether the name of a type is that of one of the [`PARTS`] of Java.
fn is_security_part(simple: &str, name: &str, unit: &Unit, program: &Program) -> bool {
    let packages = ["java.security", "javax.crypto"];
    PARTS.contains(&simple)
        && (packages.iter().any(|package| is_below(name, package))
            || unit.imports.iter().any(|import| {
                let path = program.name(import.path);
                packages.iter().any(|package| match import.is_all {
                    true => path == *package,
                    false => is_below(path, package) && path.rsplit('.').next() == Some(simple),
                })
            }))
}

/// Whether a path is this one, or below it.
fn is_below(path: &str, above: &str) -> bool {
    let rest = path.strip_prefix(above);
    rest.is_some_and(|rest| rest.is_empty() || rest.starts_with('.'))
}

/// Follow what all files have, and leave it to the program.
pub(super) fn follow(into: &mut Cryptography) {
    let files = std::mem::take(&mut into.java.sources).0;
    if files.is_empty() {
        return;
    }
    let sizes = files.iter().map(|file| file.unit.size() as u64);
    let work = sizes.sum::<u64>().saturating_mul(WORK_PER_BYTE);
    let work = work.saturating_add(WORK);
    // They end with a slash.
    let packages = files.iter().map(|file| file.unit.package.replace('/', "."));
    let packages: BTreeSet<String> = packages.collect();
    let mut libraries = BTreeSet::new();
    for library in LIBRARIES {
        let has = |package: &String| {
            let package = package.trim_end_matches('.');
            // `DigestUtils` is a class, and not a package.
            let owner = library.trim_end_matches(".DigestUtils");
            is_below(package, owner)
        };
        if packages.iter().any(has) {
            libraries.insert(*library);
        }
    }
    let mut follower = Follower {
        all: Index::new(&files),
        libraries,
        known: Vec::new(),
        budget: Budget::new(work),
        types: RefCell::default(),
        lines: RefCell::default(),
        signatures: Vec::new(),
        anything: BTreeSet::new(),
        joined: HashSet::new(),
        is_placed: false,
        last: None,
        changed: None,
    };
    // Each step needs what the one before found in all files.
    let mut is_spent = vec![false; files.len()];
    for step in [
        Follower::unread,
        Follower::above,
        Follower::sign,
        Follower::know,
        Follower::uses,
    ] {
        follower.is_placed = !follower.all.above.is_empty();
        for (at, file) in files.iter().enumerate() {
            follower.budget.begin(file.unit.size());
            step(&mut follower, into, at);
            if follower.budget.is_spent() && !std::mem::replace(&mut is_spent[at], true) {
                into.missed(&file.path, SPENT);
            }
        }
    }
    follower.reach_all(into);
}

impl<'a> Follower<'a> {
    fn unit(&self, file: usize) -> &'a Unit {
        self.all.unit(file)
    }

    /// Say what a file uses that isn't followed, so that it is never taken for
    /// one without cryptography.
    fn unread(&mut self, into: &mut Cryptography, file: usize) {
        let unit = self.unit(file);
        let path = &self.all.files[file].path;
        let mut said: BTreeSet<&str> = BTreeSet::new();
        for import in &unit.imports {
            let program = &into.java.program;
            let name = program.name(import.path);
            if self.budget.spend(64 + name.len()).is_none() {
                return;
            }
            let found = LIBRARIES.iter().find(|library| {
                is_below(name, library)
                    || import.is_all
                        && library.rsplit_once('.').is_some_and(|(above, class)| {
                            above == name && program.find(class).is_some()
                        })
            });
            let is_whole = import.is_all && !import.is_static;
            let found = found.filter(|library| {
                let path = if is_whole { **library } else { name };
                !libraries::is_told(&path.replace('.', "/"))
            });
            // Who has the library's code has what it does as well.
            let found = found.filter(|library| !self.libraries.contains(*library));
            said.extend(found);
        }
        for library in said {
            let reason = format!("uses {library}, and what that does is not told from source yet");
            into.missed(path, reason);
        }
        let asks = unit.calls.iter().any(|call| {
            let (from, to) = call.arguments;
            self.budget.spend(1);
            call.on.is_some() && to - from == 2 && into.java.program.name(call.name) == "getService"
        });
        let is_security = unit.imports.iter().any(|import| {
            let name = into.java.program.name(import.path);
            is_below(name, "java.security")
        });
        if asks && is_security {
            let reason = "asks a provider for an algorithm, which is not followed yet";
            into.missed(path, reason);
        }
        let has_own = unit
            .classes
            .iter()
            .flat_map(|class| &class.above)
            .any(|kind| {
                self.budget.spend(4);
                let name = into.java.program.name(kind.name);
                let simple = name.rsplit('.').next().unwrap_or(name);
                is_security_part(simple, name, unit, &into.java.program)
            });
        if has_own {
            let reason = "has cryptography of its own, and which it is is not told yet";
            into.missed(path, reason);
        }
    }

    /// The path of a type that is named in a class.
    fn resolve(&self, program: &mut Program, (file, class): At, name: Name) -> Option<Name> {
        let key = (file, class, name);
        self.budget.spend(8)?;
        if let Some(known) = self.types.borrow().get(&key) {
            return *known;
        }
        let found = self.find(program, (file, class), name);
        self.types.borrow_mut().insert(key, found);
        found
    }

    fn find(&self, program: &mut Program, at: At, name: Name) -> Option<Name> {
        let unit = self.unit(at.0);
        let whole = program.name(name).to_owned();
        self.budget
            .spend(32 + whole.len() + unit.imports.len() * 4)?;
        let (first, rest) = whole.split_once('.').unwrap_or((&whole, ""));
        let is_known = |program: &mut Program, path: &str| {
            let path = program.find(path)?;
            self.all.classes.contains_key(&path).then_some(path)
        };
        let below = |program: &mut Program, base: Name| {
            if rest.is_empty() {
                return base;
            }
            let path = format!("{}${}", program.name(base), rest.replace('.', "$"));
            program.number(&path)
        };
        for class in self.all.around(at) {
            if program.name(class.simple) == first {
                return Some(below(program, class.path));
            }
            for above in self.line(class.path).iter() {
                self.budget.spend(whole.len() + 64)?;
                for between in ["$", "$1"] {
                    let path = format!("{}{between}{first}", program.name(*above));
                    if let Some(found) = is_known(program, &path) {
                        return Some(below(program, found));
                    }
                }
            }
        }
        for import in unit.imports.iter().filter(|import| !import.is_all) {
            let path = program.name(import.path);
            if path.rsplit('.').next() == Some(first) {
                let path = path.to_owned();
                let found = self.full(program, &path);
                return Some(below(program, found));
            }
        }
        if let Some(found) = is_known(program, &format!("{}{first}", unit.package)) {
            return Some(below(program, found));
        }
        for import in unit.imports.iter().filter(|import| import.is_all) {
            let path = program.name(import.path).to_owned();
            self.budget.spend(path.len() + first.len() + 32)?;
            // It can be all of a package, or all of a class.
            let package = format!("{}/{first}", path.replace('.', "/"));
            let is_there = PLATFORM.contains(&&*package)
                || by_class(&package).is_some()
                || is_to_connect(&package)
                || libraries::is_told(&package)
                || libraries::has_constants(&package)
                || commands::STARTERS.contains(&&*package);
            if is_there {
                let found = program.number(&package);
                return Some(below(program, found));
            }
            let class = by_custom(&path).map(|class| format!("{class}${first}"));
            for path in [Some(package), class].into_iter().flatten() {
                if let Some(found) = is_known(program, &path) {
                    return Some(below(program, found));
                }
            }
        }
        if LANGUAGE.contains(&first) {
            let found = program.number(&format!("java/lang/{first}"));
            return Some(below(program, found));
        }
        for import in unit.imports.iter().filter(|import| import.is_all) {
            let path = program.name(import.path);
            self.budget.spend(path.len() + first.len() + 256)?;
            let package = format!("{}/{first}", path.replace('.', "/"));
            if checks::is_known(&package) {
                let found = program.number(&package);
                return Some(below(program, found));
            }
        }
        let is_whole = !rest.is_empty() && first.starts_with(|c: char| c.is_lowercase());
        let is_primitive = rest.is_empty() && parse::PRIMITIVES.contains(&first);
        if is_primitive {
            return Some(name);
        }
        (is_whole && by_custom(&whole).is_some()).then(|| self.full(program, &whole))
    }

    /// A type by its whole name, as in an import.
    fn full(&self, program: &mut Program, name: &str) -> Name {
        let path = by_custom(name).unwrap_or_else(|| name.replace('.', "/"));
        program.number(&path)
    }

    /// The class and all above it that are in the checkout, nearest first, and
    /// after them those that aren't.
    fn line(&self, class: Name) -> Rc<Vec<Name>> {
        if let Some(known) = self.lines.borrow().get(&class) {
            return known.clone();
        }
        let mut line = vec![class];
        let mut at = 0;
        while let Some(above) = line.get(at).and_then(|class| self.all.above.get(class)) {
            for above in above {
                if line.len() >= MAX_LINE || self.budget.spend(line.len() / 4 + 1).is_none() {
                    break;
                }
                if !line.contains(above) {
                    line.push(*above);
                }
            }
            at += 1;
            while line
                .get(at)
                .is_some_and(|class| !self.all.above.contains_key(class))
            {
                at += 1;
            }
        }
        let is_paid = self.budget.spend(line.len() * 8).is_some();
        let line = Rc::new(line);
        // While classes are still being told, there is more to come.
        if is_paid && self.is_placed {
            self.lines.borrow_mut().insert(class, line.clone());
        }
        line
    }

    /// What each class is made from.
    fn above(&mut self, into: &mut Cryptography, file: usize) {
        for (at, class) in (0..).zip(&self.unit(file).classes) {
            let program = &mut into.java.program;
            let mut all = Vec::new();
            for kind in &class.above {
                let around = (file, class.outer.unwrap_or(at));
                let path = self.resolve(program, around, kind.name);
                all.push(path.unwrap_or_else(|| {
                    let name = format!("{ANYTHING}/{}", program.name(kind.name));
                    program.number(&name)
                }));
            }
            program.class(class.path, all.clone());
            self.all.above.entry(class.path).or_default().extend(all);
        }
        // Names were looked for without knowing all that is above.
        self.types.borrow_mut().clear();
    }

    fn is_text(&self, program: &mut Program, at: At, kind: Type) -> bool {
        if kind.arrays > 1 {
            return false;
        }
        match self.resolve(program, at, kind.name) {
            Some(path) => matches!(
                program.name(path),
                "java/lang/String"
                    | "java/lang/CharSequence"
                    | "java/lang/Object"
                    | "android/net/Uri"
                    | "java/net/URI"
                    | "okhttp3/HttpUrl"
                    | "java/net/URL"
            ),
            None => is_variable(program.name(kind.name)),
        }
    }

    /// Tell the program what is declared.
    fn sign(&mut self, into: &mut Cryptography, file: usize) {
        let unit = self.unit(file);
        let program = &mut into.java.program;
        let field_kind = program.number("");
        for field in &unit.fields {
            if self.is_text(program, (file, field.class), field.kind) {
                let class = unit.classes[field.class as usize].path;
                program.declare(class, field.name, field_kind, false);
            }
        }
        let mut signatures = Vec::new();
        for method in &unit.methods {
            let at = (file, method.class);
            self.budget.spend(method.parameters.len() * 4 + 1);
            let texts = method.parameters.iter();
            let texts: Vec<_> = texts.map(|kind| self.is_text(program, at, *kind)).collect();
            let mut kind = "(".to_owned();
            for (is_text, parameter) in texts.iter().zip(&method.parameters) {
                kind.push_str(match (is_text, parameter.arrays) {
                    (true, 0) => TEXT,
                    (true, _) => TEXTS,
                    (false, _) => "I",
                });
            }
            kind.push_str(")V");
            let kind = program.number(&kind);
            let gives_text = self.is_text(program, at, method.returns);
            let class = unit.classes[method.class as usize].path;
            if gives_text || texts.contains(&true) {
                program.declare(class, method.name, kind, method.is_open);
            }
            // Whoever starts the program calls this one.
            if method.is_static && program.name(method.name) == "main" && texts == [true] {
                program.opens(Place {
                    class,
                    name: method.name,
                    kind,
                    part: Part::Parameter(1),
                });
            }
            signatures.push(Signature {
                kind,
                texts,
                gives_text,
            });
        }
        self.signatures.push(signatures);
    }

    fn kind(&self, program: &mut Program, at: At, kind: Type) -> Kind {
        match self.resolve(program, at, kind.name) {
            Some(path) => Kind::Of(path, kind.arrays),
            None => Kind::Unknown,
        }
    }

    /// The types of all values in a file. Each is only made of earlier ones.
    fn know(&mut self, into: &mut Cryptography, file: usize) {
        let unit = self.unit(file);
        let program = &mut into.java.program;
        let mut known = Known::default();
        let mut spans = unit.spans().iter().peekable();
        let mut class = 0;
        for (id, node) in (0..).zip(unit.nodes()) {
            while let Some((_, next)) = spans.next_if(|(from, _)| *from <= id) {
                class = *next;
            }
            let at = (file, class);
            let (kind, field) = if self.budget.spend(4).is_some() {
                self.know_one(program, &known, at, *node)
            } else {
                (Kind::Unknown, None)
            };
            known.kinds.push(kind);
            known.fields.push(field);
        }
        self.known.push(known);
    }

    fn know_one(
        &self,
        program: &mut Program,
        known: &Known,
        at: At,
        node: Node,
    ) -> (Kind, Option<At>) {
        let unit = self.unit(at.0);
        let of_field = |program: &mut Program, field: At| {
            let kind = self.all.field(field);
            let kind = self.kind(program, (field.0, kind.class), kind.kind);
            (kind, Some(field))
        };
        let kind = match node {
            Node::Nothing | Node::Unknown | Node::Function | Node::Number(_) | Node::Truth(_) => {
                Kind::Unknown
            }
            Node::Text(_) | Node::Join(_) => Kind::Of(program.number("java/lang/String"), 0),
            Node::This => Kind::Of(unit.classes[at.1 as usize].path, 0),
            Node::Any(all) | Node::List(all) => {
                let first = unit.list(all).first();
                first.map_or(Kind::Unknown, |id| known.kinds[*id as usize])
            }
            Node::Local(variable) => {
                let variable = &unit.variables[variable as usize];
                if variable.class != at.1 {
                    // A class inside of the method can have its own by the name.
                    let around = self.all.around(at);
                    let around = around.take_while(|class| {
                        class.path != unit.classes[variable.class as usize].path
                    });
                    for class in around {
                        if let Some(field) = self.field(class.path, variable.name) {
                            return of_field(program, field);
                        }
                    }
                }
                if program.name(variable.kind.name) == "var" {
                    let first = variable.values.first();
                    let first = first.and_then(|id| known.kinds.get(*id as usize));
                    first.copied().unwrap_or(Kind::Unknown)
                } else {
                    self.kind(program, (at.0, variable.class), variable.kind)
                }
            }
            Node::Name(name) => {
                if let Some(field) = self.named(program, at, name) {
                    return of_field(program, field);
                }
                match self.resolve(program, at, name) {
                    Some(path) => Kind::Class(path),
                    None if program.name(name).starts_with(|c: char| c.is_lowercase()) => {
                        Kind::Package(name)
                    }
                    None => Kind::Unknown,
                }
            }
            Node::Field(on, name) => match known.kinds[on as usize] {
                Kind::Of(class, 0) | Kind::Class(class) => {
                    let mut field = self.field(class, name);
                    if unit.node(on) == Node::This && field.is_none() {
                        // `Outer.this.name`
                        let mut around = self.all.around(at);
                        field = around.find_map(|class| self.field(class.path, name));
                    }
                    if let Some(field) = field {
                        return of_field(program, field);
                    }
                    let path = format!("{}${}", program.name(class), program.name(name));
                    self.budget.spend(path.len());
                    if libraries::has_constants(&path) {
                        return (Kind::Class(program.number(&path)), None);
                    }
                    match program.find(&path) {
                        Some(path) if self.all.classes.contains_key(&path) => Kind::Class(path),
                        _ => Kind::Unknown,
                    }
                }
                Kind::Package(package) => {
                    let path = format!("{}.{}", program.name(package), program.name(name));
                    if self.budget.spend(path.len()).is_none() || path.len() > 1 << 10 {
                        Kind::Unknown
                    } else if by_custom(&path).is_some() {
                        Kind::Class(self.full(program, &path))
                    } else {
                        Kind::Package(program.number(&path))
                    }
                }
                Kind::Of(..) | Kind::Unknown => Kind::Unknown,
            },
            Node::Call(call) => self.given_back(program, known, at.0, call),
        };
        (kind, None)
    }

    /// The type of what a call gives back.
    fn given_back(&self, program: &mut Program, known: &Known, file: usize, call: u32) -> Kind {
        let about = &self.unit(file).calls[call as usize];
        if let Some(made) = about.made {
            let class = self.all.method((file, about.method)).class;
            return self.kind(program, (file, class), made);
        }
        match self.target(program, known, file, call) {
            Target::Methods(methods) => {
                let Some(first) = methods.first() else {
                    return Kind::Unknown;
                };
                let method = self.all.method(*first);
                self.kind(program, (first.0, method.class), method.returns)
            }
            Target::Outside(owner) => {
                let path = program.name(owner);
                let is_own = path == "java/lang/String"
                    || program.name(about.name) == "getInstance"
                    || is_builder(path) && program.name(about.name) == "append"
                    || is_key_builder(path) && program.name(about.name).starts_with("set");
                if is_own {
                    Kind::Of(owner, 0)
                } else if let Some(class) = made_by(path, program.name(about.name)) {
                    Kind::Of(program.number(class), 0)
                } else if program.name(about.name) == "toString" {
                    Kind::Of(program.number("java/lang/String"), 0)
                } else {
                    Kind::Unknown
                }
            }
            Target::Anything => Kind::Unknown,
        }
    }

    /// The field that a class has by a name, or has from above.
    fn field(&self, class: Name, name: Name) -> Option<At> {
        if let Some(found) = self.all.fields.get(&(class, name)) {
            return Some(*found);
        }
        let line = self.line(class);
        self.budget.spend(line.len())?;
        let mut found = line
            .iter()
            .filter_map(|class| self.all.fields.get(&(*class, name)));
        found.next().copied()
    }

    /// The field that a name alone stands for in a class.
    fn named(&self, program: &mut Program, at: At, name: Name) -> Option<At> {
        for class in self.all.around(at) {
            if let Some(field) = self.field(class.path, name) {
                return Some(field);
            }
        }
        for class in self.imported(program, at.0, name) {
            if let Some(field) = self.field(class, name) {
                return Some(field);
            }
        }
        None
    }

    /// The classes that a name can be imported from by itself.
    fn imported(&self, program: &mut Program, file: usize, name: Name) -> Vec<Name> {
        let mut out = Vec::new();
        let imports = &self.unit(file).imports;
        if self.budget.spend(imports.len()).is_none() {
            return out;
        }
        for import in imports.iter().filter(|import| import.is_static) {
            let path = program.name(import.path).to_owned();
            let class = match (import.is_all, path.rsplit_once('.')) {
                (true, _) => &*path,
                (false, Some((class, last))) if last == program.name(name) => class,
                _ => continue,
            };
            self.budget.spend(path.len());
            out.push(self.full(program, class));
        }
        out
    }

    /// The methods of a class by their name, with those from above.
    fn methods(&self, class: Name, name: Name) -> Vec<At> {
        let mut out = Vec::new();
        for class in self.line(class).iter() {
            let found = self.all.methods.get(&(*class, name));
            let found = found.map_or(&[][..], Vec::as_slice);
            if self.budget.spend(1 + found.len()).is_none() {
                break;
            }
            out.extend(found);
        }
        out
    }

    fn target(&self, program: &mut Program, known: &Known, file: usize, call: u32) -> Target {
        let unit = self.unit(file);
        let about = &unit.calls[call as usize];
        let class = unit.methods[about.method as usize].class;
        let at = (file, class);
        let nowhere = program.number("");
        let init = program.number("<init>");
        let (methods, owner) = if let Some(made) = about.made {
            let path = self.resolve(program, at, made.name);
            let path = path.unwrap_or(nowhere);
            (self.own(path, init), path)
        } else if let Some(on) = about.on {
            match known.kinds[on as usize] {
                Kind::Of(path, 0) | Kind::Class(path) => {
                    let methods = self.methods(path, about.name);
                    let given = match methods.is_empty() {
                        true => self.factory(program, path, about.name),
                        false => None,
                    };
                    (methods, given.unwrap_or(path))
                }
                Kind::Of(path, _) if program.name(path) == "java/lang/String" => {
                    (Vec::new(), program.number(TEXTS))
                }
                Kind::Of(..) => (Vec::new(), nowhere),
                Kind::Unknown | Kind::Package(_) => return Target::Anything,
            }
        } else {
            let own = unit.classes[class as usize].path;
            match program.name(about.name) {
                "<this>" => (self.own(own, init), own),
                "<super>" => {
                    let above = self.all.above.get(&own).and_then(|above| above.first());
                    let above = above.copied().unwrap_or(nowhere);
                    (self.own(above, init), above)
                }
                _ => {
                    let mut around = self.all.around(at).map(|class| class.path);
                    let found = around.find_map(|class| {
                        Some(self.methods(class, about.name)).filter(|found| !found.is_empty())
                    });
                    let found = found.or_else(|| {
                        let mut classes = self.imported(program, file, about.name).into_iter();
                        classes.find_map(|class| {
                            Some(self.methods(class, about.name)).filter(|found| !found.is_empty())
                        })
                    });
                    let owner = match found {
                        Some(_) => None,
                        None => self.outside(program, at, about.name),
                    };
                    (found.unwrap_or_default(), owner.unwrap_or(nowhere))
                }
            }
        };
        let arguments = unit.list(about.arguments);
        let fits: Vec<_> = methods
            .into_iter()
            .filter(|method| {
                let method = self.all.method(*method);
                let count = method.parameters.len();
                self.budget.spend(1).is_some()
                    && (count == arguments.len()
                        || method.takes_more && arguments.len() + 1 >= count)
            })
            .collect();
        if fits.is_empty() {
            return Target::Outside(owner);
        }
        // `make(String)` and not `make(int)`, where the argument tells.
        let suits = |method: &&At| {
            let signature = self.signatures.get(method.0);
            let Some(signature) = signature.map(|all| &all[method.1 as usize]) else {
                return true;
            };
            let mut both = signature.texts.iter().zip(arguments);
            self.budget.spend(arguments.len());
            both.all(|(is_text, argument)| match unit.node(*argument) {
                Node::Text(_) | Node::Join(_) => *is_text,
                Node::Number(_) | Node::Truth(_) | Node::Function => !is_text,
                _ => true,
            })
        };
        let suiting: Vec<_> = fits.iter().filter(suits).copied().collect();
        Target::Methods(if suiting.is_empty() { fits } else { suiting })
    }

    /// The class outside of the checkout that a class has a method from that is
    /// given the name of an algorithm.
    fn factory(&self, program: &Program, class: Name, name: Name) -> Option<Name> {
        let line = self.line(class);
        self.budget.spend(8 * line.len())?;
        let mut line = line.iter().copied();
        line.find(|class| asks(program.name(*class), program.name(name), TAKES, 1).is_some())
    }

    /// The same for a method that is called without saying whose it is.
    fn outside(&self, program: &mut Program, at: At, name: Name) -> Option<Name> {
        let mut around = self.all.around(at);
        let above = around.find_map(|class| self.factory(program, class.path, name));
        above.or_else(|| {
            let classes = self.imported(program, at.0, name).into_iter();
            let mut outside = classes.filter(|class| !self.all.classes.contains_key(class));
            outside.find_map(|class| {
                let is_known = |program: &Program| {
                    libraries::by_call(program.name(class), program.name(name)).is_some()
                };
                self.factory(program, class, name)
                    .or_else(|| is_known(program).then_some(class))
            })
        })
    }

    /// Only what the class itself has.
    fn own(&self, class: Name, name: Name) -> Vec<At> {
        let methods = self.all.methods.get(&(class, name));
        methods.cloned().unwrap_or_default()
    }

    /// What a value always is, wherever it is used: compilers put it there.
    fn constant(
        &self,
        program: &Program,
        (file, id): (usize, Id),
        depth: usize,
    ) -> Option<Constant> {
        self.budget.spend(2)?;
        let depth = depth.checked_sub(1)?;
        let unit = self.unit(file);
        match unit.node(id) {
            Node::Text(text) => Some(Constant::Text(program.name(text).to_owned())),
            Node::Number(number) => Some(Constant::Number(number)),
            Node::Join(all) => {
                let mut out = String::new();
                for id in unit.list(all) {
                    match self.constant(program, (file, *id), depth)? {
                        Constant::Text(text) => out.push_str(&text),
                        Constant::Number(number) => out.push_str(&number.to_string()),
                    }
                    self.budget.spend(out.len())?;
                    if out.len() > 2 * MAX_LENGTH {
                        return None;
                    }
                }
                Some(Constant::Text(out))
            }
            Node::Name(_) | Node::Field(..) | Node::Local(_) => {
                let field = self.known[file].fields[id as usize]?;
                let about = self.all.field(field);
                let value = about.value.filter(|_| about.is_constant)?;
                self.constant(program, (field.0, value), depth)
            }
            _ => None,
        }
    }

    fn place(&self, method: At, part: Part) -> Place {
        let about = self.all.method(method);
        Place {
            class: self.unit(method.0).classes[about.class as usize].path,
            name: about.name,
            kind: self.signatures[method.0][method.1 as usize].kind,
            part,
        }
    }

    /// The place that stands for every method of this name.
    fn anything(&mut self, program: &mut Program, name: Name, count: usize, part: Part) -> Place {
        let kind = program.number(&format!("({count})"));
        let class = program.number(ANYTHING);
        if self.anything.insert((name, kind)) {
            program.declare(class, name, kind, false);
        }
        Place {
            class,
            name,
            kind,
            part,
        }
    }

    /// Everything a value can be, seen from outside of its method.
    fn from(&mut self, into: &mut Cryptography, id: Id, spot: Spot) -> Origins {
        let mut from = self.of(&mut into.java.program, spot.file, id, 0);
        let parts = std::mem::take(&mut from.parts);
        for whole in std::mem::take(&mut from.wholes) {
            self.joins(into, whole, &parts, spot);
        }
        if from.open {
            from.texts.extend(parts);
        }
        from
    }

    fn of(&mut self, program: &mut Program, file: usize, id: Id, depth: usize) -> Origins {
        let mut from = Origins::default();
        let whole = self.sources(program, file, id, depth, &mut from);
        from.open |= whole.is_none();
        from
    }

    /// `None` when that is too much work.
    fn sources(
        &mut self,
        program: &mut Program,
        file: usize,
        id: Id,
        depth: usize,
        from: &mut Origins,
    ) -> Option<()> {
        let unit = self.unit(file);
        let mut waiting = vec![id];
        let mut seen = HashSet::new();
        while let Some(id) = waiting.pop() {
            self.budget.spend(16)?;
            if !seen.insert(id) {
                continue;
            }
            if let Some(field) = self.known[file].fields[id as usize] {
                if let Some(constant) = self.constant(program, (file, id), MAX_CONSTANTS) {
                    match constant {
                        Constant::Text(text) => {
                            from.texts.insert(program.number(&text));
                        }
                        Constant::Number(_) => from.open = true,
                    }
                    continue;
                }
                let about = self.all.field(field);
                if !self.is_text(program, (field.0, about.class), about.kind) {
                    from.open = true;
                    continue;
                }
                from.places.insert(Place {
                    class: self.unit(field.0).classes[about.class as usize].path,
                    name: about.name,
                    kind: program.number(""),
                    part: Part::Field,
                });
                continue;
            }
            match unit.node(id) {
                Node::Nothing => {}
                Node::Unknown
                | Node::Function
                | Node::Number(_)
                | Node::Truth(_)
                | Node::This
                | Node::Name(_)
                | Node::Field(..) => from.open = true,
                Node::Text(text) => {
                    from.texts.insert(text);
                }
                Node::Any(all) | Node::List(all) => {
                    let all = unit.list(all);
                    self.budget.spend(all.len())?;
                    waiting.extend(all);
                }
                Node::Local(variable) => {
                    let variable = &unit.variables[variable as usize];
                    if let Some((method, index)) = variable.parameter {
                        let is_text = {
                            let signature = &self.signatures[file][method as usize];
                            signature.texts.get(usize::from(index)) == Some(&true)
                        };
                        if is_text {
                            let part = Part::Parameter(index + 1);
                            from.places.insert(self.place((file, method), part));
                        } else {
                            from.open = true;
                        }
                    }
                    self.budget.spend(variable.values.len())?;
                    waiting.extend(&variable.values);
                }
                Node::Join(all) => {
                    if let Some(constant) = self.constant(program, (file, id), MAX_CONSTANTS) {
                        if let Constant::Text(text) = constant {
                            from.texts.insert(program.number(&text));
                        }
                        continue;
                    }
                    let pieces = unit.list(all).to_vec();
                    self.whole(program, (file, id), &pieces, depth, from)?;
                }
                Node::Call(call) => {
                    let about = &unit.calls[call as usize];
                    if let Some(pieces) = self.built(program, file, call)? {
                        self.whole(program, (file, id), &pieces, depth, from)?;
                        continue;
                    }
                    let name = about.name;
                    let count = unit.list(about.arguments).len();
                    let target = self.target(program, &self.known[file], file, call);
                    match target {
                        Target::Methods(methods) => {
                            self.budget.spend(methods.len())?;
                            for method in methods {
                                if self.signatures[method.0][method.1 as usize].gives_text {
                                    from.places.insert(self.place(method, Part::Returned));
                                } else {
                                    from.open = true;
                                }
                            }
                        }
                        Target::Outside(owner) => {
                            // Counted with the object, as in a class.
                            let is_static = match about.on {
                                Some(on) => {
                                    matches!(self.known[file].kinds[on as usize], Kind::Class(_))
                                }
                                None => true,
                            };
                            if is_inside(program.name(owner), program.name(name)) {
                                continue;
                            }
                            if program.name(owner) == "java/lang/String" {
                                let list = unit.list(about.arguments);
                                let format = match program.name(name) {
                                    // Behind a language, if there is one.
                                    "format" => list.iter().take(2).copied().collect(),
                                    "formatted" => Vec::from_iter(about.on),
                                    _ => Vec::new(),
                                };
                                if let Some(start) = self.scheme(program, file, &format) {
                                    from.texts.insert(start);
                                    continue;
                                }
                            }
                            let all = count + usize::from(!is_static);
                            let given = passes(program.name(owner), program.name(name), all);
                            let Some((index, open)) = given else {
                                from.open = true;
                                continue;
                            };
                            from.open |= open;
                            // The start can be in what it is added to.
                            let is_added = program.name(owner) == "java/net/URL" && index == 1;
                            waiting.extend(unit.list(about.arguments).first().filter(|_| is_added));
                            waiting.push(match (is_static, index) {
                                (true, _) => unit.list(about.arguments)[index],
                                (false, 0) => about.on?,
                                (false, _) => unit.list(about.arguments)[index - 1],
                            });
                        }
                        Target::Anything => {
                            from.open = true;
                            let place = self.anything(program, name, count, Part::Returned);
                            from.places.insert(place);
                        }
                    }
                }
            }
        }
        Some(())
    }

    /// The pieces of a text that `concat` or a builder makes, where all of it is
    /// one expression.
    fn built(&self, program: &Program, file: usize, call: u32) -> Option<Option<Vec<Id>>> {
        let unit = self.unit(file);
        let mut about = &unit.calls[call as usize];
        let owner = |on: Id| match self.known[file].kinds[on as usize] {
            Kind::Of(owner, 0) => program.name(owner),
            _ => "",
        };
        let Some(mut on) = about.on else {
            return Some(None);
        };
        let arguments = unit.list(about.arguments);
        if program.name(about.name) == "concat" && owner(on) == "java/lang/String" {
            return Some(arguments.first().map(|other| vec![on, *other]));
        }
        if program.name(about.name) != "toString" || !is_builder(owner(on)) {
            return Some(None);
        }
        let mut pieces = Vec::new();
        loop {
            self.budget.spend(1)?;
            let Node::Call(before) = unit.node(on) else {
                return Some(None);
            };
            about = &unit.calls[before as usize];
            let arguments = unit.list(about.arguments);
            if pieces.len() > MAX_PIECES || arguments.len() > 1 {
                return Some(None);
            }
            pieces.extend(arguments);
            match about.on {
                Some(earlier) if program.name(about.name) == "append" => on = earlier,
                None if about.made.is_some() => break,
                _ => return Some(None),
            }
        }
        // `new StringBuilder(32)`
        let size = pieces.last().map(|id| unit.node(*id));
        let is_size = !unit.list(about.arguments).is_empty();
        if is_size && matches!(size, Some(Node::Number(_))) {
            pieces.pop();
        }
        pieces.reverse();
        Some(Some(pieces))
    }

    /// A text that is put together when the program runs.
    fn whole(
        &mut self,
        program: &mut Program,
        (file, id): (usize, Id),
        pieces: &[Id],
        depth: usize,
        from: &mut Origins,
    ) -> Option<()> {
        self.budget.spend(pieces.len())?;
        // The rest of an address doesn't change how to get to it.
        if let Some(start) = self.scheme(program, file, &pieces[..pieces.len().min(1)]) {
            from.texts.insert(start);
            return Some(());
        }
        let unit = self.unit(file);
        let texts = pieces.iter().filter_map(|id| match unit.node(*id) {
            Node::Text(text) => Some(text),
            _ => None,
        });
        let texts = texts.filter(|text| says_enough(program.name(*text)));
        from.parts.extend(texts);
        if pieces.len() > MAX_PIECES || depth >= MAX_DEPTH {
            from.open = true;
            return Some(());
        }
        let place = Place {
            class: unit.classes[unit.class_of(id) as usize].path,
            name: program.number(&format!("+{id}")),
            kind: program.number(""),
            part: Part::Field,
        };
        from.places.insert(place);
        if self.joined.contains(&place) {
            return Some(());
        }
        let mut sections = Vec::new();
        for id in pieces {
            let constant = self.constant(program, (file, *id), MAX_CONSTANTS);
            sections.push(match constant {
                Some(Constant::Text(text)) => Section::Text(text),
                Some(Constant::Number(number)) => Section::Text(number.to_string()),
                None => Section::From(self.of(program, file, *id, depth + 1)),
            });
        }
        from.wholes.push((place, sections));
        Some(())
    }

    /// Have the program put a text together, with the texts of its pieces
    /// written here.
    fn joins(
        &mut self,
        into: &mut Cryptography,
        (place, sections): (Place, Vec<Section>),
        parts: &BTreeSet<Name>,
        spot: Spot,
    ) {
        if into.java.program.is_full() || !self.joined.insert(place) {
            return;
        }
        let mut pieces = Vec::new();
        for section in sections {
            pieces.push(match section {
                Section::Text(text) => Piece::Text(text.into()),
                Section::From(from) => {
                    for inner in from.wholes {
                        self.joins(into, inner, parts, spot);
                    }
                    let texts = self.write(into, &from.texts, spot);
                    let mut places: Vec<_> = from.places.into_iter().collect();
                    if from.open {
                        places.push(self.unknown(into));
                    }
                    Piece::Any(texts, places)
                }
            });
        }
        // Something in it has to say where it is written.
        let empty = into.java.program.number("");
        let here = self.write(into, &BTreeSet::from([empty]), spot);
        pieces.push(Piece::Any(here, Vec::new()));
        let otherwise = self.write(into, parts, spot);
        into.java.program.joins(place, pieces, otherwise);
    }

    fn unknown(&mut self, into: &mut Cryptography) -> Place {
        let program = &mut into.java.program;
        let name = program.number(ANYTHING);
        let place = self.anything(program, name, 0, Part::Field);
        program.opens(place);
        place
    }

    fn write(
        &mut self,
        into: &mut Cryptography,
        texts: &BTreeSet<Name>,
        spot: Spot,
    ) -> Vec<Written> {
        let mut out = Vec::new();
        for text in texts {
            if let Some(origin) = self.origin(into, spot) {
                out.push((*text, origin));
            }
        }
        out
    }

    fn seen(&self, program: &Program, symbol: &str, spot: Spot) -> Occurrence {
        let method = self.all.method((spot.file, spot.method));
        let class = self.all.class((spot.file, method.class));
        let class = program.name(class.path).replace('/', ".");
        Occurrence {
            evidence: Evidence::Source,
            location: self.all.files[spot.file].path.clone(),
            line: spot.line,
            symbol: symbol.to_owned(),
            caller: Some(match spot.is_class {
                true => class,
                false => format!("{class}.{}", program.name(method.name)),
            }),
            source: None,
        }
    }

    /// A number for where a name is written.
    fn origin(&mut self, into: &mut Cryptography, spot: Spot) -> Option<u32> {
        if self.last != Some(spot) {
            let place = self.seen(&into.java.program, "", spot);
            let size = place.location.len() + place.caller.as_ref().map_or(0, String::len);
            self.budget.spend(size / 8)?;
            if !into.keep(size + size_of::<Occurrence>()) {
                into.missed(&place.location, MORE_PLACES);
                return None;
            }
            into.java.origins.push(place);
            self.last = Some(spot);
        }
        u32::try_from(into.java.origins.len() - 1).ok()
    }

    fn flows(&mut self, into: &mut Cryptography, value: Id, to: Place, spot: Spot) {
        if into.java.program.is_full() {
            return;
        }
        let from = self.from(into, value, spot);
        for place in from.places {
            into.java.program.flows(place, to);
        }
        let mut open = from.open;
        for text in from.texts {
            let name = into.java.program.name(text);
            let start = names::start(name);
            let text = if start.len() < name.len() {
                let start = start.to_owned();
                into.java.program.number(&start)
            } else {
                text
            };
            let name = into.java.program.name(text);
            if !is_name(name) && !is_piece(name) {
                open = true;
            } else if let Some(origin) = self.origin(into, spot) {
                into.java.program.writes((text, origin), to);
            }
        }
        if open {
            into.java.program.opens(to);
        }
    }

    /// Code that is made when it runs takes the place of an interface's method.
    fn made(&self, into: &mut Cryptography, file: usize, value: Id, kind: Option<Name>) {
        let is_function = match self.unit(file).node(value) {
            Node::Function => true,
            Node::Any(all) | Node::List(all) => {
                let all = self.unit(file).list(all);
                self.budget.spend(all.len());
                all.iter()
                    .any(|id| self.unit(file).node(*id) == Node::Function)
            }
            _ => false,
        };
        let Some(kind) = kind.filter(|_| is_function) else {
            return;
        };
        for class in self.line(kind).iter() {
            for name in self.all.missing.get(class).into_iter().flatten() {
                self.budget.spend(1);
                into.java.program.made_later(*class, *name);
            }
        }
    }

    /// What a file does with names.
    fn uses(&mut self, into: &mut Cryptography, file: usize) {
        let unit = self.unit(file);
        let field_kind = into.java.program.number("");
        let mut libraries = HashSet::new();
        let spot = |method: u32, line: Option<u32>, call: Option<u32>| Spot {
            file,
            method,
            line,
            call,
            is_class: false,
        };
        for call in 0..unit.calls.len() as u32 {
            if self.budget.spend(8).is_none() || into.java.program.is_full() {
                break;
            }
            self.call(into, file, call, &mut libraries);
        }
        for (id, method, line) in &unit.constants {
            let program = &mut into.java.program;
            let Some((class, name)) = self.stands_for(program, file, *id) else {
                continue;
            };
            let (class, name) = (program.name(class), program.name(name));
            let symbol = libraries::symbol(class, name);
            let spot = spot(*method, Some(*line), None);
            for algorithm in libraries::by_constant(class, name) {
                let place = self.seen(&into.java.program, &symbol, spot);
                into.found(algorithm, None, place);
            }
        }
        for (method, line, asked, is_certain) in &unit.unchecked {
            let spot = spot(*method, Some(*line), None);
            self.tells(into, asked.turns(), asked.symbol(), spot, *is_certain);
        }
        for field in &unit.fields {
            let Some(value) = field.value else { continue };
            let at = (file, field.class);
            let kind = self.resolve(&mut into.java.program, at, field.kind.name);
            self.made(into, file, value, kind);
            self.takes_open(into, value, spot(field.method, Some(field.line), None));
            if self.is_text(&mut into.java.program, at, field.kind) {
                let to = Place {
                    class: unit.classes[field.class as usize].path,
                    name: field.name,
                    kind: field_kind,
                    part: Part::Field,
                };
                self.flows(into, value, to, spot(field.method, Some(field.line), None));
            }
        }
        for set in &unit.sets {
            self.takes_open(into, set.value, spot(set.method, Some(set.line), None));
            let Some(field) = self.known[file].fields[set.to as usize] else {
                continue;
            };
            let about = self.all.field(field);
            let at = (field.0, about.class);
            let kind = self.resolve(&mut into.java.program, at, about.kind.name);
            self.made(into, file, set.value, kind);
            if self.is_text(&mut into.java.program, at, about.kind) {
                let to = Place {
                    class: self.unit(field.0).classes[about.class as usize].path,
                    name: about.name,
                    kind: field_kind,
                    part: Part::Field,
                };
                self.flows(into, set.value, to, spot(set.method, Some(set.line), None));
            }
        }
        for variable in &unit.variables {
            let at = (file, variable.class);
            let kind = self.resolve(&mut into.java.program, at, variable.kind.name);
            for value in &variable.values {
                self.made(into, file, *value, kind);
            }
        }
        for (number, method) in (0..).zip(&unit.methods) {
            let at = (file, method.class);
            let kind = self.resolve(&mut into.java.program, at, method.returns.name);
            for (value, line) in &method.returned {
                self.made(into, file, *value, kind);
                self.takes_open(into, *value, spot(number, Some(*line), None));
                if self.signatures[file][number as usize].gives_text {
                    let to = self.place((file, number), Part::Returned);
                    self.flows(into, *value, to, spot(number, Some(*line), None));
                }
            }
        }
        for handle in &unit.handles {
            let class = match self.known[file].kinds[handle.on as usize] {
                Kind::Of(class, _) | Kind::Class(class) => Some(class),
                _ => None,
            };
            let methods = class.map(|class| self.methods(class, handle.name));
            let methods = methods.unwrap_or_default();
            if let (true, Some(class)) = (methods.is_empty(), class) {
                let spot = spot(handle.method, Some(handle.line), None);
                self.hands_on(into, class, handle.name, spot);
                let factory = self.factory(&into.java.program, class, handle.name);
                if factory.is_some() {
                    chosen(into, &self.all.files[file].path);
                }
            }
            for method in methods {
                self.opens(&mut into.java.program, method);
            }
        }
        for (at, class) in (0..).zip(&unit.classes) {
            for above in &class.above {
                let program = &mut into.java.program;
                let above = self.resolve(program, (file, at), above.name);
                let known = above.filter(|above| libraries::has_methods(program.name(*above)));
                if let Some(above) = known.filter(|above| !self.all.classes.contains_key(above)) {
                    self.not_told(into, above, None, file);
                }
            }
        }
        self.cases(into, file);
        self.names(into, file);
        self.written_out(into, file);
        self.derives(into, file);
    }

    /// A method of a known library that isn't known here is reported.
    fn leaves(&self, into: &mut Cryptography, class: Name, name: Name, file: usize) {
        let program = &into.java.program;
        if libraries::is_left(program.name(class), program.name(name)) {
            self.not_told(into, class, Some(name), file);
        }
    }

    fn not_told(&self, into: &mut Cryptography, class: Name, name: Option<Name>, file: usize) {
        let program = &into.java.program;
        let name = name.map_or("<init>", |name| program.name(name));
        let what = crate::crypto::name(&libraries::symbol(program.name(class), name));
        into.missed(
            &self.all.files[file].path,
            format!("uses {what}, and what that does is not told from source yet"),
        );
    }

    /// `DigestUtils::md5Hex`, which is called by who gets it.
    fn hands_on(&self, into: &mut Cryptography, class: Name, name: Name, spot: Spot) {
        let program = &into.java.program;
        let (path, called) = (program.name(class), program.name(name));
        if commands::starts(path, called).is_some() {
            let command = commands::Command {
                words: Vec::new(),
                is_line: false,
                is_all: false,
                is_changed: false,
                from: None,
                at: self.seen(program, "", spot),
            };
            return keep_command(into, command);
        }
        let mut does = libraries::by_call(path, called).unwrap_or_default();
        does.extend(by_class(path).map(|(algorithm, _)| algorithm));
        let place = self.seen(program, &libraries::symbol(path, called), spot);
        for algorithm in does {
            into.found(algorithm, None, place.clone());
        }
        self.leaves(into, class, name, spot.file);
    }

    /// `case HMAC_MD5:`, which doesn't say of which class that is. It is one that the
    /// file imports.
    fn cases(&self, into: &mut Cryptography, file: usize) {
        let unit = self.unit(file);
        if unit.cases.is_empty() {
            return;
        }
        let mut classes = BTreeSet::new();
        for import in &unit.imports {
            let program = &mut into.java.program;
            let path = program.name(import.path).to_owned();
            self.budget.spend(path.len() + 16);
            let class = self.full(program, &path);
            if libraries::has_constants(program.name(class))
                && !self.all.classes.contains_key(&class)
            {
                classes.insert(class);
            }
        }
        for (name, method, line) in &unit.cases {
            for class in &classes {
                if self.budget.spend(8).is_none() {
                    return;
                }
                let program = &into.java.program;
                let (class, name) = (program.name(*class), program.name(*name));
                let symbol = libraries::symbol(class, name);
                let spot = Spot {
                    file,
                    method: *method,
                    line: Some(*line),
                    call: None,
                    is_class: false,
                };
                for algorithm in libraries::by_constant(class, name) {
                    let place = self.seen(&into.java.program, &symbol, spot);
                    into.found(algorithm, None, place);
                }
            }
        }
    }

    /// A method that is passed on is called with who knows what.
    fn opens(&self, program: &mut Program, method: At) {
        let texts = &self.signatures[method.0][method.1 as usize].texts;
        self.budget.spend(texts.len());
        for (index, _) in (1..).zip(texts).filter(|(_, is_text)| **is_text) {
            program.opens(self.place(method, Part::Parameter(index)));
        }
    }

    /// The method of a class that is for what is outside of all others.
    fn of_class(&self, file: usize, class: u32) -> Option<u32> {
        let methods = self.unit(file).methods.iter();
        let method = methods
            .take_while(|method| method.class <= class)
            .position(|method| method.class == class)?;
        self.budget.spend(method);
        u32::try_from(method).ok()
    }

    /// Algorithms that a class does itself.
    fn written_out(&self, into: &mut Cryptography, file: usize) {
        for (name, class, line) in &self.unit(file).marks {
            let Some(method) = self.of_class(file, *class) else {
                continue;
            };
            let spot = Spot {
                file,
                method,
                line: Some(*line),
                call: None,
                is_class: true,
            };
            let place = self.seen(&into.java.program, &numbers::symbol(name), spot);
            let algorithm = algorithm(name).expect("marks have known names");
            into.found(algorithm, None, place);
        }
    }

    /// Key derivations that a class does itself, with a hash of Java. What it and its
    /// methods are called says which.
    fn derives(&self, into: &mut Cryptography, file: usize) {
        let unit = self.unit(file);
        let program = &into.java.program;
        self.budget
            .spend(unit.classes.len() + unit.methods.len() + unit.fields.len());
        // What each class is called, and what it is in.
        let mut called: Vec<BTreeSet<&'static str>> = Vec::new();
        for about in &unit.classes {
            let outer = about.outer.and_then(|outer| called.get(outer as usize));
            let mut names = outer.cloned().unwrap_or_default();
            names.extend(derivations::named(program.name(about.simple)));
            called.push(names);
        }
        let mut methods: BTreeMap<u32, (u32, Vec<&str>)> = BTreeMap::new();
        for (at, method) in (0..).zip(&unit.methods) {
            let (_, all) = methods.entry(method.class).or_insert((at, Vec::new()));
            if method.has_code {
                all.push(program.name(method.name));
            }
        }
        // The first method of each class, and what its steps say.
        let mut about = BTreeMap::new();
        for (class, (first, all)) in methods {
            let names = all.iter().flat_map(|name| derivations::named(name));
            called[class as usize].extend(names);
            let steps = derivations::of_steps(all.into_iter());
            about.insert(class, (first, steps));
        }
        let has_steps = about.values().any(|(_, steps)| steps.is_some());
        if !has_steps && called.iter().all(BTreeSet::is_empty) {
            return;
        }
        for (class, (line, has_mac)) in self.hashes(program, unit) {
            let Some(&(method, steps)) = about.get(&class) else {
                continue;
            };
            let mut names = std::mem::take(&mut called[class as usize]);
            names.extend(steps.filter(|_| has_mac));
            for name in names {
                let spot = Spot {
                    file,
                    method,
                    line: Some(line),
                    call: None,
                    is_class: true,
                };
                let place = self.seen(&into.java.program, &derivations::symbol(name), spot);
                let algorithm = algorithm(name).expect("derivations have known names");
                into.found(algorithm, None, place);
            }
        }
    }

    /// Where each class first takes a hash of Java, and whether it takes an HMAC.
    fn hashes(&self, program: &Program, unit: &Unit) -> BTreeMap<u32, (u32, bool)> {
        self.budget.spend(unit.calls.len() + unit.handles.len());
        let mut is_imported = [false; HASHES.len()];
        let mut is_static = is_imported;
        for import in &unit.imports {
            let path = program.name(import.path).replace('.', "/");
            for (at, hash) in HASHES.iter().enumerate() {
                let (package, _) = hash.rsplit_once('/').unwrap_or_default();
                match import.is_static {
                    true => {
                        let made = path.strip_suffix("/getInstance").unwrap_or(&path);
                        is_static[at] |= made == *hash;
                    }
                    false => is_imported[at] |= path == *hash || import.is_all && path == package,
                }
            }
        }
        let hash = |name: Name| {
            let name = program.name(name);
            let mut all = HASHES.iter().zip(is_imported);
            all.position(|(hash, is_imported)| {
                (is_imported || name.contains('.')) && is_named(name, hash)
            })
        };
        let fields = unit.fields.iter();
        let fields = fields.filter_map(|field| Some((field.name, hash(field.kind.name)?)));
        let fields: BTreeMap<_, _> = fields.collect();
        let made_of = unit.made_of.iter();
        let made_of = made_of.filter_map(|(name, class)| Some((*class, hash(*name)?)));
        let made_of: BTreeMap<_, _> = made_of.collect();
        let given = |on: Id, class: u32| match unit.nodes()[on as usize] {
            Node::Local(local) => hash(unit.variables[local as usize].kind.name),
            Node::Name(name) => hash(name).or_else(|| fields.get(&name).copied()),
            // `this.mac`, `javax.crypto.Mac`
            Node::Field(of, name) => fields.get(&name).copied().or_else(|| {
                let Node::Field(_, package) = unit.nodes()[of as usize] else {
                    return None;
                };
                let end = format!("/{}/{}", program.name(package), program.name(name));
                HASHES.iter().position(|hash| hash.ends_with(&end))
            }),
            // `macs.get().doFinal(…)`
            Node::Call(_) => made_of.get(&class).copied(),
            _ => None,
        };
        let mut out: BTreeMap<u32, (u32, bool)> = BTreeMap::new();
        let mut takes = |hash: Option<usize>, class: u32, line: u32| {
            if let Some(hash) = hash {
                let (_, has_mac) = out.entry(class).or_insert((line, false));
                *has_mac |= HASHES[hash] == MAC;
            }
        };
        for call in &unit.calls {
            let class = unit.methods[call.method as usize].class;
            let hash = match call.on {
                Some(_) if program.name(call.name) == COMPARES.1 => None,
                Some(on) => given(on, class).filter(|_| {
                    let is_call = matches!(unit.nodes()[on as usize], Node::Call(_));
                    !is_call || HASHED.contains(&program.name(call.name))
                }),
                None if program.name(call.name) == "getInstance" => {
                    is_static.iter().position(|is_static| *is_static)
                }
                None => None,
            };
            takes(hash, class, call.line);
        }
        for handle in &unit.handles {
            let class = unit.methods[handle.method as usize].class;
            takes(given(handle.on, class), class, handle.line);
        }
        out
    }

    /// Texts that something else in the checkout can take for a name.
    fn names(&mut self, into: &mut Cryptography, file: usize) {
        let unit = self.unit(file);
        let path = &self.all.files[file].path;
        for (text, class, line) in &unit.names {
            let archive = archive(path);
            let known = into.java.choices.get(archive).map_or(0, BTreeSet::len);
            if known >= MAX_CHOICES || !into.keep(archive.len() + 32) {
                into.missed(path, "names more algorithms than are listed");
                return;
            }
            let Some(method) = self.of_class(file, *class) else {
                continue;
            };
            let spot = Spot {
                file,
                method,
                line: Some(*line),
                call: None,
                is_class: true,
            };
            let Some(origin) = self.origin(into, spot) else {
                return;
            };
            for algorithm in choice(into.java.program.name(*text)) {
                let choices = into.java.choices.entry(archive.to_owned()).or_default();
                choices.insert((algorithm, *text, origin));
            }
        }
    }

    fn call(
        &mut self,
        into: &mut Cryptography,
        file: usize,
        call: u32,
        libraries: &mut HashSet<(u32, Name)>,
    ) {
        let unit = self.unit(file);
        let about = &unit.calls[call as usize];
        let arguments = unit.list(about.arguments);
        let target = self.target(&mut into.java.program, &self.known[file], file, call);
        let mut spot = Spot {
            file,
            method: about.method,
            line: Some(about.line),
            call: None,
            is_class: false,
        };
        self.turns_off(into, call, &target, spot);
        if !matches!(target, Target::Methods(_)) {
            self.reflects(into, file, call);
        }
        match target {
            Target::Outside(owner) => {
                let program = &mut into.java.program;
                // `super("SHA-256")` makes one, like `new`.
                let name = match program.name(about.name) {
                    "<super>" => program.number("<init>"),
                    _ => about.name,
                };
                let program = &into.java.program;
                let path = program.name(owner);
                // `Ed25519Sign.KeyPair.newKeyPair()`
                let outer = path.split_once('$').map_or(path, |(outer, _)| outer);
                if let Some((algorithm, function)) = by_class(outer) {
                    let class = unit.methods[about.method as usize].class;
                    if libraries.insert((class, owner)) {
                        let last = outer.rsplit('/').next().unwrap_or(outer);
                        let place = self.seen(program, last, spot);
                        into.found(algorithm, function, place);
                    }
                    return;
                }
                let called = program.name(name);
                let does = libraries::by_call(path, called).unwrap_or_default();
                if !does.is_empty() {
                    let place = self.seen(program, &libraries::symbol(path, called), spot);
                    for algorithm in does {
                        into.found(algorithm, None, place.clone());
                    }
                }
                self.leaves(into, owner, name, file);
                let program = &into.java.program;
                let path = program.name(owner);
                // Only these take any number of names, one after the other.
                let most = if is_key_builder(path) {
                    arguments.len()
                } else {
                    1
                };
                let name = program.name(name);
                if let Some(takes) = commands::starts(path, name) {
                    self.starts(into, (file, call), takes, spot);
                    return;
                }
                if let Some((index, symbol)) = opened(path, name) {
                    if let Some(address) = self.address(program, path, (file, call), index) {
                        let asked = Asked {
                            on: CONNECTION,
                            argument: index,
                            symbol,
                        };
                        self.ask(into, &asked, (file, call), address, spot);
                    }
                    return;
                }
                if let Some(symbol) = plain_tls(path, name) {
                    let place = self.seen(program, symbol, spot);
                    into.found(tls(), None, place);
                    return;
                }
                if let Some(asked) = asks(path, name, TAKES, 1) {
                    for argument in arguments.iter().take(most) {
                        // `MessageDigestAlgorithms.SHA_256` is told as what it is.
                        if self
                            .stands_for(&mut into.java.program, file, *argument)
                            .is_some()
                        {
                            continue;
                        }
                        self.ask(into, &asked, (file, call), *argument, spot);
                    }
                }
            }
            Target::Methods(methods) => {
                let mut to = Vec::new();
                for method in methods {
                    let texts = self.signatures[method.0][method.1 as usize].texts.clone();
                    let of = self.all.method(method);
                    if self.budget.spend(texts.len() + arguments.len()).is_none() {
                        return;
                    }
                    for (index, argument) in arguments.iter().enumerate() {
                        let last = texts.len().saturating_sub(1);
                        let index = if of.takes_more {
                            index.min(last)
                        } else {
                            index
                        };
                        let kind = of.parameters[index].name;
                        let kind = self.resolve(&mut into.java.program, (method.0, of.class), kind);
                        self.made(into, file, *argument, kind);
                        if texts[index] {
                            let part = Part::Parameter(index as u16 + 1);
                            to.push((*argument, self.place(method, part)));
                        }
                    }
                }
                spot.call = (to.len() > 1).then_some(call);
                for (argument, to) in to {
                    self.flows(into, argument, to, spot);
                }
            }
            Target::Anything => {
                if arguments
                    .first()
                    .is_some_and(|name| self.is_choice(into, file, call, *name))
                {
                    chosen(into, &self.all.files[file].path);
                }
                spot.call = (arguments.len() > 1).then_some(call);
                for (index, argument) in (1..).zip(arguments) {
                    let is_other = matches!(
                        unit.node(*argument),
                        Node::Number(_) | Node::Truth(_) | Node::Function
                    );
                    if index > 255 || is_other {
                        continue;
                    }
                    let program = &mut into.java.program;
                    let part = Part::Parameter(index);
                    let to = self.anything(program, about.name, arguments.len(), part);
                    self.flows(into, *argument, to, spot);
                }
            }
        }
    }

    /// A program is started. What it is given is taken as it is written here.
    fn starts(
        &mut self,
        into: &mut Cryptography,
        (file, call): At,
        takes: commands::Takes,
        spot: Spot,
    ) {
        let unit = self.unit(file);
        let arguments = unit.list(unit.calls[call as usize].arguments).to_vec();
        let command = |of: &Self, into: &Cryptography| commands::Command {
            words: Vec::new(),
            is_line: false,
            is_all: true,
            is_changed: false,
            from: None,
            at: of.seen(&into.java.program, "", spot),
        };
        let Some(first) = arguments.first().copied() else {
            // `builder.command().add("openssl")`
            let is_made = unit.calls[call as usize].made.is_some();
            if !is_made && self.gives_away(into, file, Node::Call(call)) != Some(false) {
                let mut command = command(self, into);
                command.is_all = false;
                keep_command(into, command);
            }
            return;
        };
        // `new ProcessBuilder("openssl", "md5")`
        if takes == commands::Takes::Words && arguments.len() > 1 {
            let mut command = command(self, into);
            for word in arguments {
                command.is_all &= self.adds(into, (file, word), spot, &mut command).is_some();
            }
            return keep_command(into, command);
        }
        // `isWindows ? new String[] {…} : new String[] {…}`
        let all = match unit.node(self.only(file, first)) {
            Node::Any(all) => unit.list(all).to_vec(),
            _ => vec![first],
        };
        for value in all.into_iter().take(commands::MAX_COMMANDS) {
            let mut command = command(self, into);
            let is_text = {
                let kind = self.known[file].kinds[value as usize];
                let is_text = matches!(kind, Kind::Of(kind, 0)
                    if into.java.program.name(kind) == TEXT_CLASS);
                let id = self.only(file, value);
                let is_array = match unit.node(id) {
                    Node::List(_) => true,
                    // `"openssl md5".split(" ")`
                    Node::Call(call) => {
                        let name = unit.calls[call as usize].name;
                        into.java.program.name(name) == "split"
                    }
                    _ => false,
                };
                is_text && !is_array
            };
            let whole = if is_text {
                command.is_line = takes == commands::Takes::Line;
                // `CommandLine.parse("openssl").addArgument("md5")`
                if command.is_line {
                    let program = &into.java.program;
                    let is_more = |other: &parse::Call| {
                        other.method == unit.calls[call as usize].method
                            && commands::is_more(program.name(other.name))
                    };
                    if self.budget.spend(unit.calls.len()).is_none() {
                        return;
                    }
                    command.is_all = !unit.calls.iter().any(is_more);
                }
                self.adds(into, (file, value), spot, &mut command)
            } else {
                self.words(into, (file, value), spot, 0, &mut command)
            };
            if takes == commands::Takes::Program {
                command.grows();
            }
            command.is_all &= whole.is_some();
            keep_command(into, command);
        }
    }

    /// The words that an array or a list has, in their order. `None` if there can be
    /// others.
    fn words(
        &mut self,
        into: &mut Cryptography,
        (file, id): (usize, Id),
        spot: Spot,
        depth: usize,
        command: &mut commands::Command,
    ) -> Option<()> {
        self.budget.spend(16)?;
        if depth > commands::MAX_DEEP {
            return None;
        }
        let unit = self.unit(file);
        if let Some(field) = self.known[file].fields[id as usize] {
            let about = self.all.field(field);
            let value = about.value.filter(|_| about.is_constant)?;
            self.words(into, (field.0, value), spot, depth + 1, command)?;
            return (!self.changes(field)?).then_some(());
        }
        let value = self.only(file, id);
        let variable = match unit.node(id) {
            variable @ Node::Local(_) => Some(variable),
            _ => None,
        };
        let call = match unit.node(value) {
            Node::List(all) => {
                for word in unit.list(all).to_vec() {
                    self.adds(into, (file, word), spot, command)?;
                }
                if let Some(variable) = variable {
                    command.is_changed |= self.gives_away(into, file, variable)?;
                }
                return (!command.is_changed).then_some(());
            }
            Node::Call(call) => call,
            _ => return None,
        };
        let about = &unit.calls[call as usize];
        let arguments = unit.list(about.arguments).to_vec();
        if about.is_nameless {
            return None;
        }
        let Target::Outside(owner) =
            self.target(&mut into.java.program, &self.known[file], file, call)
        else {
            return None;
        };
        let program = &into.java.program;
        let (owner, name) = (program.name(owner), program.name(about.name));
        if about.made.is_some() && commands::is_list(owner) {
            let before = command.words.len();
            let kinds = &self.known[file].kinds;
            // `new ArrayList<>(16)`
            let is_size = |id: &Id| {
                matches!(kinds[*id as usize], Kind::Unknown)
                    && !matches!(unit.node(self.only(file, *id)), Node::Call(_))
            };
            if let Some(first) = arguments.first().filter(|id| !is_size(id)) {
                self.words(into, (file, *first), spot, depth + 1, command)?;
            }
            // What is added to it, in the order of the code.
            let Some(variable) = variable else {
                return (command.words.len() > before).then_some(());
            };
            self.budget.spend(unit.calls.len())?;
            for call in &unit.calls {
                let is_on = |id: Id| unit.node(id) == variable;
                let given = unit.list(call.arguments);
                let name = into.java.program.name(call.name);
                if !call.on.is_some_and(is_on) {
                    // `Collections.addAll(words, "openssl", "md5")`
                    if let ("addAll", [list, words @ ..]) = (name, given) {
                        let is_array = |id: &Id| {
                            !matches!(self.known[file].kinds[*id as usize], Kind::Of(_, 0))
                                || matches!(unit.node(self.only(file, *id)), Node::List(_))
                        };
                        match words {
                            _ if !is_on(*list) => {}
                            [all] if is_array(all) => {
                                self.words(into, (file, *all), spot, depth + 1, command)?;
                            }
                            words => {
                                for word in words {
                                    self.adds(into, (file, *word), spot, command)?;
                                }
                            }
                        }
                    }
                    continue;
                }
                match (name, given) {
                    ("add" | "addLast", [word]) => {
                        self.adds(into, (file, *word), spot, command)?;
                    }
                    ("addAll", [more]) => {
                        self.words(into, (file, *more), spot, depth + 1, command)?;
                    }
                    ("add" | "addAll", _) => command.is_changed = true,
                    (name, _) if commands::rewrites(name) => command.is_changed = true,
                    _ => {}
                }
            }
            let is_whole = command.words.len() > before && !command.is_changed;
            if is_whole && self.gives_away(into, file, variable)? {
                command.grows();
            }
            return is_whole.then_some(());
        }
        let known = commands::lists(owner, name)?;
        match (known, about.on, &arguments[..]) {
            (commands::Lists::Split, Some(line), _) => {
                let is_first = command.words.is_empty();
                self.adds(into, (file, line), spot, command)?;
                command.is_line = is_first;
                is_first.then_some(())
            }
            (commands::Lists::Same, Some(list), _) if name == "toArray" => {
                self.words(into, (file, list), spot, depth + 1, command)
            }
            (commands::Lists::Same, _, [list]) => {
                self.words(into, (file, *list), spot, depth + 1, command)
            }
            (commands::Lists::Of, _, [list])
                if matches!(unit.node(self.only(file, *list)), Node::List(_)) =>
            {
                self.words(into, (file, *list), spot, depth + 1, command)
            }
            (commands::Lists::Of, _, words) => {
                for word in words {
                    self.adds(into, (file, *word), spot, command)?;
                }
                Some(())
            }
            _ => None,
        }
    }

    /// Whether a list or an array gets to anything that can put something into it. That
    /// is the one in a variable or, where nothing may add to it either, the one that a
    /// call gives back.
    fn gives_away(&self, into: &mut Cryptography, file: usize, node: Node) -> Option<bool> {
        let unit = self.unit(file);
        let of = |id: Id| {
            let other = unit.node(id);
            let Node::Any(all) = other else {
                return Some(other == node);
            };
            let all = unit.list(all);
            self.budget.spend(all.len())?;
            Some(all.iter().any(|id| unit.node(*id) == node))
        };
        self.budget
            .spend(unit.variables.len() + unit.sets.len() + unit.handles.len())?;
        // `other = words;`
        for variable in &unit.variables {
            // `for (String word : words)`
            let kind = variable.kind;
            if kind.arrays == 0 && into.java.program.name(kind.name) == "String" {
                continue;
            }
            self.budget.spend(variable.values.len())?;
            for value in &variable.values {
                if of(*value)? {
                    return Some(true);
                }
            }
        }
        for set in &unit.sets {
            if of(set.value)? {
                return Some(true);
            }
        }
        let is_kept = |handle: &parse::Handle| unit.node(handle.on) == node;
        if unit.handles.iter().any(is_kept) {
            return Some(true);
        }
        let by_itself = matches!(node, Node::Call(_));
        for (number, call) in (0..).zip(&unit.calls) {
            let given = unit.list(call.arguments);
            self.budget.spend(1 + given.len())?;
            let name = into.java.program.name(call.name);
            let is_on = by_itself && call.on.is_some_and(|on| unit.node(on) == node);
            if is_on && (commands::rewrites(name) || matches!(name, "add" | "addAll" | "addLast")) {
                return Some(true);
            }
            let mut is_given = false;
            for id in given {
                is_given |= of(*id)?;
            }
            if !is_given || commands::only_says(name) {
                continue;
            }
            let program = &mut into.java.program;
            let target = self.target(program, &self.known[file], file, number);
            let Target::Outside(owner) = target else {
                return Some(true);
            };
            let (owner, name) = (program.name(owner), program.name(call.name));
            let only_reads = commands::starts(owner, name).is_some()
                || commands::lists(owner, name).is_some()
                || commands::is_list(owner)
                || owner == "java/util/Arrays" && name != "fill"
                || matches!(name, "addAll" | "containsAll" | "equals")
                    && !(by_itself && owner == "java/util/Collections");
            if !only_reads {
                return Some(true);
            }
        }
        Some(false)
    }

    /// Whether something is put into a field after its start.
    fn changes(&mut self, field: At) -> Option<bool> {
        if self.changed.is_none() {
            let mut changed = HashSet::new();
            for (file, known) in self.known.iter().enumerate() {
                let sets = &self.unit(file).sets;
                self.budget.spend(1 + sets.len())?;
                changed.extend(sets.iter().filter_map(|set| known.fields[set.to as usize]));
            }
            self.changed = Some(changed);
        }
        Some(self.changed.as_ref()?.contains(&field))
    }

    fn adds(
        &mut self,
        into: &mut Cryptography,
        at: (usize, Id),
        spot: Spot,
        command: &mut commands::Command,
    ) -> Option<()> {
        if command.words.len() >= commands::MAX_WORDS {
            return None;
        }
        command.words.push(self.word(into, at, spot, 0)?);
        Some(())
    }

    fn word(
        &mut self,
        into: &mut Cryptography,
        (file, id): (usize, Id),
        spot: Spot,
        depth: usize,
    ) -> Option<commands::Word> {
        self.budget.spend(16)?;
        let unit = self.unit(file);
        let program = &mut into.java.program;
        let value = self.only(file, id);
        let text = match self.constant(program, (file, value), MAX_CONSTANTS) {
            Some(Constant::Text(text)) => Some(text),
            Some(Constant::Number(number)) => Some(number.to_string()),
            None => None,
        };
        if let Some(text) = text {
            self.budget.spend(text.len())?;
            return Some(vec![commands::Part::Text(text)]);
        }
        let pieces = match unit.node(value) {
            Node::Join(all) => Some(unit.list(all).to_vec()),
            Node::Call(call) => self.built(program, file, call)?,
            _ => None,
        };
        let is_kept = |pieces: &Vec<Id>| depth < MAX_DEPTH && pieces.len() <= MAX_PIECES;
        let Some(pieces) = pieces.filter(is_kept) else {
            let from = self.from(into, value, Spot { file, ..spot });
            let names = from.texts.iter();
            let texts: Vec<_> = names
                .map(|text| into.java.program.name(*text).to_owned())
                .collect();
            self.budget.spend(texts.iter().map(String::len).sum())?;
            let places = from.places.into_iter().collect();
            return Some(vec![commands::Part::Any(texts, places, from.open)]);
        };
        let mut word = Vec::new();
        for piece in pieces {
            word.extend(self.word(into, (file, piece), spot, depth + 1)?);
        }
        Some(word)
    }

    /// The class and name of a constant that is an algorithm of a library.
    fn stands_for(&self, program: &mut Program, file: usize, id: Id) -> Option<(Name, Name)> {
        self.budget.spend(2)?;
        let (class, name) = match self.unit(file).node(id) {
            Node::Field(on, name) => match self.known[file].kinds[on as usize] {
                Kind::Class(class) => (class, name),
                _ => return None,
            },
            // From `import static …SignatureAlgorithm.HS256`.
            Node::Name(name) => {
                let mut classes = self.imported(program, file, name).into_iter();
                let class = classes.find(|class| libraries::has_constants(program.name(*class)))?;
                (class, name)
            }
            _ => return None,
        };
        let is_outside = !self.all.classes.contains_key(&class);
        let found = libraries::by_constant(program.name(class), program.name(name));
        (is_outside && !found.is_empty()).then_some((class, name))
    }

    /// The check of certificates is turned off somewhere, or may be.
    fn tells(
        &self,
        into: &mut Cryptography,
        checks: Checks,
        symbol: &str,
        spot: Spot,
        is_certain: bool,
    ) {
        if is_certain {
            let place = self.seen(&into.java.program, symbol, spot);
            into.found_checked(checks, place);
        } else {
            into.missed(&self.all.files[spot.file].path, MAYBE);
        }
    }

    /// What a variable is set to, if that is one thing.
    fn only(&self, file: usize, value: Id) -> Id {
        let unit = self.unit(file);
        if let Node::Local(variable) = unit.node(value) {
            let variable = &unit.variables[variable as usize];
            if let ([value], None) = (&variable.values[..], variable.parameter) {
                return *value;
            }
        }
        value
    }

    /// Whether a value is `true`, if it always is what is written here.
    fn truth(&self, file: usize, value: Id) -> Option<bool> {
        let unit = self.unit(file);
        let value = self.only(file, value);
        let node = match self.known[file].fields[value as usize] {
            Some(field) => {
                let about = self.all.field(field);
                let value = about.value.filter(|_| about.is_constant)?;
                self.unit(field.0).node(value)
            }
            None => unit.node(value),
        };
        match node {
            Node::Truth(truth) => Some(truth),
            _ => None,
        }
    }

    /// Settings of libraries that turn the check of certificates off.
    fn turns_off(&self, into: &mut Cryptography, call: u32, target: &Target, spot: Spot) {
        let unit = self.unit(spot.file);
        let about = &unit.calls[call as usize];
        let arguments = unit.list(about.arguments);
        for argument in arguments {
            self.takes_open(into, *argument, spot);
        }
        let program = &mut into.java.program;
        let owner = match target {
            Target::Methods(_) => return,
            Target::Outside(owner) => Some(program.name(*owner)).filter(|owner| !owner.is_empty()),
            Target::Anything => None,
        };
        let name = program.name(about.name);
        if let (Some(owner), "<init>") = (owner, name) {
            if let Some((symbol, checks)) = checks::open_class(owner, None) {
                self.tells(into, checks, symbol, spot, true);
            }
            return;
        }
        if let (Some("java/lang/System"), "setProperty", [name, value]) = (owner, name, arguments) {
            let text = |id| {
                let id = self.only(spot.file, id);
                match self.constant(program, (spot.file, id), MAX_CONSTANTS) {
                    Some(Constant::Text(text)) => Some(text),
                    _ => None,
                }
            };
            if text(*name).as_deref() == Some(checks::PROPERTY) {
                let value = text(*value);
                let is_off = value.as_deref().map(|value| matches!(value, "" | "true"));
                if is_off != Some(false) {
                    let is_off = is_off.is_some();
                    self.tells(
                        into,
                        Checks::HostnameOff,
                        "System.setProperty",
                        spot,
                        is_off,
                    );
                }
            }
            return;
        }
        let Some((symbol, when, checks)) = checks::setting(owner, name, arguments.len()) else {
            return;
        };
        let is_off = match (when, arguments) {
            (checks::When::Always, []) => Some(true),
            (checks::When::Always, [value]) => {
                // With a context of its own it isn't known what that trusts.
                match unit.node(*value) {
                    Node::Text(_) => Some(true),
                    _ => return,
                }
            }
            (checks::When::True, [value]) => self.truth(spot.file, *value),
            (checks::When::False, [value]) => self.truth(spot.file, *value).map(|truth| !truth),
            _ => return,
        };
        if is_off != Some(false) {
            self.tells(into, checks, symbol, spot, is_off.is_some());
        }
    }

    /// See whether a value is a constant of a class that lets everything through.
    fn takes_open(&self, into: &mut Cryptography, value: Id, spot: Spot) {
        const MOST: usize = 16;
        let unit = self.unit(spot.file);
        let mut values = vec![value];
        if let Node::Local(variable) = unit.node(value) {
            let variable = &unit.variables[variable as usize];
            values = variable.values.iter().take(MOST).copied().collect();
        }
        let mut found = Vec::new();
        let mut count = 0;
        for value in values {
            let all = match unit.node(value) {
                Node::Any(all) | Node::List(all) => unit.list(all),
                _ => &[value],
            };
            for value in all.iter().take(MOST) {
                self.budget.spend(1);
                count += 1;
                let Node::Field(on, field) = unit.node(*value) else {
                    continue;
                };
                if let Kind::Class(class) = self.known[spot.file].kinds[on as usize] {
                    let program = &into.java.program;
                    let names = (program.name(class), Some(program.name(field)));
                    found.extend(checks::open_class(names.0, names.1));
                }
            }
        }
        for (symbol, checks) in found {
            self.tells(into, checks, symbol, spot, count == 1);
        }
    }

    fn ask(
        &mut self,
        into: &mut Cryptography,
        asked: &Asked,
        (file, call): At,
        value: Id,
        spot: Spot,
    ) {
        let from = self.from(into, value, spot);
        let texts: Vec<String> = from
            .texts
            .iter()
            .map(|text| into.java.program.name(*text).to_owned())
            .collect();
        let texts: Vec<&str> = texts.iter().map(String::as_str).collect();
        // One that is written here is told with what it is for.
        if asked.on == CURVE
            && from.places.is_empty()
            && !from.open
            && texts.iter().all(|text| curve(text).is_some())
        {
            return;
        }
        let parameters = self.parameters(&into.java.program, file, call);
        let at = self.seen(&into.java.program, asked.symbol, spot);
        let places = from.places.into_iter().collect();
        ask(into, asked, (&texts, places, from.open), parameters, &at);
    }

    /// How to get to the address that the first text of these starts.
    fn scheme(&self, program: &mut Program, file: usize, pieces: &[Id]) -> Option<Name> {
        let mut pieces = pieces.iter();
        let text =
            pieces.find_map(
                |id| match self.constant(program, (file, *id), MAX_CONSTANTS) {
                    Some(Constant::Text(text)) => Some(text),
                    _ => None,
                },
            )?;
        Some(program.number(names::scheme(&text)?))
    }

    /// The argument of a call that can be an address, counted with the object
    /// itself as the first.
    fn address(
        &self,
        program: &Program,
        owner: &str,
        (file, call): (usize, u32),
        index: usize,
    ) -> Option<Id> {
        let unit = self.unit(file);
        let about = &unit.calls[call as usize];
        let kinds = &self.known[file].kinds;
        let on = about
            .on
            .filter(|on| !matches!(kinds[*on as usize], Kind::Class(_)));
        let own = usize::from(on.is_some() || about.made.is_some());
        let list = unit.list(about.arguments);
        let mut id = match index.checked_sub(own) {
            Some(index) => *list.get(index)?,
            None => on?,
        };
        let class = |id: Id| match kinds[id as usize] {
            Kind::Of(class, 0) => program.name(class),
            _ => "",
        };
        if owner.starts_with("com/android/volley/") && class(id) != "java/lang/String" {
            // The kind of request can be in front.
            id = *list.get(1)?;
        }
        if owner.starts_with("org/apache/commons/io/") && !class(id).starts_with("java/net/UR") {
            // The same names are for files and streams as well.
            return None;
        }
        match kinds[id as usize] {
            // A request, or something else that has the address in it.
            Kind::Of(owner, _) if !is_text(&format!("L{};", program.name(owner))) => None,
            _ => Some(id),
        }
    }

    /// Whether something of an unknown type is asked for what has the name of an
    /// algorithm: `factory().getInstance("MD5")`.
    fn is_choice(&self, into: &Cryptography, file: usize, call: u32, name: Id) -> bool {
        let program = &into.java.program;
        let about = &self.unit(file).calls[call as usize];
        program.name(about.name) == "getInstance"
            && match self.constant(program, (file, name), MAX_CONSTANTS) {
                Some(Constant::Text(name)) => !choice(&name).is_empty(),
                _ => false,
            }
    }

    /// `Class.forName(name).getMethod("getInstance", String.class)` asks for an
    /// algorithm that can't be told.
    fn reflects(&self, into: &mut Cryptography, file: usize, call: u32) {
        let unit = self.unit(file);
        let about = &unit.calls[call as usize];
        let program = &into.java.program;
        let looks = matches!(
            program.name(about.name),
            "getMethod" | "getDeclaredMethod" | "findStatic"
        );
        // The name comes first, or after the class.
        let mut arguments = unit.list(about.arguments).iter().take(2);
        let is_factory = arguments.any(|id| match self.constant(program, (file, *id), 4) {
            Some(Constant::Text(name)) => name == "getInstance",
            _ => false,
        });
        if looks && is_factory {
            chosen(into, &self.all.files[file].path);
        }
    }

    /// The sizes and curves that are set on what a call made.
    fn parameters(&self, program: &Program, file: usize, call: u32) -> BTreeSet<&'static str> {
        let unit = self.unit(file);
        let method = unit.calls[call as usize].method;
        let mut out = BTreeSet::new();
        // Calls come in the order they are written, so its method's are around it.
        let around = |from: u32| {
            let calls = &unit.calls[from as usize..];
            calls.iter().take_while(move |call| call.method == method)
        };
        for later in around(call) {
            if self.budget.spend(4).is_none() {
                break;
            }
            if !matches!(program.name(later.name), "initialize" | "init") {
                continue;
            }
            let on = later.on.is_some_and(|on| self.can_be(unit, on, call));
            let Some(first) = unit.list(later.arguments).first().filter(|_| on) else {
                continue;
            };
            out.extend(self.sizes(program, file, *first));
        }
        out
    }

    /// Whether a value can be what this call made.
    fn can_be(&self, unit: &Unit, value: Id, call: u32) -> bool {
        match unit.node(value) {
            Node::Call(other) => other == call,
            Node::Local(variable) => {
                let values = &unit.variables[variable as usize].values;
                self.budget.spend(values.len());
                values.iter().any(|id| unit.node(*id) == Node::Call(call))
            }
            _ => false,
        }
    }

    fn sizes(&self, program: &Program, file: usize, value: Id) -> Vec<&'static str> {
        let unit = self.unit(file);
        let mut values = vec![value];
        if let Node::Local(variable) = unit.node(value) {
            values.extend(&unit.variables[variable as usize].values);
        }
        self.budget.spend(values.len());
        let mut out = Vec::new();
        for value in values {
            // `new ECGenParameterSpec("secp256r1")`
            let inner = match unit.node(value) {
                Node::Call(call) => {
                    let about = &unit.calls[call as usize];
                    let is_spec = match self.known[file].kinds[value as usize] {
                        Kind::Of(path, 0) if about.made.is_some() => matches!(
                            program.name(path),
                            "java/security/spec/ECGenParameterSpec"
                                | "java/security/spec/RSAKeyGenParameterSpec"
                        ),
                        _ => false,
                    };
                    let first = unit.list(about.arguments).first();
                    first.copied().filter(|_| is_spec)
                }
                _ => None,
            };
            out.extend(
                match self.constant(program, (file, inner.unwrap_or(value)), MAX_CONSTANTS) {
                    Some(Constant::Number(number)) => size(number),
                    Some(Constant::Text(text)) => curve(&text),
                    None => None,
                },
            );
        }
        out
    }

    /// Whether these methods are one, and others in place of it. It is likely
    /// what was meant then. Too many share names such as `get` to say so of them.
    fn is_one(&self, methods: &[At]) -> bool {
        let classes = methods.iter().map(|method| {
            let class = self.all.method(*method).class;
            self.unit(method.0).classes[class as usize].path
        });
        let classes: HashSet<Name> = classes.collect();
        let first = classes.iter().filter(|class| {
            let line = self.line(**class);
            self.budget.spend(line.len());
            !line[1..].iter().any(|above| classes.contains(above))
        });
        first.take(2).count() == 1
    }

    /// Lead what was asked of something unknown to all that it can be.
    fn reach_all(&mut self, into: &mut Cryptography) {
        let program = &mut into.java.program;
        let class = program.number(ANYTHING);
        let mut by_name: HashMap<Name, Vec<At>> = HashMap::new();
        for ((_, name), methods) in &self.all.methods {
            by_name.entry(*name).or_default().extend(methods);
        }
        for (name, kind) in &self.anything {
            let count = program.name(*kind).trim_matches(['(', ')']).parse();
            let count: usize = count.unwrap_or_default();
            let methods = by_name.get(name).map_or(&[][..], Vec::as_slice);
            let is_one = self.is_one(methods);
            for method in methods {
                if program.is_full() {
                    return;
                }
                let about = self.all.method(*method);
                let signature = &self.signatures[method.0][method.1 as usize];
                let fits = about.parameters.len() == count
                    || about.takes_more && count + 1 >= about.parameters.len();
                if !fits {
                    continue;
                }
                let any = |part: Part| Place {
                    class,
                    name: *name,
                    kind: *kind,
                    part,
                };
                if !is_one {
                    self.opens(program, *method);
                    continue;
                }
                if signature.gives_text {
                    program.flows(self.place(*method, Part::Returned), any(Part::Returned));
                }
                let last = signature.texts.len().saturating_sub(1);
                for index in 0..count.min(255) {
                    let to = if about.takes_more {
                        index.min(last)
                    } else {
                        index
                    };
                    if signature.texts[to] {
                        program.flows(
                            any(Part::Parameter(index as u16 + 1)),
                            self.place(*method, Part::Parameter(to as u16 + 1)),
                        );
                    }
                }
            }
        }
    }
}
