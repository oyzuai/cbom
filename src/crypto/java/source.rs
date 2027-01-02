//! What Java source uses. A file is parsed when it is seen, and once all are
//! known the names in them are told apart and handed to the same [`Program`]
//! that follows them for classes.
//!
//! What a name stands for is told by the rules of the language as far as the
//! checkout allows. A dependency's types are only names here, so what comes back
//! from one is not known, and a call on something of an unknown type is taken to
//! reach every method of that name.

use super::{
    archive, ask, asks, by_class, checks, choice, chosen, commands, connecting, curve, default_tls,
    is_inside, is_key_builder, is_name, is_piece, is_text, keep_command, kotlin, libraries,
    library, modes, names, numbers, opened, parse,
    parse::{is_named, Call, Id, Node, Type, Unit},
    passes, password, password_derivation, password_use, pbe_spec, plain_tls,
    program::{Name, Part, Piece, Place, Program, Written, MAX_LENGTH},
    says_enough, size, Asked, KeyKind, ADDRESS, ADDRESS_BUILDERS, COMPARES, CONNECTION,
    CRYPTOGRAPHY, CURVE, HASHES, LIBRARY, LOOKED_UP, MAC, MAX_CHOICES, MAX_DEPTH, MAX_PIECES, OPEN,
    SECRET_FACTORY, TEXT, TEXTS, UNTOLD, WEB_CLIENT,
};
use crate::{
    crypto::{
        algorithms::tls,
        checks::{Checks, MAYBE},
        derivations,
        rust::algorithm,
        Cryptography, Evidence, Occurrence, SourceCall, MORE_PLACES,
    },
    Budget, File, SPENT,
};
use std::{
    cell::RefCell,
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    rc::Rc,
};

/// What a file imports.
#[derive(Default)]
struct Imports {
    /// By what it is called there, and whether it can be something that a class or
    /// package has.
    named: HashMap<Name, Vec<(Imported, bool)>>,
    /// All of a class or package: `java.util.*`.
    whole: Vec<Imported>,
}

struct Imported {
    /// Its place among them.
    at: usize,
    class: Name,
    /// The same as a package, for Kotlin.
    package: Option<Name>,
    /// What it is called where it is from.
    own: Option<Name>,
}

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

impl Files {
    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

pub(in crate::crypto) fn read(into: &mut Cryptography, file: &File) -> Result<(), &'static str> {
    if super::clojure::matches(file.name()) {
        return super::clojure::read(into, file);
    }
    if super::scala::matches(file.name()) {
        return super::scala::read(into, file);
    }
    if super::groovy::matches(file.name()) {
        return super::groovy::read(into, file);
    }
    let text = std::str::from_utf8(file.bytes);
    let text = text.map_err(|_| "is not text that can be read")?;
    if into.java.program.is_full() {
        return Err(MORE_PLACES);
    }
    let program = &mut into.java.program;
    let name = file.name();
    let unit = match name.strip_suffix(".java") {
        Some(name) => parse::parse(text, name, file.budget, program)?,
        None => kotlin::parse(file.path, text, file.budget, program)?,
    };
    if library(&unit.package).is_some() {
        into.missed(file.path, LIBRARY);
        return Ok(());
    }
    if !into.keep(file.path.len() + 2 * unit.size()) {
        return Err(MORE_PLACES);
    }
    if crate::crypto::libraries::own_source(file.path) {
        for import in &unit.imports {
            let path = crate::crypto::name(into.java.program.name(import.path)).replace('/', ".");
            crate::crypto::libraries::import(
                into,
                file,
                crate::crypto::libraries::Kind::Maven,
                &path,
            );
        }
    }
    into.java.sources.0.push(Source {
        path: file.path.to_owned(),
        unit,
    });
    Ok(())
}

/// What a value is, as far as its type goes.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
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

/// The declaration of a field selected at the point of use.
#[derive(Clone, Copy, PartialEq, Eq)]
enum FieldBinding {
    Source(At),
    Android(&'static str),
}

/// What a call can reach.
enum Target {
    /// Source candidates and a possible inherited platform owner.
    Methods(Vec<At>, Option<Name>),
    /// A method of this type, which isn't in the checkout. The type is empty
    /// when not even that is known.
    Outside(Name),
    /// An import is possible, but receiver lookup could not settle the call.
    UnresolvedImport(Vec<At>),
    /// Whatever has a method of that name.
    Anything,
}

enum ArgumentFit {
    Yes,
    No,
    Uncertain,
}

struct Index<'a> {
    files: &'a [Source],
    classes: HashMap<Name, At>,
    above: HashMap<Name, Vec<Name>>,
    fields: HashMap<(Name, Name), At>,
    methods: HashMap<(Name, Name), Vec<At>>,
    /// What Kotlin declares outside of classes, by its package: the classes that
    /// have it.
    tops: HashMap<(Name, Name), Vec<Name>>,
    by_name: HashMap<Name, Vec<At>>,
    /// Methods for a type that is not their own, by name.
    extensions: HashMap<Name, Vec<At>>,
    /// Other names for types, with where they stand and what for.
    aliases: HashMap<Name, (At, Name)>,
    /// The methods of each class that have no code.
    missing: HashMap<Name, Vec<Name>>,
}

/// What is known of the values of one file.
#[derive(Default)]
struct Known {
    kinds: Vec<Kind>,
    /// Return types still possible when a call cannot be resolved.
    possible_kinds: HashMap<Id, Vec<Kind>>,
    /// The fields that names stand for.
    fields: Vec<Option<At>>,
    /// Constants of the platform, which compilers write out.
    texts: HashMap<Id, Name>,
    /// Import conflicts must not fall back to another field or library.
    unresolved_fields: HashSet<Id>,
}

struct Follower<'a> {
    all: Index<'a>,
    packages: BTreeSet<String>,
    known: Vec<Known>,
    budget: Budget,
    types: RefCell<HashMap<(usize, u32, Name), Option<Name>>>,
    imports: RefCell<HashMap<usize, Rc<Imports>>>,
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
    password_fields: Option<BTreeMap<At, Option<(usize, Id)>>>,
    password_setters: BTreeMap<usize, Option<PasswordSetters>>,
}

#[derive(Default)]
struct PasswordSetters {
    calls: BTreeSet<u32>,
    instances: BTreeSet<Name>,
}

struct Signature {
    kind: Name,
    /// Whether each parameter can be a text.
    texts: Vec<bool>,
    gives_text: bool,
}

/// Where the texts of a value come from.
#[derive(Default, Clone)]
struct Origins {
    texts: BTreeSet<Name>,
    places: BTreeSet<Place>,
    open: bool,
    wholes: Vec<(Place, Vec<Section>)>,
    /// What the pieces of those say by themselves.
    parts: BTreeSet<Name>,
}

#[derive(Clone)]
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

/// What is said of a key in Android's store.
#[derive(Default)]
struct Key {
    /// All that are made with it. `None` is one that isn't told.
    kinds: BTreeSet<Option<KeyKind>>,
    /// Only pairs have what it says.
    is_pair: bool,
    sizes: BTreeSet<&'static str>,
}

/// What a class that is looked up can be.
#[derive(PartialEq)]
enum Named {
    Cryptography,
    Library,
    Other,
    /// It isn't written here.
    Anything,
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
    "javax/security/auth/kerberos/KerberosKey",
    "javax/security/sasl/Sasl",
    "javax/security/sasl/SaslClient",
    "javax/security/sasl/SaslServer",
    "org/ietf/jgss/GSSContext",
    "org/ietf/jgss/GSSCredential",
    "org/ietf/jgss/GSSManager",
    "org/ietf/jgss/GSSName",
    "org/ietf/jgss/Oid",
];

// Java SE exports in OpenJDK's java.base module descriptor (jdk-25+36).
// https://github.com/openjdk/jdk/blob/jdk-25%2B36/src/java.base/share/classes/module-info.java
const BASE_PACKAGES: &[&str] = &[
    "javax/crypto",
    "javax/net",
    "javax/net/ssl",
    "javax/security/auth",
    "javax/security/cert",
];

const OTHER_MODULES: &[(&str, &[&str])] = &[
    (
        "java.xml.crypto",
        &[
            "javax/xml/crypto/",
            "javax/xml/crypto/dom/",
            "javax/xml/crypto/dsig/",
            "javax/xml/crypto/dsig/dom/",
            "javax/xml/crypto/dsig/keyinfo/",
            "javax/xml/crypto/dsig/spec/",
        ],
    ),
    ("java.security.sasl", &["javax/security/sasl/"]),
    (
        "java.security.jgss",
        &["javax/security/auth/kerberos/", "org/ietf/jgss/"],
    ),
];

/// Where the other modules start or use cryptography. What their types say about
/// a name, a ticket or an element says nothing about an algorithm.
const OTHER_CALLS: &[(&str, &[&str])] = &[
    ("javax/security/auth/kerberos/KerberosKey", &["<init>"]),
    ("javax/security/auth/kerberos/KerberosTicket", &["refresh"]),
    (
        "javax/security/sasl/Sasl",
        &["createSaslClient", "createSaslServer"],
    ),
    (
        "javax/security/sasl/SaslClient",
        &["evaluateChallenge", "wrap", "unwrap"],
    ),
    (
        "javax/security/sasl/SaslServer",
        &["evaluateResponse", "wrap", "unwrap"],
    ),
    ("javax/xml/crypto/dsig/Reference", &["validate"]),
    (XML_SIGNATURE, &["sign", "validate"]),
    (
        "javax/xml/crypto/dsig/XMLSignature$SignatureValue",
        &["validate"],
    ),
    (
        "javax/xml/crypto/dsig/XMLSignatureFactory",
        &["newDigestMethod", "newSignatureMethod"],
    ),
    (
        "org/ietf/jgss/GSSContext",
        &[
            "acceptSecContext",
            "getMIC",
            "initSecContext",
            "unwrap",
            "verifyMIC",
            "wrap",
        ],
    ),
    ("org/ietf/jgss/GSSManager", &["createContext"]),
];

/// A type of the platform whose meaning is known here.
fn is_platform_name(path: &str) -> bool {
    PLATFORM.contains(&path)
        || is_other_owner(path)
        || libraries::has_methods(path)
        || library_type(path)
        || external_type(path)
        || is_to_connect(path)
        || commands::STARTERS.contains(&path)
}

fn is_other_owner(path: &str) -> bool {
    OTHER_CALLS.iter().any(|(class, _)| *class == path)
}

fn is_other_call(path: &str, name: &str) -> bool {
    OTHER_CALLS
        .iter()
        .any(|(class, names)| *class == path && names.contains(&name))
}

fn sasl_parameters(owner: &str, name: &str) -> Option<&'static [(&'static str, u8)]> {
    match (owner, name) {
        ("javax/security/sasl/SaslClient", "evaluateChallenge")
        | ("javax/security/sasl/SaslServer", "evaluateResponse") => Some(&[("byte", 1)]),
        (
            "javax/security/sasl/SaslClient" | "javax/security/sasl/SaslServer",
            "wrap" | "unwrap",
        ) => Some(&[("byte", 1), ("int", 0), ("int", 0)]),
        _ => None,
    }
}

fn other_platform_module(path: &str) -> bool {
    OTHER_MODULES
        .iter()
        .flat_map(|(_, packages)| packages.iter())
        .any(|package| path.starts_with(package))
}

fn base_security_type(path: &str) -> bool {
    path.starts_with("javax/crypto/")
        || path.starts_with("javax/security/auth/")
        || path.starts_with("javax/")
            && path
                .rsplit_once('/')
                .is_some_and(|(package, _)| BASE_PACKAGES.contains(&package))
}

fn platform_type(path: &str) -> bool {
    path.starts_with("java/") || base_security_type(path) || other_platform_module(path)
}

fn platform_security_type(path: &str) -> bool {
    path.starts_with("java/security/") || base_security_type(path) || other_platform_module(path)
}

fn platform_method(owner: &str, name: &str, arguments: usize) -> bool {
    is_other_call(owner, name)
        || asks(owner, name, TAKES, 1).is_some()
        || libraries::by_call(owner, name).is_some()
        || made_by(owner, name).is_some()
        || commands::starts(owner, name).is_some()
        || opened(owner, name).is_some()
        || default_tls(owner, name).is_some()
        || checks::setting(Some(owner), name, arguments).is_some()
        || name == "<init>" && checks::open_class(owner, None).is_some()
        || (owner, name) == ("java/lang/System", "setProperty")
}

pub(super) fn module_packages(module: &str) -> impl Iterator<Item = &'static str> + '_ {
    OTHER_MODULES
        .iter()
        .filter(move |(name, _)| module == *name || module == "java.se")
        .flat_map(|(_, packages)| packages.iter().copied())
}

/// Constants of Android that say what a key is for.
const KEY_PROPERTIES: &str = "android/security/keystore/KeyProperties";
const KEY_STORE: &str = "android/security/keystore/Key";
const CONSTANTS: &[(&str, &str)] = &[
    ("BLOCK_MODE_CBC", "CBC"),
    ("BLOCK_MODE_CTR", "CTR"),
    ("BLOCK_MODE_ECB", "ECB"),
    ("BLOCK_MODE_GCM", "GCM"),
    ("DIGEST_MD5", "MD5"),
    ("DIGEST_NONE", "NONE"),
    ("DIGEST_SHA1", "SHA-1"),
    ("DIGEST_SHA224", "SHA-224"),
    ("DIGEST_SHA256", "SHA-256"),
    ("DIGEST_SHA384", "SHA-384"),
    ("DIGEST_SHA512", "SHA-512"),
    ("ENCRYPTION_PADDING_NONE", "NoPadding"),
    ("ENCRYPTION_PADDING_PKCS7", "PKCS7Padding"),
    ("ENCRYPTION_PADDING_RSA_OAEP", "OAEPPadding"),
    ("ENCRYPTION_PADDING_RSA_PKCS1", "PKCS1Padding"),
    ("KEY_ALGORITHM_3DES", "DESede"),
    ("KEY_ALGORITHM_AES", "AES"),
    ("KEY_ALGORITHM_EC", "EC"),
    ("KEY_ALGORITHM_HMAC_SHA1", "HmacSHA1"),
    ("KEY_ALGORITHM_HMAC_SHA224", "HmacSHA224"),
    ("KEY_ALGORITHM_HMAC_SHA256", "HmacSHA256"),
    ("KEY_ALGORITHM_HMAC_SHA384", "HmacSHA384"),
    ("KEY_ALGORITHM_HMAC_SHA512", "HmacSHA512"),
    ("KEY_ALGORITHM_ML_DSA_65", "ML-DSA-65"),
    ("KEY_ALGORITHM_RSA", "RSA"),
    ("KEY_ALGORITHM_XDH", "XDH"),
    ("SIGNATURE_PADDING_RSA_PKCS1", "PKCS1"),
    ("SIGNATURE_PADDING_RSA_PSS", "PSS"),
];

fn android_constant(name: &str) -> Option<&'static str> {
    CONSTANTS
        .iter()
        .find_map(|&(member, value)| (member == name).then_some(value))
}

fn is_builder(owner: &str) -> bool {
    matches!(owner, "java/lang/StringBuilder" | "java/lang/StringBuffer")
}

const TEXT_CLASS: &str = "java/lang/String";

/// The functions that Ktor adds to its client in Kotlin, with their packages. Each
/// is given an address, or a block that sets it.
const KTOR: &[(&str, &[&str])] = &[
    (
        "io.ktor.client.request",
        &[
            "HttpClient.delete",
            "HttpClient.get",
            "HttpClient.head",
            "HttpClient.options",
            "HttpClient.patch",
            "HttpClient.post",
            "HttpClient.prepareDelete",
            "HttpClient.prepareGet",
            "HttpClient.prepareHead",
            "HttpClient.prepareOptions",
            "HttpClient.preparePatch",
            "HttpClient.preparePost",
            "HttpClient.preparePut",
            "HttpClient.prepareRequest",
            "HttpClient.put",
            "HttpClient.request",
        ],
    ),
    (
        "io.ktor.client.plugins.websocket",
        &[
            "HttpClient.webSocket",
            "HttpClient.webSocketSession",
            "HttpClient.ws",
            "HttpClient.wss",
        ],
    ),
];
/// How the block says where to go.
const KTOR_URL: &str = "HttpRequestBuilder.url";
const URI_BUILDER: &str = "org/apache/http/client/utils/URIBuilder";
const URI_BUILDER_5: &str = "org/apache/hc/core5/net/URIBuilder";
const XML_SIGNATURE: &str = "javax/xml/crypto/dsig/XMLSignature";

/// The class that a known call gives back.
fn made_by(owner: &str, name: &str) -> Option<&'static str> {
    if owner == password::argon2_builder() && name.starts_with("with") {
        return Some(password::argon2_builder());
    }
    Some(match (owner, name) {
        (
            "javax/xml/crypto/dsig/XMLSignatureFactory",
            "unmarshalXMLSignature" | "newXMLSignature",
        ) => XML_SIGNATURE,
        (XML_SIGNATURE, "getSignatureValue") => "javax/xml/crypto/dsig/XMLSignature$SignatureValue",
        ("javax/security/sasl/Sasl", "createSaslClient") => "javax/security/sasl/SaslClient",
        ("javax/security/sasl/Sasl", "createSaslServer") => "javax/security/sasl/SaslServer",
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
        ("okhttp3/HttpUrl", "get" | "parse" | "resolve")
        | (TEXT_CLASS, "toHttpUrl" | "toHttpUrlOrNull") => "okhttp3/HttpUrl",
        ("okhttp3/HttpUrl", "newBuilder") => "okhttp3/HttpUrl$Builder",
        ("okhttp3/HttpUrl$Builder", "build") => "okhttp3/HttpUrl",
        ("android/net/Uri", "parse") | (TEXT_CLASS, "toUri") => "android/net/Uri",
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
    fn new(files: &'a [Source], program: &mut Program) -> Self {
        let mut all = Self {
            files,
            classes: HashMap::new(),
            above: HashMap::new(),
            fields: HashMap::new(),
            methods: HashMap::new(),
            tops: HashMap::new(),
            extensions: HashMap::new(),
            by_name: HashMap::new(),
            aliases: HashMap::new(),
            missing: HashMap::new(),
        };
        for (file, Source { unit, .. }) in files.iter().enumerate() {
            let package = program.number(&unit.package);
            let path = |class: u32| unit.classes[class as usize].path;
            for (at, class) in (0..).zip(&unit.classes) {
                all.classes.insert(class.path, (file, at));
            }
            let on_platform = platform_type(&unit.package);
            for (alias, kind) in &unit.aliases {
                let path = format!("{}{}", unit.package, program.name(*alias));
                // The platform has no aliases, so another name for one of its types stays one.
                if on_platform && is_platform_name(&path) {
                    continue;
                }
                let path = program.number(&path);
                all.aliases.insert(path, ((file, 0), kind.name));
            }
            for (at, field) in (0..).zip(&unit.fields) {
                all.fields
                    .insert((path(field.class), field.name), (file, at));
                if unit.classes[field.class as usize].is_file {
                    all.top((package, field.name), path(field.class));
                }
            }
            for (at, method) in (0..).zip(&unit.methods) {
                let owner = path(method.class);
                if on_platform
                    && platform_method(
                        program.name(owner),
                        program.name(method.name),
                        method.parameters.len(),
                    )
                {
                    continue;
                }
                if !method.is_made_up {
                    let methods = all.methods.entry((owner, method.name));
                    methods.or_default().push((file, at));
                    all.by_name.entry(method.name).or_default().push((file, at));
                    if unit.classes[method.class as usize].is_file {
                        all.top((package, method.name), path(method.class));
                    }
                    if method.is_extension {
                        let extensions = all.extensions.entry(method.name);
                        extensions.or_default().push((file, at));
                    }
                }
                if !method.has_code {
                    let missing = all.missing.entry(path(method.class));
                    missing.or_default().push(method.name);
                }
            }
        }
        all
    }

    fn top(&mut self, of: (Name, Name), class: Name) {
        let classes = self.tops.entry(of).or_default();
        // A class's own come one after the other.
        if classes.last() != Some(&class) {
            classes.push(class);
        }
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

    fn owns(&self, program: &Program, class: Name) -> bool {
        self.classes.contains_key(&class) && !platform_type(program.name(class))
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
macro_rules! library_names {
    ($($name:literal),* $(,)?) => { &[$(($name, &library_key::<{ $name.len() }>($name))),*] };
}

const fn library_key<const N: usize>(name: &str) -> [u8; N] {
    let mut bytes = [0; N];
    let mut i = 0;
    while i < N {
        bytes[i] = name.as_bytes()[i];
        i += 1;
    }
    crate::turned(&bytes)
}

const LIBRARIES: &[(&str, &[u8])] = library_names![
    "androidx.security.crypto",
    "at.favre.lib.crypto",
    "cn.hutool.crypto",
    "com.amazonaws.encryptionsdk",
    "com.auth0.jwt",
    "com.google.common.hash",
    "com.google.crypto.tink",
    "com.goterl.lazysodium",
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
    "org.bouncycastle",
    "org.jasypt",
    "org.jose4j",
    "org.mindrot.jbcrypt",
    "org.springframework.security.crypto",
    "org.springframework.util.DigestUtils",
    "software.amazon.cryptography",
];

/// The one of these that a class is of, by its path with slashes.
pub(super) fn library_of(class: &str) -> Option<&'static str> {
    LIBRARIES.iter().find_map(|&(name, key)| {
        let (head, rest) = class.as_bytes().split_at_checked(key.len())?;
        let is_of = head
            .iter()
            .zip(std::hint::black_box(key))
            .all(|(&byte, &part)| {
                if byte == b'/' {
                    !part == b'.'
                } else {
                    byte == !part
                }
            });
        (is_of && matches!(rest.first(), None | Some(b'/' | b'$'))).then_some(name)
    })
}

pub(super) const BOUNCY_CASTLE: &str = "org.bouncycastle";

/// A named library type whose use is not explained by an algorithm or member table.
pub(super) fn unread_library(class: &str) -> Option<&'static str> {
    let library = library_of(class)?;
    let outer = class.split('$').next().unwrap_or(class);
    let accounted = libraries::is_told(class) || by_class(outer).is_some();
    let support = library == BOUNCY_CASTLE && libraries::is_bouncy_support(class);
    (!(accounted || support)).then_some(library)
}

fn library_type(class: &str) -> bool {
    by_class(class).is_some() || libraries::is_told(class) || libraries::has_constants(class)
}

fn external_type(class: &str) -> bool {
    class.rsplit('/').next().is_some_and(|name| {
        name.len() > 1 && name.starts_with(char::is_uppercase) && unread_library(class).is_some()
    })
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
    let mut follower = Follower {
        all: Index::new(&files, &mut into.java.program),
        packages: files
            .iter()
            .map(|file| file.unit.package.trim_end_matches('/').replace('/', "."))
            .collect(),
        known: Vec::new(),
        budget: Budget::new(work),
        types: RefCell::default(),
        imports: RefCell::default(),
        lines: RefCell::default(),
        signatures: Vec::new(),
        anything: BTreeSet::new(),
        joined: HashSet::new(),
        is_placed: false,
        last: None,
        changed: None,
        password_fields: None,
        password_setters: BTreeMap::new(),
    };
    // Each step needs what the one before found in all files.
    let mut is_spent = vec![false; files.len()];
    for step in [
        Follower::above,
        Follower::sign,
        Follower::know,
        Follower::unread,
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
        let program = &into.java.program;
        let mut said = BTreeSet::new();
        let mut imports = BTreeSet::new();
        for import in unit.imports.iter().filter(|import| !import.is_implicit) {
            let name = program.name(import.path);
            if self.budget.spend(64 + name.len()).is_none() {
                break;
            }
            if !imports.insert((import.path, import.is_all, import.is_static)) {
                continue;
            }
            let class = by_custom(name).unwrap_or_else(|| name.replace('.', "/"));
            if import.is_all
                && !import.is_static
                && library_of(&class).is_none()
                && self.packages.contains(name)
            {
                continue;
            }
            let owner = if let Some((owner, member)) = class.rsplit_once('$') {
                if !import.is_all
                    && (import.is_static || unit.is_kotlin)
                    && self.is_imported_member(program, owner, member)
                {
                    owner
                } else {
                    &class
                }
            } else {
                &class
            };
            if unit.is_kotlin && !import.is_all && self.is_top_member(program, owner) {
                continue;
            }
            if let Some(reason) = self.unread_type(program, owner) {
                said.insert(reason);
            }
        }
        let mut resolved = BTreeSet::new();
        for kind in &self.known[file].kinds {
            if self.budget.spend(4).is_none() {
                break;
            }
            let (Kind::Class(class) | Kind::Of(class, _)) = *kind else {
                continue;
            };
            let class_name = program.name(class);
            if resolved.insert(class) {
                if self.budget.spend(64 + class_name.len()).is_none() {
                    break;
                }
                if class_name.contains('/') {
                    if let Some(reason) = self.unread_type(program, class_name) {
                        said.insert(reason);
                    }
                }
            }
        }
        self.declared_types(into, file, &mut resolved, &mut said);
        for reason in said {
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

    fn declared_types(
        &self,
        into: &mut Cryptography,
        file: usize,
        resolved: &mut BTreeSet<Name>,
        said: &mut BTreeSet<String>,
    ) {
        let unit = self.unit(file);
        let types = unit
            .type_uses
            .iter()
            .copied()
            .chain(
                unit.fields
                    .iter()
                    .map(|field| (field.class, field.kind.name)),
            )
            .chain(unit.variables.iter().map(|var| (var.class, var.kind.name)))
            .chain(unit.methods.iter().flat_map(|method| {
                std::iter::once(method.returns)
                    .chain(method.parameters.iter().copied())
                    .map(move |kind| (method.class, kind.name))
            }))
            .chain(unit.aliases.values().map(|kind| (0, kind.name)));
        let mut written = BTreeSet::new();
        for ty in types {
            if self.budget.spend(8).is_none() {
                return;
            }
            written.insert(ty);
        }
        for (class, name) in written {
            if into.java.program.is_full() {
                into.missed(&self.all.files[file].path, MORE_PLACES);
                return;
            }
            if self.budget.is_spent() {
                return;
            }
            if let Some(path) = self.resolve(&mut into.java.program, (file, class), name) {
                if resolved.insert(path) {
                    let program = &into.java.program;
                    let path = program.name(path);
                    if self.budget.spend(64 + path.len()).is_none() {
                        return;
                    }
                    if let Some(reason) = self.unread_type(program, path) {
                        said.insert(reason);
                    }
                }
            }
        }
        for class in &unit.classes {
            let above = self
                .all
                .above
                .get(&class.path)
                .into_iter()
                .flatten()
                .take(class.above.len());
            let mut seen = BTreeSet::new();
            for &parent in above {
                if self.budget.spend(16).is_none() {
                    return;
                }
                if !seen.insert(parent) || self.all.owns(&into.java.program, parent) {
                    continue;
                }
                let program = &into.java.program;
                let path = program.name(parent);
                let caller = program.name(class.path);
                if self.budget.spend(64 + path.len() + caller.len()).is_none() {
                    return;
                }
                if path.starts_with("?/") {
                    continue;
                }
                if resolved.insert(parent) {
                    if let Some(reason) = self.unread_type(program, path) {
                        said.insert(reason);
                    }
                }
                let declared = by_class(path);
                let algorithms = libraries::by_call(path, "<init>").unwrap_or_default();
                if declared.is_none() && algorithms.is_empty() {
                    continue;
                }
                let place = Occurrence {
                    evidence: Evidence::Source,
                    location: self.all.files[file].path.clone(),
                    line: None,
                    symbol: crate::crypto::name(&path.replace(['/', '$'], ".")),
                    // Keep the same JVM class spelling as method callers.
                    caller: Some(crate::crypto::name(&caller.replace('/', "."))),
                    source: None,
                };
                for (algorithm, function) in declared
                    .into_iter()
                    .chain(algorithms.into_iter().map(|algorithm| (algorithm, None)))
                {
                    into.found(algorithm, function, place.clone());
                }
            }
        }
    }

    fn is_imported_member(&self, program: &Program, owner: &str, member: &str) -> bool {
        (libraries::is_told(owner) && member.starts_with(char::is_lowercase))
            || (libraries::has_constants(owner) && !libraries::constant_is_left(owner, member))
            || program
                .find(owner)
                .zip(program.find(member))
                .is_some_and(|(owner, member)| {
                    self.all.fields.contains_key(&(owner, member))
                        || self.all.methods.contains_key(&(owner, member))
                })
    }

    fn is_top_member(&self, program: &Program, path: &str) -> bool {
        let Some((package, member)) = path.rsplit_once('/') else {
            return false;
        };
        program
            .find(&format!("{package}/"))
            .zip(program.find(member))
            .is_some_and(|key| self.all.tops.contains_key(&key))
    }

    fn unread_type(&self, program: &Program, class: &str) -> Option<String> {
        if class.starts_with("javax/xml/crypto/") && is_other_owner(class)
            || program
                .find(class)
                .is_some_and(|id| self.all.owns(program, id) || self.all.aliases.contains_key(&id))
        {
            return None;
        }
        let reason =
            |name: &str| format!("uses {name}, and what that does is not told from source yet");
        let dotted = || class.replace(['/', '$'], ".");
        if let Some(found) = unread_library(class) {
            return Some(if found == BOUNCY_CASTLE {
                reason(&crate::crypto::name(&dotted()))
            } else {
                reason(found)
            });
        }
        if library_of(class).is_some() || libraries::is_told(class) || by_class(class).is_some() {
            return None;
        }
        let name = dotted();
        if !libraries::looks_like_crypto(&name) || libraries::platform_import(&name) {
            return None;
        }
        let name = crate::crypto::name(&name);
        Some(if library(class).is_some() {
            reason(&name)
        } else {
            format!("uses an unknown cryptography library: {name}")
        })
    }

    /// The path of a type that is named in a class.
    fn resolve(&self, program: &mut Program, (file, class): At, name: Name) -> Option<Name> {
        let key = (file, class, name);
        self.budget.spend(8)?;
        if let Some(known) = self.types.borrow().get(&key) {
            return *known;
        }
        let mut found = self.find(program, (file, class), name);
        // Other names can stand for each other, also in a circle.
        let mut seen = HashSet::new();
        while let Some(path) = found.filter(|path| seen.insert(*path)) {
            let Some((at, kind)) = self.all.aliases.get(&path) else {
                break;
            };
            found = self.find(program, *at, *kind);
        }
        // Another file can ask for this too, and then on its own budget.
        if !self.budget.is_spent() {
            self.types.borrow_mut().insert(key, found);
        }
        found
    }

    /// The path of a type once all other names for it are followed, or how it is
    /// written there if it isn't known where that is from.
    fn meant(&self, program: &mut Program, mut at: At, mut name: Name) -> Name {
        let mut seen = HashSet::new();
        loop {
            let Some(path) = self.find(program, at, name) else {
                return name;
            };
            match self.all.aliases.get(&path).filter(|_| seen.insert(path)) {
                Some(next) => (at, name) = *next,
                None => return path,
            }
        }
    }

    fn find(&self, program: &mut Program, at: At, name: Name) -> Option<Name> {
        let unit = self.unit(at.0);
        let whole = program.name(name).to_owned();
        self.budget
            .spend(32 + whole.len() + unit.imports.len() * 4)?;
        let (first, rest) = whole.split_once('.').unwrap_or((&whole, ""));
        let is_known = |program: &mut Program, path: &str| {
            let path = program.find(path)?;
            let is = self.all.classes.contains_key(&path) || self.all.aliases.contains_key(&path);
            is.then_some(path)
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
        let imports = self.imports(program, at.0);
        let named = program
            .find(first)
            .and_then(|name| imports.named.get(&name));
        if let Some((one, is_member)) = named.and_then(|all| all.first()) {
            let path = program.name(unit.imports[one.at].path).to_owned();
            let found = self.full(program, &path);
            // A single member import can bind a field, such as a Kotlin alias
            // for a parameter. Keep it out of the inferred class names.
            if *is_member
                && libraries::has_constants(program.name(one.class))
                && !libraries::is_accounted(program.name(found))
                && !libraries::has_constants(program.name(found))
                && !self.all.classes.contains_key(&found)
            {
                return None;
            }
            return Some(below(program, found));
        }
        let local = format!("{}{first}", unit.package);
        if let Some(found) = is_known(program, &local) {
            return Some(below(program, found));
        }
        let on_platform = |path: &str| {
            PLATFORM.contains(&path)
                || pbe_spec(path)
                || is_other_owner(path)
                || path.starts_with(KEY_STORE)
                || is_to_connect(path)
                || commands::STARTERS.contains(&path)
        };
        let is_named = !unit.package.is_empty();
        let mut external = (is_named && external_type(&local)).then(|| local.clone());
        // Some libraries are listed by package, so any name can seem to be theirs. What the
        // platform has comes first.
        let mut library = (is_named && library_type(&local)).then(|| local.clone());
        let mut outside = (is_named && on_platform(&local)).then_some(local);
        for import in unit.imports.iter().filter(|import| import.is_all) {
            let path = program.name(import.path).to_owned();
            self.budget.spend(path.len() + first.len() + 64)?;
            // It can be all of a package, or all of a class.
            let package = format!("{}/{first}", path.replace('.', "/"));
            let class = by_custom(&path).map(|class| format!("{class}${first}"));
            for path in [Some(&package), class.as_ref()].into_iter().flatten() {
                if let Some(found) = is_known(program, path) {
                    return Some(below(program, found));
                }
                if outside.is_none() && on_platform(path) {
                    outside = Some(path.clone());
                }
            }
            if library.is_none() && library_type(&package) {
                library = Some(package);
            } else if external.is_none() && external_type(&package) {
                external = Some(package);
            }
        }
        if let Some(path) = outside {
            let found = program.number(&path);
            return Some(below(program, found));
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
        if !is_whole {
            if let Some(path) = library.or(external) {
                let found = program.number(&path);
                return Some(below(program, found));
            }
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
            // Its parts are found like those from above.
            all.extend(class.companion);
            self.all.above.entry(class.path).or_default().extend(all);
        }
        // Names were looked for without knowing all that is above.
        self.types.borrow_mut().clear();
    }

    fn is_text(&self, program: &mut Program, at: At, kind: Type) -> bool {
        if kind.arrays > 1 {
            return false;
        }
        if program.name(kind.name) == kotlin::INFERRED {
            return true;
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
            None if self.unit(at.0).is_kotlin
                && matches!(program.name(kind.name), "ByteArray" | "kotlin.ByteArray") =>
            {
                Kind::Of(program.number("byte"), kind.arrays.saturating_add(1))
            }
            None => Kind::Unknown,
        }
    }

    /// The type of what has none written beside it, by its value.
    fn inferred(
        &self,
        program: &mut Program,
        file: usize,
        value: Option<Id>,
        depth: usize,
    ) -> Kind {
        let (Some(value), Some(depth)) = (value, depth.checked_sub(1)) else {
            return Kind::Unknown;
        };
        if self.budget.spend(4).is_none() {
            return Kind::Unknown;
        }
        let unit = self.unit(file);
        let at = (file, unit.class_of(value));
        match unit.node(value) {
            Node::Text(_) | Node::Join(_) => Kind::Of(program.number("java/lang/String"), 0),
            Node::This => Kind::Of(unit.classes[at.1 as usize].path, 0),
            Node::Any(all) => self.inferred(program, file, unit.list(all).first().copied(), depth),
            Node::Local(variable) => {
                let variable = &unit.variables[variable as usize];
                if program.name(variable.kind.name) != kotlin::INFERRED {
                    return self.kind(program, (file, variable.class), variable.kind);
                }
                self.inferred(program, file, variable.values.first().copied(), depth)
            }
            Node::Name(name) => match self.named(program, at, name) {
                SourceCall::Resolved(FieldBinding::Source(field)) => {
                    self.kind_of_field(program, field, depth)
                }
                SourceCall::Resolved(FieldBinding::Android(_)) => {
                    Kind::Of(program.number(TEXT_CLASS), 0)
                }
                _ => Kind::Unknown,
            },
            Node::Call(call) => {
                let about = &unit.calls[call as usize];
                if let Some(made) = about.made {
                    return self.kind(program, at, made);
                }
                // `Cipher.getInstance`
                let on = about.on.map(|on| unit.node(on));
                match on {
                    Some(Node::Name(name)) if program.name(about.name) == "getInstance" => {
                        let path = self.resolve(program, at, name);
                        path.map_or(Kind::Unknown, |path| Kind::Of(path, 0))
                    }
                    _ => Kind::Unknown,
                }
            }
            _ => Kind::Unknown,
        }
    }

    fn kind_of_field(&self, program: &mut Program, field: At, depth: usize) -> Kind {
        let about = self.all.field(field);
        if program.name(about.kind.name) == kotlin::INFERRED {
            return self.inferred(program, field.0, about.value, depth);
        }
        self.kind(program, (field.0, about.class), about.kind)
    }

    fn kind_of_method(&self, program: &mut Program, method: At) -> Kind {
        let about = self.all.method(method);
        if program.name(about.returns.name) == kotlin::INFERRED {
            let value = about.returned.first().map(|(value, _)| *value);
            return self.inferred(program, method.0, value, MAX_CONSTANTS);
        }
        self.kind(program, (method.0, about.class), about.returns)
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
            let (kind, field) = if self.budget.spend(4).is_none() {
                (Kind::Unknown, None)
            } else if let Node::Call(call) = *node {
                let (kind, possible) = self.given_back(program, &known, file, call);
                if !possible.is_empty() {
                    known.possible_kinds.insert(id, possible);
                }
                (kind, None)
            } else {
                let known_value = match *node {
                    Node::Local(variable) => {
                        let variable = &unit.variables[variable as usize];
                        if program.name(variable.kind.name) == "var" {
                            variable.values.first()
                        } else {
                            None
                        }
                    }
                    Node::Any(all) | Node::List(all) => unit.list(all).first(),
                    _ => None,
                };
                if let Some(possible) = known_value.and_then(|id| known.possible_kinds.get(id)) {
                    if self.budget.spend(possible.len()).is_some() {
                        known.possible_kinds.insert(id, possible.clone());
                    }
                }
                self.know_one(program, &mut known, at, id, *node)
            };
            if field.is_none() {
                if let Some(text) = self.platform(program, &known, *node) {
                    known.texts.insert(id, text);
                }
            }
            known.kinds.push(kind);
            known.fields.push(field);
        }
        self.known.push(known);
    }

    /// The value of a qualified Android field once its owner is known.
    fn platform(&self, program: &mut Program, known: &Known, node: Node) -> Option<Name> {
        let Node::Field(on, name) = node else {
            return None;
        };
        let Kind::Class(class) = known.kinds[on as usize] else {
            return None;
        };
        self.android_owner(program, class)
            .then(|| android_constant(program.name(name)))
            .flatten()
            .map(|text| program.number(text))
    }

    fn android_owner(&self, program: &Program, class: Name) -> bool {
        program.name(class) == KEY_PROPERTIES && !self.all.classes.contains_key(&class)
    }

    fn know_one(
        &self,
        program: &mut Program,
        known: &mut Known,
        at: At,
        id: Id,
        node: Node,
    ) -> (Kind, Option<At>) {
        let unit = self.unit(at.0);
        if let Some(&kind) = unit.arrays.get(&id) {
            return (self.kind(program, at, kind), None);
        }
        let of_field = |program: &mut Program, field: At| {
            let kind = self.kind_of_field(program, field, MAX_CONSTANTS);
            (kind, Some(field))
        };
        let kind = match node {
            Node::Nothing | Node::Unknown | Node::Function | Node::Number(_) | Node::Truth(_) => {
                Kind::Unknown
            }
            Node::Text(_) | Node::Join(_) => Kind::Of(program.number("java/lang/String"), 0),
            Node::This => {
                let class = match unit
                    .qualified_this
                    .get(&id)
                    .map(|on| known.kinds[*on as usize])
                {
                    Some(Kind::Class(class)) => class,
                    _ => unit.classes[at.1 as usize].path,
                };
                Kind::Of(class, 0)
            }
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
                if let Some(&receivers) = unit.receivers.get(&id) {
                    for &on in unit.list(receivers).iter().rev() {
                        if self.budget.spend(4).is_none() {
                            break;
                        }
                        let receiver = known.kinds[on as usize];
                        let class = match receiver {
                            Kind::Of(class, 0) | Kind::Class(class) => class,
                            _ => continue,
                        };
                        if let Some(field) = self.field(class, name) {
                            return of_field(program, field);
                        }
                        let is_instance = matches!(receiver, Kind::Of(_, 0));
                        if let Some(kind) =
                            self.property_kind(program, at.0, class, name, is_instance)
                        {
                            return (kind, None);
                        }
                    }
                }
                match self.named(program, at, name) {
                    SourceCall::Resolved(FieldBinding::Source(field)) => {
                        return of_field(program, field);
                    }
                    SourceCall::Resolved(FieldBinding::Android(text)) => {
                        known.texts.insert(id, program.number(text));
                        return (Kind::Of(program.number(TEXT_CLASS), 0), None);
                    }
                    SourceCall::Unresolved(_) => {
                        known.unresolved_fields.insert(id);
                        return (Kind::Unknown, None);
                    }
                    SourceCall::Unrelated => {}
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
                    if libraries::has_constants(&path)
                        || PLATFORM.contains(&path.as_str())
                        || is_other_owner(&path)
                    {
                        return (Kind::Class(program.number(&path)), None);
                    }
                    let path = program.find(&path);
                    let path = path.filter(|path| self.all.classes.contains_key(path));
                    if let Some(path) = path {
                        Kind::Class(path)
                    } else {
                        let is_instance = matches!(known.kinds[on as usize], Kind::Of(_, 0));
                        self.property_kind(program, at.0, class, name, is_instance)
                            .unwrap_or(Kind::Unknown)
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
                Kind::Of(..) | Kind::Unknown => match self.getter(program, at.0, None, name) {
                    Some(getter) => self.kind_of_method(program, getter),
                    None => Kind::Unknown,
                },
            },
            Node::Class(_) => Kind::Of(program.number("java/lang/Class"), 0),
            Node::Call(_) => unreachable!(),
        };
        (kind, None)
    }

    /// The type of what a call gives back.
    fn given_back(
        &self,
        program: &mut Program,
        known: &Known,
        file: usize,
        call: u32,
    ) -> (Kind, Vec<Kind>) {
        let about = &self.unit(file).calls[call as usize];
        // In Kotlin what looks like a class can be a function.
        if let Some(made) = about.made.filter(|_| !self.unit(file).is_kotlin) {
            let class = self.all.method((file, about.method)).class;
            return (self.kind(program, (file, class), made), Vec::new());
        }
        let target = self.target(program, known, file, call);
        let kind = self.kind_back(program, (file, call), &target);
        let receivers = self.possible_receivers(known, file, call);
        if receivers.is_empty() && !matches!(target, Target::UnresolvedImport(..)) {
            return (kind, Vec::new());
        }
        let mut possible = Vec::new();
        let mut seen = HashSet::new();
        let mut keep = |kind| {
            if kind != Kind::Unknown && seen.insert(kind) {
                possible.push(kind);
            }
        };
        let mut candidates = match target {
            Target::UnresolvedImport(methods) => methods,
            _ => Vec::new(),
        };
        for &receiver in receivers {
            if self.budget.spend(4).is_none() {
                break;
            }
            match self.target_on(program, known, file, call, Some(receiver)) {
                Target::Methods(methods, _) | Target::UnresolvedImport(methods) => {
                    if self.budget.spend(methods.len()).is_none() {
                        break;
                    }
                    candidates.extend(methods);
                }
                target => keep(self.kind_back(program, (file, call), &target)),
            }
        }
        for method in candidates {
            if self.budget.spend(4).is_none() {
                break;
            }
            keep(self.kind_of_method(program, method));
        }
        possible.retain(|possible| *possible != kind);
        (kind, possible)
    }

    fn kind_back(&self, program: &mut Program, (file, call): At, target: &Target) -> Kind {
        let about = &self.unit(file).calls[call as usize];
        match target {
            Target::Methods(methods, _) => {
                let Some(first) = methods.first() else {
                    return Kind::Unknown;
                };
                if about.made.is_some() && program.name(self.all.method(*first).name) == "<init>" {
                    let class = self.all.method((file, about.method)).class;
                    return about.made.map_or(Kind::Unknown, |made| {
                        self.kind(program, (file, class), made)
                    });
                }
                self.kind_of_method(program, *first)
            }
            Target::Outside(owner) => {
                let owner = *owner;
                let name = self.own_name(program, file, call, owner);
                let path = program.name(owner);
                let member = program.name(name);
                let is_made = about.made.is_some() && !path.is_empty();
                let is_own = is_made
                    || path == "java/lang/String"
                    || program.name(name) == "getInstance"
                    || is_builder(path) && program.name(name) == "append"
                    || is_key_builder(path) && program.name(name).starts_with("set")
                    || password::encoder(path) == Some(password::Encoder::Pbkdf2)
                        && password::pbkdf2_preset(member).is_some();
                let platform_return = || {
                    made_by(path, member).or_else(|| {
                        if member == "getSignatureValue"
                            && self.unit(file).list(about.arguments).is_empty()
                        {
                            let receiver = if path.is_empty()
                                && about.on.is_none()
                                && about.receiver.is_none()
                            {
                                let unit = self.unit(file);
                                unit.classes[unit.methods[about.method as usize].class as usize]
                                    .path
                            } else {
                                owner
                            };
                            self.signature_value(program, receiver)
                        } else {
                            None
                        }
                    })
                };
                if let Some(class) = libraries::returns(path, member) {
                    Kind::Of(program.number(&class), 0)
                } else if let Some(class) = platform_return() {
                    Kind::Of(program.number(class), 0)
                } else if sasl_parameters(path, member).is_some() {
                    Kind::Of(program.number("byte"), 1)
                } else if is_own {
                    Kind::Of(owner, 0)
                } else if program.name(name) == "toString" {
                    Kind::Of(program.number("java/lang/String"), 0)
                } else {
                    Kind::Unknown
                }
            }
            Target::Anything | Target::UnresolvedImport(..) => Kind::Unknown,
        }
    }

    /// The method behind `config.name`, which Kotlin asks for in a class from Java.
    /// It can also be declared for a type that has none.
    fn getter(
        &self,
        program: &mut Program,
        file: usize,
        class: Option<Name>,
        name: Name,
    ) -> Option<At> {
        if !self.unit(file).is_kotlin {
            return None;
        }
        self.budget.spend(program.name(name).len())?;
        let (getter, _) = kotlin::accessor_names(program.name(name));
        let getter = program.number(&getter);
        let own = class.map(|class| self.methods(class, getter));
        let mut own = own.into_iter().flatten();
        let own = own.find(|method| self.all.method(*method).parameters.is_empty());
        own.or_else(|| {
            let mut more = match class {
                Some(class) => self.extending(program, (class, false), getter),
                None => self.all.extensions.get(&getter)?.clone(),
            };
            self.budget.spend(more.len())?;
            more.retain(|method| self.all.method(*method).parameters.len() == 1);
            more.first().copied()
        })
    }

    fn property_kind(
        &self,
        program: &mut Program,
        file: usize,
        class: Name,
        name: Name,
        is_instance: bool,
    ) -> Option<Kind> {
        if let Some(getter) = self.getter(program, file, Some(class), name) {
            return Some(self.kind_of_method(program, getter));
        }
        if is_instance && self.unit(file).is_kotlin && program.name(name) == "signatureValue" {
            let kind = self.signature_value(program, class)?;
            return Some(Kind::Of(program.number(kind), 0));
        }
        None
    }

    fn signature_value(&self, program: &Program, class: Name) -> Option<&'static str> {
        let line = self.line(class);
        self.budget.spend(8 * line.len())?;
        let owner = line
            .iter()
            .map(|class| program.name(*class))
            .find(|name| *name == XML_SIGNATURE)?;
        made_by(owner, "getSignatureValue")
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

    /// A lexical field wins first. Java then tries direct static imports as
    /// one group, before looking at any wildcard, including platform fields.
    fn named(&self, program: &mut Program, at: At, name: Name) -> SourceCall<FieldBinding> {
        for class in self.all.around(at) {
            if let Some(field) = self.field(class.path, name) {
                return SourceCall::Resolved(FieldBinding::Source(field));
            }
        }
        if self.unit(at.0).is_kotlin {
            // Keep package-level properties and receiver lookup in Kotlin.
            let imports = self.imported(program, at.0, name);
            if let Some(field) = imports
                .iter()
                .find_map(|&(class, member)| self.field(class, member))
            {
                return SourceCall::Resolved(FieldBinding::Source(field));
            }
            let mut android = imports
                .into_iter()
                .filter(|&(class, _)| self.android_owner(program, class));
            return android
                .find_map(|(_, member)| android_constant(program.name(member)))
                .map_or(SourceCall::Unrelated, |text| {
                    SourceCall::Resolved(FieldBinding::Android(text))
                });
        }

        let imports = self.imports(program, at.0);
        let named = imports.named.get(&name).map_or(&[][..], Vec::as_slice);
        if self
            .budget
            .spend(4 + 8 * (named.len() + imports.whole.len()))
            .is_none()
        {
            return SourceCall::Unresolved(SPENT);
        }
        let mut named = named.iter().filter(|(_, is_member)| *is_member);
        if let Some((first, _)) = named.next() {
            if named.any(|(other, _)| (other.class, other.own) != (first.class, first.own)) {
                return SourceCall::Unresolved(super::CHOSEN);
            }
            let member = first.own.unwrap_or(name);
            if self.android_owner(program, first.class) {
                // The import names the declaration even if its value is absent
                // from the reader. A wildcard cannot supply that value.
                return android_constant(program.name(member))
                    .map_or(SourceCall::Unresolved(super::CHOSEN), |text| {
                        SourceCall::Resolved(FieldBinding::Android(text))
                    });
            }
            return self
                .field(first.class, member)
                .map_or(SourceCall::Unrelated, |field| {
                    SourceCall::Resolved(FieldBinding::Source(field))
                });
        }

        let candidate = |class, name| {
            self.field(class, name)
                .map(FieldBinding::Source)
                .or_else(|| {
                    if self.android_owner(program, class) {
                        android_constant(program.name(name)).map(FieldBinding::Android)
                    } else {
                        None
                    }
                })
        };
        let mut fields = imports
            .whole
            .iter()
            .filter_map(|one| candidate(one.class, name));
        match fields.next() {
            Some(first) if fields.any(|other| first != other) => {
                SourceCall::Unresolved(super::CHOSEN)
            }
            Some(first) => SourceCall::Resolved(first),
            None => SourceCall::Unrelated,
        }
    }

    /// What a file imports, by the names that it has there.
    fn imports(&self, program: &mut Program, file: usize) -> Rc<Imports> {
        if let Some(known) = self.imports.borrow().get(&file) {
            return known.clone();
        }
        let unit = self.unit(file);
        let mut all = Imports::default();
        for (at, import) in unit.imports.iter().enumerate() {
            let path = program.name(import.path);
            if self.budget.spend(32 + 2 * path.len()).is_none() {
                // Not all of it, so whoever asks next looks again.
                return Rc::new(all);
            }
            let path = path.to_owned();
            let (class, own) = match path.rsplit_once('.') {
                _ if import.is_all => (&*path, None),
                Some((class, last)) => (class, Some(program.number(last))),
                None => ("", Some(import.path)),
            };
            let package = unit
                .is_kotlin
                .then(|| program.number(&format!("{}/", class.replace('.', "/"))));
            let one = Imported {
                at,
                class: self.full(program, class),
                package,
                own,
            };
            // In Java, only a static one is of something that a class has.
            let is_named = !class.is_empty() && (import.is_static || unit.is_kotlin);
            match own.map(|own| import.alias.unwrap_or(own)) {
                Some(called) => all.named.entry(called).or_default().push((one, is_named)),
                None if is_named => all.whole.push(one),
                None => {}
            }
        }
        let all = Rc::new(all);
        self.imports.borrow_mut().insert(file, all.clone());
        all
    }

    /// The classes that a name can be from by itself, and what they call it.
    fn imported(&self, program: &mut Program, file: usize, name: Name) -> Vec<(Name, Name)> {
        let mut out = Vec::new();
        let unit = self.unit(file);
        let imports = self.imports(program, file);
        let named = imports.named.get(&name).map_or(&[][..], Vec::as_slice);
        let count = named.len() + imports.whole.len();
        if self.budget.spend(4 + 8 * count).is_none() {
            return out;
        }
        if unit.is_kotlin {
            let package = program.number(&unit.package);
            out.extend(self.tops(package, name));
        }
        let named = named.iter().filter(|(_, is_named)| *is_named);
        let mut all: Vec<_> = named.map(|(one, _)| one).chain(&imports.whole).collect();
        all.sort_by_key(|one| one.at);
        for one in all {
            let own = one.own.unwrap_or(name);
            out.extend(one.package.into_iter().flat_map(|it| self.tops(it, own)));
            out.push((one.class, own));
        }
        out
    }

    /// What a package has outside of classes.
    fn tops(&self, package: Name, name: Name) -> Vec<(Name, Name)> {
        let classes = self.all.tops.get(&(package, name));
        let classes = classes.map_or(&[][..], Vec::as_slice);
        self.budget.spend(classes.len());
        classes.iter().map(|class| (*class, name)).collect()
    }

    /// What is declared outside of a type for it, or for the class itself. A type
    /// that isn't known can be any.
    fn extending(
        &self,
        program: &mut Program,
        (path, is_class): (Name, bool),
        name: Name,
    ) -> Vec<At> {
        let all = self.all.extensions.get(&name);
        let mut all = all.cloned().unwrap_or_default();
        all.retain(|method| {
            self.budget.spend(8).is_some() && self.extends(program, (path, is_class), *method)
        });
        all
    }

    fn extends(&self, program: &mut Program, (path, is_class): (Name, bool), method: At) -> bool {
        let about = self.all.method(method);
        let Some(kind) = about.parameters.first() else {
            return true;
        };
        let on = self.resolve(program, (method.0, about.class), kind.name);
        let is_outside = |class: &Name| !self.all.owns(program, *class);
        // Only an object can be used by its name. For other classes it is the one
        // that belongs to them.
        let is_companion = program.name(kind.name).ends_with("Companion");
        if is_class && is_outside(&path) {
            return is_companion;
        }
        if kind.arrays > 0 {
            return false;
        }
        let Some(on) = on else {
            return true;
        };
        let line = self.line(path);
        self.budget.spend(line.len());
        let name = program.name(on);
        let is_final = name == "java/lang/String" || parse::PRIMITIVES.contains(&name);
        line.contains(&on)
            || name == "java/lang/Object"
            || is_companion && name.strip_suffix("$Companion") == Some(program.name(path))
            // What those are is known only by their names.
            || is_outside(&on) && !is_final && line.iter().any(is_outside)
    }

    /// The class outside of the checkout that a call in Kotlin is on, or that it
    /// makes. What the class has itself is taken before what the checkout declares
    /// for it, and it isn't known what that is.
    fn hidden(
        &self,
        program: &mut Program,
        (file, call): At,
        target: &Target,
        receiver: Option<Kind>,
    ) -> Option<Name> {
        let unit = self.unit(file);
        let about = &unit.calls[call as usize];
        if !unit.is_kotlin {
            return None;
        }
        // An import by its name comes before what a file or package declares.
        let imports = self.imports(program, file);
        let is_imported = imports.named.contains_key(&about.name);
        if about.made.is_none() && about.on.is_none() && is_imported {
            let is_file = |at: &At| {
                let about = self.all.method(*at);
                self.unit(at.0).classes[about.class as usize].is_file
            };
            let found = match target {
                Target::Methods(all, _) | Target::UnresolvedImport(all) => all.iter().any(is_file),
                _ => true,
            };
            let outside = found.then(|| self.outside_by_import(program, file, about.name));
            if let Some(outside) = outside.flatten() {
                return Some(outside);
            }
        }
        if matches!(target, Target::UnresolvedImport(..)) {
            return None;
        }
        let path = if let Some(made) = about.made {
            let class = unit.methods[about.method as usize].class;
            self.resolve(program, (file, class), made.name)?
        } else {
            let on = about.on.or(about.receiver)?;
            match receiver.unwrap_or(self.known[file].kinds[on as usize]) {
                Kind::Of(path, 0) | Kind::Class(path) => path,
                _ => return None,
            }
        };
        (!self.all.owns(program, path)).then_some(path)
    }

    /// What a method outside of the checkout is called there. In Kotlin, what makes
    /// an object has the name of the class, and an import can call it something else.
    fn own_name(&self, program: &mut Program, file: usize, call: u32, owner: Name) -> Name {
        let unit = self.unit(file);
        let about = &unit.calls[call as usize];
        if about.made.is_some() {
            return program.number("<init>");
        }
        if about.on.is_some() || !unit.is_kotlin {
            return about.name;
        }
        let all = self.imported(program, file, about.name);
        let own = all.iter().find(|(class, _)| *class == owner);
        own.map_or(about.name, |(_, own)| *own)
    }

    /// The methods that a name alone can call and the scope that provides them.
    fn called(&self, program: &mut Program, at: At, name: Name) -> (Vec<At>, Option<Name>) {
        let is_java = !self.unit(at.0).is_kotlin;
        for class in self.all.around(at).map(|class| class.path) {
            let found = self.methods(class, name);
            if !found.is_empty() || is_java && self.sasl_owner(program, class, name).is_some() {
                return (found, Some(class));
            }
        }
        let mut out = Vec::new();
        for (class, name) in self.imported(program, at.0, name) {
            out.extend(self.methods(class, name));
            // Java takes the first class that has it.
            if !out.is_empty() && is_java {
                break;
            }
        }
        (out, None)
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

    fn has_implementation(&self, methods: &[At]) -> bool {
        methods
            .iter()
            .any(|method| self.all.method(*method).has_code)
    }

    fn possible_receivers<'b>(&self, known: &'b Known, file: usize, call: u32) -> &'b [Kind] {
        let about = &self.unit(file).calls[call as usize];
        about
            .on
            .or(about.receiver)
            .and_then(|on| known.possible_kinds.get(&on))
            .map_or(&[], Vec::as_slice)
    }

    fn target(&self, program: &mut Program, known: &Known, file: usize, call: u32) -> Target {
        self.target_on(program, known, file, call, None)
    }

    fn target_on(
        &self,
        program: &mut Program,
        known: &Known,
        file: usize,
        call: u32,
        receiver: Option<Kind>,
    ) -> Target {
        let kind_of = |on: Id| receiver.unwrap_or(known.kinds[on as usize]);
        let unit = self.unit(file);
        let about = &unit.calls[call as usize];
        let class = unit.methods[about.method as usize].class;
        let at = (file, class);
        let nowhere = program.number("");
        let init = program.number("<init>");
        let mut enclosing = None;
        let (methods, owner) = if let Some(made) = about.made {
            let path = self.resolve(program, at, made.name);
            let path = path.unwrap_or(nowhere);
            let mut methods = self.own(path, init);
            if unit.is_kotlin && !self.all.owns(program, path) {
                (methods, _) = self.called(program, at, about.name);
            }
            (methods, path)
        } else if let Some(on) = about.on {
            match kind_of(on) {
                Kind::Of(path, 0) | Kind::Class(path) => {
                    let mut methods = self.methods(path, about.name);
                    if unit.is_kotlin {
                        let is_class = matches!(kind_of(on), Kind::Class(_));
                        methods.extend(self.extending(program, (path, is_class), about.name));
                    }
                    (methods, path)
                }
                Kind::Of(path, _) if program.name(path) == "java/lang/String" => {
                    (Vec::new(), program.number(TEXTS))
                }
                Kind::Of(..) => (Vec::new(), nowhere),
                Kind::Unknown | Kind::Package(_)
                    if unit.is_kotlin
                        && unit.list(about.arguments).is_empty()
                        && matches!(
                            program.name(about.name),
                            "toHttpUrl" | "toHttpUrlOrNull" | "toUri"
                        )
                        && !self.all.extensions.contains_key(&about.name) =>
                {
                    // Only a text has these.
                    (Vec::new(), program.number(TEXT_CLASS))
                }
                Kind::Unknown | Kind::Package(_) => {
                    // What the file declares for a type or imports by its name is
                    // meant, unless the type has one of its own.
                    let mut found = Vec::new();
                    if unit.is_kotlin && self.all.extensions.contains_key(&about.name) {
                        (found, _) = self.called(program, at, about.name);
                        found.retain(|method| self.all.method(*method).is_extension);
                    }
                    if found.is_empty() {
                        return Target::Anything;
                    }
                    (found, nowhere)
                }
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
                    let (found, scope) = self.called(program, at, about.name);
                    enclosing = scope;
                    // `cipher.apply { init(mode, key) }`
                    let on = about.receiver.filter(|_| found.is_empty());
                    match on.map(kind_of) {
                        Some(Kind::Of(path, 0) | Kind::Class(path)) => {
                            (self.methods(path, about.name), path)
                        }
                        Some(Kind::Unknown | Kind::Package(_)) => {
                            return self.outside_by_import(program, file, about.name).map_or(
                                Target::Anything,
                                |_| Target::UnresolvedImport(Vec::new()),
                            );
                        }
                        _ => (found, nowhere),
                    }
                }
            }
        };
        let arguments = unit.list(about.arguments);
        let mut has_certain_fit = false;
        let mut fits: Vec<_> = methods
            .into_iter()
            .filter(|method| {
                let given = arguments.len() + usize::from(self.is_extended(unit, *method));
                if self.budget.spend(8).is_none() || !self.all.method(*method).fits(given) {
                    return false;
                }
                match self.arguments_fit(program, known, (file, call), *method) {
                    ArgumentFit::No => false,
                    ArgumentFit::Uncertain => true,
                    ArgumentFit::Yes => {
                        has_certain_fit = true;
                        true
                    }
                }
            })
            .collect();
        let mut possible = None;
        if !fits.is_empty() {
            possible = self.sasl_overload(program, known, (file, call), enclosing, &mut fits);
            if let Some(owner) = possible.filter(|_| fits.is_empty()) {
                return Target::Outside(owner);
            }
        }
        if fits.is_empty() {
            if arguments.len() == 1 && program.name(about.name) == "setAlgorithm" {
                let receiver = if owner == nowhere && about.on.is_none() && about.receiver.is_none()
                {
                    unit.classes[class as usize].path
                } else {
                    owner
                };
                if let Some(parent) = self.password_setter_owner(program, receiver, about.name) {
                    return Target::Outside(parent);
                }
            }
            let inherited = if about.made.is_none()
                && !matches!(program.name(about.name), "<this>" | "<super>")
            {
                match about.on.or(about.receiver).map(kind_of) {
                    Some(Kind::Of(class, 0) | Kind::Class(class)) => {
                        self.outside_method(program, class, about.name)
                    }
                    None => self.outside(program, at, about.name),
                    _ => None,
                }
            } else {
                None
            };
            let receiver = about
                .receiver
                .filter(|_| inherited.is_none() && about.made.is_none() && about.on.is_none());
            let fallback = receiver.and_then(|receiver| {
                let import = self.outside_by_import(program, file, about.name)?;
                Some((kind_of(receiver), import))
            });
            if let Some((kind, import)) = fallback {
                return if self.can_rule_out_member(program, at, about, kind, enclosing.is_some()) {
                    Target::Outside(import)
                } else {
                    Target::UnresolvedImport(Vec::new())
                };
            }
            return Target::Outside(inherited.unwrap_or(owner));
        }
        if !has_certain_fit
            && about.made.is_none()
            && about.on.is_none()
            && about.receiver.is_some()
            && possible.is_none()
            && self.outside_by_import(program, file, about.name).is_some()
        {
            return Target::UnresolvedImport(fits);
        }
        // `make(String)` and not `make(int)`, where the argument tells.
        let suits = |method: &&At| {
            let signature = self.signatures.get(method.0);
            let Some(signature) = signature.map(|all| &all[method.1 as usize]) else {
                return true;
            };
            let is_named = |id: &Id| unit.named.contains_key(id);
            if unit.is_kotlin && arguments.iter().any(is_named) {
                return true;
            }
            let skipped = usize::from(self.is_extended(unit, **method));
            let mut both = signature.texts.iter().skip(skipped).zip(arguments);
            self.budget.spend(arguments.len());
            both.all(|(is_text, argument)| match unit.node(*argument) {
                Node::Text(_) | Node::Join(_) => *is_text,
                Node::Number(_) | Node::Truth(_) | Node::Function => !is_text,
                _ => true,
            })
        };
        let suiting: Vec<_> = fits.iter().filter(suits).copied().collect();
        Target::Methods(if suiting.is_empty() { fits } else { suiting }, possible)
    }

    fn can_rule_out_member(
        &self,
        program: &Program,
        at: At,
        call: &Call,
        kind: Kind,
        check_receiver_methods: bool,
    ) -> bool {
        let (Kind::Of(class, 0) | Kind::Class(class)) = kind else {
            return false;
        };
        let unit = self.unit(at.0);
        let count = unit.list(call.arguments).len();
        let name = program.name(call.name);
        if call.has_outer_receiver
            || matches!(
                (name, count),
                ("equals", 1)
                    | (
                        "clone"
                            | "finalize"
                            | "getClass"
                            | "hashCode"
                            | "notify"
                            | "notifyAll"
                            | "toString",
                        0
                    )
                    | ("wait", 0..=2)
            )
        {
            return false;
        }
        let is_read = |class| {
            let line = self.line(class);
            line.len() < MAX_LINE
                && self.budget.spend(line.len()).is_some()
                && line.iter().all(|class| {
                    (self.all.owns(program, *class) || program.name(*class) == "java/lang/Object")
                        && !self.all.fields.contains_key(&(*class, call.name))
                })
        };
        let is_class_literal = unit.is_kotlin
            && call
                .receiver
                .is_some_and(|on| matches!(unit.node(on), Node::Class(_)));
        let no_member = if is_class_literal {
            (name, count) != ("isInstance", 1)
        } else {
            (!check_receiver_methods || self.methods(class, call.name).is_empty()) && is_read(class)
        };
        no_member
            && self
                .all
                .around(at)
                .filter(|scope| !scope.is_file)
                .all(|scope| is_read(scope.path))
    }

    fn sasl_overload(
        &self,
        program: &mut Program,
        known: &Known,
        (file, call): At,
        enclosing: Option<Name>,
        methods: &mut Vec<At>,
    ) -> Option<Name> {
        let unit = self.unit(file);
        let about = &unit.calls[call as usize];
        if about.made.is_some() {
            return None;
        }
        let class = match about
            .on
            .or(about.receiver)
            .map(|id| known.kinds[id as usize])
        {
            Some(Kind::Of(class, 0)) => class,
            None => enclosing.unwrap_or_else(|| {
                unit.classes[unit.methods[about.method as usize].class as usize].path
            }),
            _ => return None,
        };
        let owner = self.sasl_owner(program, class, about.name)?;
        let parameters = sasl_parameters(program.name(owner), program.name(about.name))?;
        let arguments = unit.list(about.arguments);
        if arguments.len() != parameters.len()
            || arguments.iter().any(|id| unit.named.contains_key(id))
        {
            return None;
        }
        let mut exact = true;
        for (&id, &(name, arrays)) in arguments.iter().zip(parameters) {
            if let Kind::Of(path, rank) = known.kinds[id as usize] {
                let actual = program.name(path);
                if (actual, rank) == (name, arrays) {
                    continue;
                }
                if name != "int"
                    || rank != 0
                    || !matches!(
                        actual,
                        "byte"
                            | "short"
                            | "char"
                            | "java/lang/Byte"
                            | "java/lang/Short"
                            | "java/lang/Character"
                            | "java/lang/Integer"
                    )
                {
                    return None;
                }
            } else if matches!(unit.node(id), Node::Truth(_) | Node::Function)
                || arrays != 0 && matches!(unit.node(id), Node::Number(_))
            {
                return None;
            }
            exact = false;
        }
        if exact {
            methods.retain(|method| self.matches_signature(program, *method, parameters));
        }
        let implemented = methods.iter().any(|method| {
            self.all.method(*method).has_code
                && self.matches_signature(program, *method, parameters)
        });
        (!implemented).then_some(owner)
    }

    fn sasl_owner(&self, program: &Program, class: Name, name: Name) -> Option<Name> {
        let member = program.name(name);
        if !matches!(
            member,
            "evaluateChallenge" | "evaluateResponse" | "wrap" | "unwrap"
        ) {
            return None;
        }
        let owner = self.outside_method(program, class, name)?;
        sasl_parameters(program.name(owner), member).map(|_| owner)
    }

    fn matches_signature(
        &self,
        program: &mut Program,
        method: At,
        parameters: &[(&str, u8)],
    ) -> bool {
        let about = self.all.method(method);
        !about.is_extension
            && !about.is_static
            && about.parameters.len() == parameters.len()
            && about
                .parameters
                .iter()
                .zip(parameters)
                .all(|(parameter, &(name, rank))| {
                    matches!(
                        self.kind(program, (method.0, about.class), *parameter),
                        Kind::Of(path, arrays) if arrays == rank && program.name(path) == name
                    )
                })
    }

    /// Excludes arguments whose known types cannot fit the parameters.
    fn arguments_fit(
        &self,
        program: &mut Program,
        known: &Known,
        (file, call): At,
        method: At,
    ) -> ArgumentFit {
        let unit = self.unit(file);
        let called = &unit.calls[call as usize];
        let arguments = unit.list(called.arguments);
        let about = self.all.method(method);
        let is_array = |id: &Id| matches!(known.kinds[*id as usize], Kind::Of(_, rank) if rank > 0);
        let is_text = |id: &Id| matches!(known.kinds[*id as usize], Kind::Of(path, 0) if program.name(path) == "java/lang/String");
        let check_text = called.receiver.is_some() && arguments.iter().any(is_text);
        if !check_text
            && !about.parameters.iter().any(|kind| kind.arrays > 0)
            && !arguments.iter().any(is_array)
        {
            return ArgumentFit::Yes;
        }
        if self.budget.spend(arguments.len()).is_none() {
            return if check_text {
                ArgumentFit::Uncertain
            } else {
                ArgumentFit::Yes
            };
        }
        let is_scalar =
            |name: &str| name == "java/lang/String" || parse::PRIMITIVES.contains(&name);
        let mut uncertain = false;
        let fits = self
            .given(file, call, method)
            .into_iter()
            .all(|(id, index)| {
                let Kind::Of(actual, rank) = known.kinds[id as usize] else {
                    return true;
                };
                let expected = about.parameters[index];
                let variadic = about.takes_more && index + 1 == about.parameters.len();
                if check_text
                    && rank == 0
                    && program.name(actual) == "java/lang/String"
                    && !matches!(unit.node(id), Node::Any(_) | Node::List(_))
                {
                    let (path, arrays) = match self.kind(program, (method.0, about.class), expected)
                    {
                        Kind::Of(path, arrays) => {
                            let name = program.name(path);
                            let known = self.all.classes.contains_key(&path)
                                || platform_type(name)
                                || name.starts_with("kotlin/")
                                || parse::PRIMITIVES.contains(&name);
                            (known.then_some(path), arrays)
                        }
                        _ => (None, expected.arrays),
                    };
                    uncertain |= path.is_none();
                    return arrays.saturating_sub(u8::from(variadic)) == 0
                        && path.is_none_or(|path| {
                            matches!(
                                program.name(path),
                                "java/lang/String"
                                    | "java/lang/Object"
                                    | "java/lang/CharSequence"
                                    | "java/lang/Comparable"
                                    | "java/io/Serializable"
                                    | "java/lang/constant/Constable"
                                    | "java/lang/constant/ConstantDesc"
                                    | "kotlin/String"
                                    | "kotlin/Any"
                                    | "kotlin/CharSequence"
                                    | "kotlin/Comparable"
                            )
                        });
                }
                if variadic {
                    return true;
                }
                match (rank, expected.arrays) {
                    (0, 0) => true,
                    (0, _) => !is_scalar(program.name(actual)),
                    (_, 0) => self
                        .resolve(program, (method.0, about.class), expected.name)
                        .is_none_or(|path| !is_scalar(program.name(path))),
                    _ => true,
                }
            });
        if !fits {
            ArgumentFit::No
        } else if uncertain {
            ArgumentFit::Uncertain
        } else {
            ArgumentFit::Yes
        }
    }

    /// Whether a call here writes the first parameter before the name.
    fn is_extended(&self, unit: &Unit, method: At) -> bool {
        unit.is_kotlin && self.all.method(method).is_extension
    }

    /// What a call gives a method, and for which of its parameters.
    fn given(&self, file: usize, call: u32, method: At) -> Vec<(Id, usize)> {
        let unit = self.unit(file);
        let about = &unit.calls[call as usize];
        let method_about = self.all.method(method);
        let last = method_about.parameters.len().saturating_sub(1);
        let mut out = Vec::new();
        let mut next = 0;
        if self.is_extended(unit, method) {
            out.extend(about.on.or(about.receiver).map(|on| (on, 0)));
            next = 1;
        }
        let arguments = unit.list(about.arguments);
        for (at, argument) in arguments.iter().enumerate() {
            let named = unit.named.get(argument).and_then(|name| {
                self.budget.spend(method_about.names.len());
                method_about.names.iter().position(|own| own == name)
            });
            // A block behind the brackets is for the last one.
            let is_block = unit.is_kotlin
                && at + 1 == arguments.len()
                && unit.node(*argument) == Node::Function;
            let index = match named {
                Some(index) => index,
                None if is_block => last,
                None => next,
            };
            let index = if method_about.takes_more {
                index.min(last)
            } else {
                index
            };
            if index <= last && !method_about.parameters.is_empty() {
                out.push((*argument, index));
            }
            next = index + 1;
        }
        out
    }

    /// The owner of an inherited method that the reader handles directly.
    fn outside_method(&self, program: &Program, class: Name, name: Name) -> Option<Name> {
        let line = self.line(class);
        self.budget.spend(8 * line.len())?;
        let mut line = line.iter().copied();
        line.find(|class| {
            let owner = program.name(*class);
            let name = program.name(name);
            is_other_call(owner, name)
                || asks(owner, name, TAKES, 1).is_some()
                || platform_security_type(owner) && libraries::by_call(owner, name).is_some()
        })
    }

    /// The same for a method that is called without saying whose it is.
    fn outside(&self, program: &mut Program, at: At, name: Name) -> Option<Name> {
        let mut around = self.all.around(at);
        let above = around.find_map(|class| self.outside_method(program, class.path, name));
        above.or_else(|| self.outside_by_import(program, at.0, name))
    }

    fn outside_by_import(&self, program: &mut Program, file: usize, name: Name) -> Option<Name> {
        let classes = self.imported(program, file, name).into_iter();
        let mut fallback = None;
        let imports = self.imports(program, file);
        let outside = classes.filter(|(class, _)| !self.all.owns(program, *class));
        for (class, own) in outside {
            let path = program.name(class);
            let named = || {
                imports.named.get(&name).is_some_and(|imports| {
                    imports
                        .iter()
                        .any(|(one, member)| *member && one.class == class)
                })
            };
            if libraries::is_accounted(path) || platform_security_type(path) && named() {
                fallback = fallback.or(Some(class));
            }
            let is_known = |program: &Program| {
                libraries::by_call(program.name(class), program.name(own)).is_some()
            };
            if let Some(owner) = self
                .outside_method(program, class, own)
                .or_else(|| is_known(program).then_some(class))
            {
                return Some(owner);
            }
        }
        fallback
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
        if let Some(text) = self.known[file].texts.get(&id) {
            return Some(Constant::Text(program.name(*text).to_owned()));
        }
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
            if let Some(text) = self.known[file].texts.get(&id) {
                from.texts.insert(*text);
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
                if let Some(getter) = about.getter.filter(|_| about.is_asked) {
                    let place = self.place((field.0, getter), Part::Returned);
                    from.places.insert(place);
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
                Node::Field(on, name) => {
                    let class = match self.known[file].kinds[on as usize] {
                        Kind::Of(class, 0) | Kind::Class(class) => Some(class),
                        _ => None,
                    };
                    let getter = self.getter(program, file, class, name);
                    let is_text = |at: &At| self.signatures[at.0][at.1 as usize].gives_text;
                    match getter.filter(is_text) {
                        Some(getter) => {
                            from.places.insert(self.place(getter, Part::Returned));
                        }
                        None => from.open = true,
                    }
                }
                Node::Unknown
                | Node::Function
                | Node::Class(_)
                | Node::Number(_)
                | Node::Truth(_)
                | Node::This
                | Node::Name(_) => from.open = true,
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
                    if kotlin::is_number(program.name(variable.kind.name)) {
                        from.open = true;
                        continue;
                    }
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
                        if unit.is_kotlin {
                            // Its only value is what it has if none is given.
                            continue;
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
                    let receivers = self
                        .possible_receivers(&self.known[file], file, call)
                        .to_vec();
                    from.open |= !receivers.is_empty();
                    for receiver in std::iter::once(None).chain(receivers.into_iter().map(Some)) {
                        if receiver.is_some() {
                            self.budget.spend(4)?;
                        }
                        let target =
                            self.target_on(program, &self.known[file], file, call, receiver);
                        from.open |= matches!(target, Target::UnresolvedImport(..));
                        match target {
                            Target::Methods(methods, _) | Target::UnresolvedImport(methods) => {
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
                                        matches!(
                                            self.known[file].kinds[on as usize],
                                            Kind::Class(_)
                                        )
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
                                // In Kotlin it has the name of the class.
                                let called = match about.made {
                                    Some(_) => "<init>",
                                    None => program.name(name),
                                };
                                let given = passes(program.name(owner), called, all);
                                let Some((index, open)) = given else {
                                    from.open = true;
                                    continue;
                                };
                                from.open |= open;
                                // The start can be in what it is added to.
                                let is_added = program.name(owner) == "java/net/URL" && index == 1;
                                waiting.extend(
                                    unit.list(about.arguments).first().filter(|_| is_added),
                                );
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
        let mut parent_calls = HashSet::new();
        let mut constructor_calls = HashSet::new();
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
            let about = &unit.calls[call as usize];
            match into.java.program.name(about.name) {
                "<super>" => {
                    parent_calls.insert(unit.methods[about.method as usize].class);
                    constructor_calls.insert(about.method);
                }
                "<this>" => {
                    constructor_calls.insert(about.method);
                }
                _ => {}
            }
            self.call(into, file, call, &mut libraries);
        }
        for reference in &unit.references {
            let program = &mut into.java.program;
            if unit.is_kotlin {
                if let Node::Field(on, member) = unit.node(reference.id) {
                    if let Some(member) = self.field_property(program, file, member) {
                        self.field_query(into, file, on, member);
                    }
                }
            }
            let program = &mut into.java.program;
            let Some((class, name)) =
                self.stands_for(program, file, reference.id, reference.is_qualifier)
            else {
                continue;
            };
            if libraries::constant_is_left(program.name(class), program.name(name)) {
                self.not_told(into, class, Some(name), file);
                continue;
            }
            let (class, name) = (program.name(class), program.name(name));
            let symbol = libraries::symbol(class, name);
            let owner = crate::crypto::name(class);
            let spot = spot(reference.method, Some(reference.line), None);
            for algorithm in libraries::by_constant(class, name) {
                let place = self.seen(&into.java.program, &symbol, spot);
                crate::crypto::libraries::java_type(into, &self.budget, &place, &owner);
                into.found(algorithm, None, place);
            }
        }
        for (method, line, asked, is_certain) in &unit.unchecked {
            let spot = spot(*method, Some(*line), None);
            self.tells(into, asked.turns(), asked.symbol(), spot, *is_certain);
        }
        for (method, line, name, is_certain) in &unit.unnamed {
            let program = &mut into.java.program;
            let at = (file, unit.methods[*method as usize].class);
            let kind = self.meant(program, at, *name);
            let kind = program.name(kind);
            let simple = kind.rsplit(['/', '$', '.']).next().unwrap_or(kind);
            // `verify(host: String, session: Named)`
            let is_session = (simple == "SSLSession").then_some(checks::Asked::Verifier);
            if let Some(asked) = checks::asked_of(simple).or(is_session) {
                let spot = spot(*method, Some(*line), None);
                self.tells(into, asked.turns(), asked.symbol(), spot, *is_certain);
            }
        }
        for field in &unit.fields {
            self.accessors(into, file, field);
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
        for (variable, value, line) in &unit.defaults {
            let parameter = unit.variables[*variable as usize].parameter;
            let Some((method, index)) = parameter else {
                continue;
            };
            let texts = &self.signatures[file][method as usize].texts;
            if texts.get(usize::from(index)) == Some(&true) {
                let to = self.place((file, method), Part::Parameter(index + 1));
                self.flows(into, *value, to, spot(method, Some(*line), None));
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
        self.handed_on(into, file);
        // `Cipher::class.java.methods`
        for node in unit.nodes.iter().filter(|_| unit.is_kotlin) {
            let Node::Field(on, name) = *node else {
                continue;
            };
            let name = into.java.program.name(name);
            if matches!(name, "methods" | "declaredMethods") {
                let class = self.class_named(&into.java.program, file, on);
                self.looks_up(into, file, class, None);
            }
        }
        for (number, class, name) in self.handled(&mut into.java.program, file) {
            let handle = &unit.handles[number];
            let methods = self.methods(class, name);
            let program = &mut into.java.program;
            let outside = self.outside_method(program, class, name);
            let mut source_body = self.has_implementation(&methods);
            if let Some(parameters) =
                outside.and_then(|owner| sasl_parameters(program.name(owner), program.name(name)))
            {
                source_body = methods.iter().any(|method| {
                    self.all.method(*method).has_code
                        && self.matches_signature(program, *method, parameters)
                });
            }
            if !source_body {
                let spot = spot(handle.method, Some(handle.line), None);
                let unread =
                    outside.filter(|owner| is_other_call(program.name(*owner), program.name(name)));
                let setter = self.password_setter_owner(program, class, name);
                if unread.is_some() || setter.is_some() || methods.is_empty() {
                    self.hands_on(into, setter.or(unread).unwrap_or(class), name, spot);
                    if outside.is_some() && unread.is_none() {
                        chosen(into, &self.all.files[file].path);
                    }
                }
            }
            for method in methods {
                self.opens(&mut into.java.program, method);
            }
        }
        let constructor = into.java.program.number("<init>");
        for (at, class) in (0..).zip(&unit.classes) {
            for above in &class.above {
                let program = &mut into.java.program;
                let Some(above) = self.resolve(program, (file, at), above.name) else {
                    continue;
                };
                if self.all.owns(program, above) {
                    continue;
                }
                let path = program.name(above);
                if let Some(encoder) = password::encoder(path) {
                    let callers = self.all.methods.get(&(class.path, constructor));
                    if !parent_calls.contains(&at)
                        || callers.is_some_and(|callers| {
                            callers
                                .iter()
                                .any(|(_, method)| !constructor_calls.contains(method))
                        })
                    {
                        let place = Occurrence {
                            evidence: Evidence::Source,
                            location: self.all.files[file].path.clone(),
                            line: None,
                            symbol: libraries::symbol(path, "<init>"),
                            caller: Some(program.name(class.path).replace('/', ".")),
                            source: None,
                        };
                        into.found(encoder.algorithm(), None, place);
                        self.not_told(into, above, None, file);
                    }
                } else if libraries::has_methods(path) {
                    self.not_told(into, above, None, file);
                }
            }
        }
        self.cases(into, file);
        self.names(into, file);
        self.written_out(into, file);
        self.derives(into, file);
    }

    /// The classes that each `Digests::make` can be of, with its name there: the one
    /// before it, and for `::make` in Kotlin all that the file imports it from.
    fn handled(&self, program: &mut Program, file: usize) -> Vec<(usize, Name, Name)> {
        let unit = self.unit(file);
        let mut out = Vec::new();
        let mut imported: HashMap<Name, Vec<(Name, Name)>> = HashMap::new();
        for (number, handle) in unit.handles.iter().enumerate() {
            if self.budget.spend(4).is_none() {
                break;
            }
            let kind = &self.known[file].kinds[handle.on as usize];
            if let Kind::Of(class, _) | Kind::Class(class) = kind {
                out.push((number, *class, handle.name));
            }
            if handle.is_alone {
                let all = imported
                    .entry(handle.name)
                    .or_insert_with(|| self.imported(program, file, handle.name));
                if self.budget.spend(8 * all.len()).is_none() {
                    break;
                }
                let all = all.iter().map(|(class, own)| (number, *class, *own));
                out.extend(all);
            }
        }
        out
    }

    /// `digests.get("MD5", MessageDigest::getInstance)`: who asks for a name is
    /// not told, and it can be any that is given beside the function.
    fn handed_on(&mut self, into: &mut Cryptography, file: usize) {
        let unit = self.unit(file);
        let mut asked: HashMap<Id, Vec<_>> = HashMap::new();
        for (number, class, name) in self.handled(&mut into.java.program, file) {
            let handle = &unit.handles[number];
            self.budget.spend(4);
            let is_object = matches!(self.known[file].kinds[handle.on as usize], Kind::Of(..));
            if is_object && !handle.is_alone {
                continue;
            }
            let program = &into.java.program;
            let (class, name) = (program.name(class), program.name(name));
            if let Some(ask) = asks(class, name, "(Ljava/lang/String;)V", 1) {
                let all = asked.entry(handle.at).or_default();
                all.push((ask, handle, BTreeSet::new()));
            }
        }
        if asked.is_empty() {
            return;
        }
        for call in &unit.calls {
            let arguments = unit.list(call.arguments);
            self.budget.spend(arguments.len() + 1);
            let is_asked = |id: &&Id| asked.contains_key(*id);
            let (functions, names): (Vec<_>, Vec<_>) = arguments.iter().partition(is_asked);
            for function in functions {
                self.budget.spend(names.len());
                if self.budget.is_spent() {
                    return;
                }
                for (_, _, beside) in asked.get_mut(function).into_iter().flatten() {
                    if self.budget.spend(names.len()).is_none() {
                        return;
                    }
                    beside.extend(names.iter().copied());
                    beside.extend(call.on);
                }
            }
        }
        let mut asked: Vec<_> = asked.into_iter().collect();
        asked.sort_by_key(|(at, _)| *at);
        for (ask, handle, beside) in asked.into_iter().flat_map(|(_, all)| all) {
            let spot = Spot {
                file,
                method: handle.method,
                line: Some(handle.line),
                call: None,
                is_class: false,
            };
            let mut all = Origins::default();
            for value in beside {
                let from = self.from(into, value, spot);
                all.texts.extend(from.texts);
                all.places.extend(from.places);
            }
            // What isn't a name for this was given for something else.
            let program = &into.java.program;
            all.texts
                .retain(|text| !super::is_unknown(ask.on, program.name(*text)));
            all.open = true;
            self.ask_any(into, &ask, all, BTreeSet::new(), spot);
        }
    }

    /// What gives and sets a variable for others.
    fn accessors(&self, into: &mut Cryptography, file: usize, field: &parse::Field) {
        let is_alone = field.getter.is_none() && field.setter.is_none();
        if field.is_empty || is_alone || into.java.program.is_full() {
            return;
        }
        let own = Place {
            class: self.unit(file).classes[field.class as usize].path,
            name: field.name,
            kind: into.java.program.number(""),
            part: Part::Field,
        };
        self.budget.spend(8);
        let signature = |method: u32| &self.signatures[file][method as usize];
        if let Some(getter) = field.getter.filter(|at| signature(*at).gives_text) {
            let to = self.place((file, getter), Part::Returned);
            into.java.program.flows(own, to);
        }
        let is_text = |at: &u32| signature(*at).texts.last() == Some(&true);
        if let Some(setter) = field.setter.filter(is_text) {
            let count = signature(setter).texts.len() as u16;
            let from = self.place((file, setter), Part::Parameter(count));
            into.java.program.flows(from, own);
        }
    }

    /// A method of a known library that isn't known here is reported.
    fn leaves(&self, into: &mut Cryptography, class: Name, name: Name, file: usize) {
        let program = &into.java.program;
        let (path, member) = (program.name(class), program.name(name));
        if libraries::is_left(path, member) || is_other_call(path, member) {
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
        let is_password_reference = password::encoder(path).is_some_and(|encoder| {
            called != "<init>" && encoder.configures(called)
                || encoder == password::Encoder::Pbkdf2 && called == "setAlgorithm"
        }) || password::bouncy(path)
            .is_some_and(|generator| generator.parameters(called));
        if super::OTHERS.iter().any(|(owner, method, _, symbol)| {
            (*owner, *method) == (path, called) && super::sets_protocols(symbol)
        }) {
            into.missed(
                &place.location,
                "hands on a TLS protocol setter whose arguments could not be read",
            );
        }
        for algorithm in does {
            into.found(algorithm, None, place.clone());
        }
        if is_password_reference {
            self.not_told(into, class, Some(name), spot.file);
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
            if libraries::has_constants(program.name(class)) && !self.all.owns(program, class) {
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
        let receivers = self
            .possible_receivers(&self.known[file], file, call)
            .to_vec();
        for receiver in std::iter::once(None).chain(receivers.into_iter().map(Some)) {
            if receiver.is_some() && self.budget.spend(4).is_none() {
                break;
            }
            let target = self.target_on(
                &mut into.java.program,
                &self.known[file],
                file,
                call,
                receiver,
            );
            self.call_target(into, (file, call), target, receiver, libraries);
        }
    }

    fn call_target(
        &mut self,
        into: &mut Cryptography,
        (file, call): At,
        target: Target,
        receiver: Option<Kind>,
        libraries: &mut HashSet<(u32, Name)>,
    ) {
        // None that has the name takes what is given, so it is another one.
        let is_nowhere = matches!(target, Target::Outside(owner)
            if into.java.program.name(owner).is_empty());
        if is_nowhere || matches!(target, Target::Methods(..) | Target::UnresolvedImport(..)) {
            if let Some(owner) =
                self.hidden(&mut into.java.program, (file, call), &target, receiver)
            {
                self.reaches(into, (file, call), Target::Outside(owner), libraries);
                if is_nowhere {
                    return;
                }
            }
        }
        self.reaches(into, (file, call), target, libraries);
    }

    fn reaches(
        &mut self,
        into: &mut Cryptography,
        (file, call): At,
        target: Target,
        libraries: &mut HashSet<(u32, Name)>,
    ) {
        let unit = self.unit(file);
        let about = &unit.calls[call as usize];
        let arguments = unit.list(about.arguments);
        let mut spot = Spot {
            file,
            method: about.method,
            line: Some(about.line),
            call: None,
            is_class: false,
        };
        self.turns_off(into, call, &target, spot);
        if !matches!(target, Target::Methods(..) | Target::UnresolvedImport(..)) {
            self.reflects(into, file, call);
        }
        if let Some(symbol) = self.ktor(&into.java.program, file, call, &target) {
            self.connects(into, (file, call), symbol, spot);
            return;
        }
        match target {
            Target::Outside(owner) => {
                let program = &mut into.java.program;
                // `super("SHA-256")` makes one, like `new`.
                let name = match program.name(about.name) {
                    "<super>" => program.number("<init>"),
                    _ => self.own_name(program, file, call, owner),
                };
                let program = &into.java.program;
                let path = program.name(owner);
                let called = program.name(name);
                if let Some(generator) = password::bouncy(path).filter(|one| one.parameters(called))
                {
                    let place = self.seen(program, &libraries::symbol(path, called), spot);
                    let called = crate::crypto::name(called);
                    let numbers: Vec<_> = arguments
                        .iter()
                        .take(5)
                        .map(|argument| {
                            self.password_argument(&mut into.java.program, file, *argument)
                                .number
                        })
                        .collect();
                    generator.reads(
                        into,
                        &called,
                        arguments.len(),
                        |index| numbers.get(index).copied().flatten(),
                        place,
                    );
                    return;
                }
                if let Some(encoder) =
                    password::encoder(path).filter(|encoder| encoder.configures(called))
                {
                    let place = self.seen(program, &libraries::symbol(path, called), spot);
                    let owner = crate::crypto::name(path);
                    let called = crate::crypto::name(called);
                    crate::crypto::libraries::java_type(into, &self.budget, &place, &owner);
                    let actuals: Vec<_> = arguments
                        .iter()
                        .take(5)
                        .map(|argument| {
                            self.password_argument(&mut into.java.program, file, *argument)
                        })
                        .collect();
                    let mutable_prf = encoder == password::Encoder::Pbkdf2
                        && (into.java.program.name(about.name) == "<super>"
                            || self.password_prf_can_change(&mut into.java.program, file, call));
                    encoder.reads(
                        into,
                        &called,
                        arguments.len(),
                        |index| actuals.get(index).copied().unwrap_or_default(),
                        mutable_prf,
                        place,
                    );
                    return;
                }
                // `Ed25519Sign.KeyPair.newKeyPair()`
                let outer = path.split_once('$').map_or(path, |(outer, _)| outer);
                if let Some((algorithm, function)) = by_class(outer) {
                    let class = unit.methods[about.method as usize].class;
                    if libraries.insert((class, owner)) {
                        let last = outer.rsplit('/').next().unwrap_or(outer);
                        let place = self.seen(program, last, spot);
                        let owner = crate::crypto::name(outer);
                        crate::crypto::libraries::java_type(into, &self.budget, &place, &owner);
                        into.found(algorithm, function, place);
                    }
                    return;
                }
                if (path, called) == (SECRET_FACTORY, "generateSecret") {
                    let place = self.seen(program, "SecretKeyFactory.generateSecret", spot);
                    let rounds = arguments
                        .first()
                        .and_then(|spec| self.password_rounds(&mut into.java.program, file, *spec));
                    let algorithm = about
                        .on
                        .and_then(|factory| {
                            self.password_factory(
                                &mut into.java.program,
                                file,
                                factory,
                                MAX_CONSTANTS,
                            )
                        })
                        .or_else(|| {
                            let class = unit.classes
                                [unit.methods[about.method as usize].class as usize]
                                .path;
                            matches!(
                                password::encoder(into.java.program.name(class)),
                                Some(password::Encoder::Pbkdf2)
                            )
                            .then(|| super::named("PBKDF2"))
                            .flatten()
                        });
                    if let Some(algorithm) = algorithm {
                        password_use(into, algorithm, place, rounds.flatten());
                    } else if rounds.is_some() {
                        into.missed(
                            &place.location,
                            "uses a PBE key specification with a factory chosen when it runs",
                        );
                    }
                    return;
                }
                let does = libraries::by_call(path, called).unwrap_or_default();
                if !does.is_empty() {
                    let place = self.seen(program, &libraries::symbol(path, called), spot);
                    let owner = crate::crypto::name(path);
                    crate::crypto::libraries::java_type(into, &self.budget, &place, &owner);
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
                let member = program.name(name);
                if let Some(takes) = commands::starts(path, member) {
                    self.starts(into, (file, call), takes, spot);
                    return;
                }
                if let Some((index, symbol)) = opened(path, member) {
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
                if let Some(symbol) = plain_tls(path, member) {
                    let place = self.seen(program, symbol, spot);
                    into.found(tls(), None, place);
                    return;
                }
                if (path, member) == (super::SSL_PARAMETERS, "<init>") {
                    if let [_, protocols] = arguments {
                        let asked = Asked {
                            on: "SSLContext",
                            argument: 1,
                            symbol: super::SSL_PARAMETERS_PROTOCOLS,
                        };
                        self.ask(into, &asked, (file, call), *protocols, spot);
                    }
                    return;
                }
                if let Some(asked) = asks(path, member, TAKES, 1) {
                    if arguments.is_empty() && platform_security_type(path) {
                        return self.not_told(into, owner, Some(name), file);
                    }
                    for argument in arguments.iter().take(most) {
                        // `MessageDigestAlgorithms.SHA_256` is told as what it is.
                        if self
                            .stands_for(&mut into.java.program, file, *argument, false)
                            .is_some()
                        {
                            continue;
                        }
                        self.ask(into, &asked, (file, call), *argument, spot);
                    }
                }
            }
            Target::Methods(methods, possible) => {
                if let Some(owner) = possible {
                    self.not_told(into, owner, Some(about.name), file);
                } else if !self.has_implementation(&methods) {
                    let on = about.on.or(about.receiver);
                    let class = match on.map(|on| self.known[file].kinds[on as usize]) {
                        Some(Kind::Of(class, 0) | Kind::Class(class)) => Some(class),
                        None => Some(
                            unit.classes[unit.methods[about.method as usize].class as usize].path,
                        ),
                        _ => None,
                    };
                    let program = &into.java.program;
                    let unread = class
                        .and_then(|class| self.outside_method(program, class, about.name))
                        .filter(|owner| {
                            let owner = program.name(*owner);
                            let name = program.name(about.name);
                            is_other_call(owner, name) && sasl_parameters(owner, name).is_none()
                        });
                    if let Some(owner) = unread {
                        self.not_told(into, owner, Some(about.name), file);
                    }
                }
                let mut to = Vec::new();
                for method in methods {
                    let texts = self.signatures[method.0][method.1 as usize].texts.clone();
                    let of = self.all.method(method);
                    if self
                        .budget
                        .spend(32 + texts.len() + arguments.len())
                        .is_none()
                    {
                        return;
                    }
                    for (argument, index) in self.given(file, call, method) {
                        let kind = of.parameters[index].name;
                        let kind = self.resolve(&mut into.java.program, (method.0, of.class), kind);
                        self.made(into, file, argument, kind);
                        if texts[index] {
                            let part = Part::Parameter(index as u16 + 1);
                            to.push((argument, self.place(method, part)));
                        }
                    }
                }
                spot.call = (to.len() > 1).then_some(call);
                for (argument, to) in to {
                    self.flows(into, argument, to, spot);
                }
            }
            Target::UnresolvedImport(methods) => {
                let name = into.java.program.name(about.name);
                into.missed(
                    &self.all.files[file].path,
                    format!("could not resolve a call to {name} on an implicit receiver"),
                );
                if !methods.is_empty() {
                    self.reaches(
                        into,
                        (file, call),
                        Target::Methods(methods, None),
                        libraries,
                    );
                }
            }
            Target::Anything if arguments.iter().any(|id| unit.named.contains_key(id)) => {
                // Which of the parameters each is for is only known from those that
                // it can be.
                let methods = self.all.by_name.get(&about.name);
                let methods = methods.cloned().unwrap_or_default();
                for method in methods {
                    let of = self.all.method(method);
                    let cost = 32 + arguments.len() * (1 + of.names.len());
                    let mut names = arguments.iter().filter_map(|id| unit.named.get(id));
                    let is_one = self.budget.spend(cost).is_some()
                        && names.all(|name| of.names.contains(name));
                    if !is_one {
                        continue;
                    }
                    self.budget.spend(256);
                    for (argument, index) in self.given(file, call, method) {
                        let signature = &self.signatures[method.0][method.1 as usize];
                        if signature.texts[index] {
                            let part = Part::Parameter(index as u16 + 1);
                            let to = self.place(method, part);
                            self.flows(into, argument, to, spot);
                        }
                    }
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
    fn stands_for(
        &self,
        program: &mut Program,
        file: usize,
        id: Id,
        is_qualifier: bool,
    ) -> Option<(Name, Name)> {
        self.budget.spend(2)?;
        let known = &self.known[file];
        // Local fields and imported or qualified types already have a binding.
        if known.fields[id as usize].is_some()
            || known.unresolved_fields.contains(&id)
            || matches!(known.kinds[id as usize], Kind::Class(_))
        {
            return None;
        }
        let (class, name) = match self.unit(file).node(id) {
            Node::Field(on, name) => match known.kinds[on as usize] {
                Kind::Class(class) | Kind::Of(class, 0) => (class, name),
                _ => return None,
            },
            // From `import static …SignatureAlgorithm.HS256`.
            Node::Name(name) => self.imported_field(program, file, name, !is_qualifier)?,
            _ => return None,
        };
        let is_outside = !self.all.owns(program, class);
        let (owner, member) = (program.name(class), program.name(name));
        let is_constant = libraries::constant_is_left(owner, member)
            || !libraries::by_constant(owner, member).is_empty();
        (is_outside && is_constant).then_some((class, name))
    }

    fn imported_field(
        &self,
        program: &mut Program,
        file: usize,
        name: Name,
        can_be_unlisted: bool,
    ) -> Option<(Name, Name)> {
        let imports = self.imports(program, file);
        let has_fields = |class| {
            !self.all.classes.contains_key(&class) && libraries::has_constants(program.name(class))
        };
        if let Some(named) = imports.named.get(&name) {
            self.budget.spend(named.len())?;
            let (one, _) = named
                .iter()
                .find(|(one, is_member)| *is_member && has_fields(one.class))?;
            return Some((one.class, one.own?));
        }
        self.budget.spend(imports.whole.len())?;
        let mut unlisted = None;
        for one in &imports.whole {
            if !has_fields(one.class) {
                continue;
            }
            let owner = program.name(one.class);
            let field = program.name(name);
            if !libraries::by_constant(owner, field).is_empty() {
                return Some((one.class, name));
            }
            // An unqualified name can also be a package prefix or local type.
            // With several wildcard imports there is no unique owner to name.
            if can_be_unlisted
                && imports.whole.len() == 1
                && libraries::constant_is_left(owner, field)
            {
                unlisted = Some((one.class, name));
            }
        }
        unlisted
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
        let (owner, name) = match target {
            Target::Methods(..) | Target::UnresolvedImport(..) => return,
            Target::Outside(owner) => {
                let name = self.own_name(program, spot.file, call, *owner);
                (Some(program.name(*owner)), name)
            }
            Target::Anything => (None, about.name),
        };
        let owner = owner.filter(|owner| !owner.is_empty());
        let name = program.name(name);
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
        if super::sets_protocols(asked.symbol) {
            let at = self.seen(&into.java.program, asked.symbol, spot);
            let unit = self.unit(file);
            if let Node::List(items) = unit.node(value) {
                if self.budget.spend(unit.list(items).len()).is_some() {
                    let versions = unit
                        .list(items)
                        .iter()
                        .map(|item| {
                            match self.constant(&into.java.program, (file, *item), MAX_CONSTANTS) {
                                Some(Constant::Text(text)) => super::version(&text),
                                _ => None,
                            }
                        })
                        .collect::<Vec<_>>();
                    super::protocol_list(into, &at, versions);
                    return;
                }
            }
            super::protocol_list(into, &at, [None]);
        }
        let from = self.from(into, value, spot);
        if asked.on != UNTOLD {
            let parameters = self.parameters(&into.java.program, file, call);
            self.ask_any(into, asked, from, parameters, spot);
            return;
        }
        let key = self.key(&into.java.program, file, call);
        if key.is_pair {
            return;
        }
        for on in modes(&key.kinds) {
            let asked = Asked {
                on,
                ..asked.clone()
            };
            self.ask_any(into, &asked, from.clone(), key.sizes.clone(), spot);
        }
    }

    fn ask_any(
        &mut self,
        into: &mut Cryptography,
        asked: &Asked,
        from: Origins,
        parameters: BTreeSet<&'static str>,
        spot: Spot,
    ) {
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

    /// The name of a function of Ktor's client, if a call is one. What a client is
    /// kept in often has no type here, so the imports of the file tell.
    fn ktor(
        &self,
        program: &Program,
        file: usize,
        call: u32,
        target: &Target,
    ) -> Option<&'static str> {
        let unit = self.unit(file);
        let about = &unit.calls[call as usize];
        let is_open = match target {
            Target::Methods(..) | Target::UnresolvedImport(..) => false,
            Target::Outside(owner) => {
                let owner = program.name(*owner);
                owner.is_empty() || owner.starts_with("io/ktor/client/")
            }
            Target::Anything => true,
        };
        if !unit.is_kotlin || !is_open || about.made.is_some() {
            return None;
        }
        let name = program.name(about.name);
        let of = |symbol: &&&str| symbol.rsplit('.').next() == Some(name);
        let known = KTOR.iter().find_map(|(package, symbols)| {
            let symbol = symbols.iter().find(of)?;
            Some((*package, *symbol))
        });
        let (package, symbol) = match known {
            Some(known) => known,
            None if name == "url" => ("io.ktor.client", KTOR_URL),
            None => return None,
        };
        self.budget.spend(unit.imports.len())?;
        let mut paths = unit
            .imports
            .iter()
            .map(|import| (import, program.name(import.path)));
        let is_imported = paths.any(|(import, path)| match path.strip_prefix(package) {
            Some(rest) if symbol == KTOR_URL => rest.is_empty() || rest.starts_with('.'),
            Some("") => import.is_all,
            Some(rest) => rest.strip_prefix('.') == Some(name),
            None => false,
        });
        is_imported.then_some(symbol)
    }

    /// See to a call of Ktor's client.
    fn connects(&mut self, into: &mut Cryptography, at: At, symbol: &'static str, spot: Spot) {
        let unit = self.unit(at.0);
        let about = &unit.calls[at.1 as usize];
        if symbol == "HttpClient.wss" {
            let place = self.seen(&into.java.program, symbol, spot);
            into.found(tls(), None, place);
            return;
        }
        let arguments = unit.list(about.arguments);
        let mut given = arguments.iter().copied().filter(|id| {
            let name = unit.named.get(id).map(|name| into.java.program.name(*name));
            unit.node(*id) != Node::Function && matches!(name, None | Some("urlString" | "url"))
        });
        if let Some(address) = given.next() {
            let program = &into.java.program;
            let known = self.constant(program, (at.0, address), MAX_CONSTANTS);
            // `headers.get("Accept")` and `list.get(0)` look the same.
            let is_key = match known {
                Some(Constant::Text(key)) => !key.contains('/'),
                Some(Constant::Number(_)) => true,
                _ => false,
            };
            if is_key {
                return;
            }
            let asked = Asked {
                on: CONNECTION,
                argument: 1,
                symbol,
            };
            self.ask(into, &asked, at, address, spot);
            return;
        }
        // The call in the block is looked at by itself.
        self.budget.spend(unit.calls.len());
        let is_told = unit.calls.iter().any(|other| {
            other.method == about.method && into.java.program.name(other.name) == "url"
        });
        if symbol != KTOR_URL && !is_told {
            into.missed(&self.all.files[at.0].path, ADDRESS);
        }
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
        let arguments = unit.list(about.arguments);
        if libraries::java_field_query(program.name(about.name)) {
            if let Some(on) = about.on {
                self.field_query(into, file, on, about.name);
            }
            return;
        }
        let (class, name) = match (program.name(about.name), arguments) {
            ("getMethod" | "getDeclaredMethod", [name, _, ..]) => (about.on, Some(name)),
            ("findStatic", [class, name, _]) => (Some(*class), Some(name)),
            ("getMethods" | "getDeclaredMethods", []) => (about.on, None),
            _ => return,
        };
        let name = name.map(|name| self.constant(program, (file, *name), MAX_CONSTANTS));
        let class = class.and_then(|class| self.class_named(program, file, class));
        self.looks_up(into, file, class, name);
    }

    fn field_property(&self, program: &mut Program, file: usize, member: Name) -> Option<Name> {
        if libraries::kotlin_class_property(program.name(member)) {
            return Some(member);
        }
        let imports = self.imports(program, file);
        if !imports.named.contains_key(&member)
            && !libraries::kotlin_field_extension("kotlin/reflect/full", program.name(member))
        {
            return None;
        }
        self.imported(program, file, member)
            .into_iter()
            .find_map(|(owner, member)| {
                libraries::kotlin_field_extension(program.name(owner), program.name(member))
                    .then_some(member)
            })
    }

    fn field_query(&self, into: &mut Cryptography, file: usize, value: Id, member: Name) {
        let mut waiting = vec![(file, value)];
        let mut seen = BTreeSet::new();
        while let Some((at, value)) = waiting.pop() {
            if self.budget.spend(8).is_none() {
                return;
            }
            if !seen.insert((at, value)) {
                continue;
            }
            let unit = self.unit(at);
            let known = &self.known[at];
            if let Some(field) = known.fields[value as usize] {
                let about = self.all.field(field);
                if about.is_constant {
                    waiting.extend(about.value.map(|value| (field.0, value)));
                }
                continue;
            }
            let class = match unit.node(value) {
                Node::Class(on) => match known.kinds[on as usize] {
                    Kind::Class(class) => Some(class),
                    _ => None,
                },
                Node::Field(on, name)
                    if unit.is_kotlin
                        && matches!(into.java.program.name(name), "java" | "javaObjectType") =>
                {
                    waiting.push((at, on));
                    None
                }
                Node::Local(local) => {
                    let values = &unit.variables[local as usize].values;
                    if self.budget.spend(values.len()).is_none() {
                        return;
                    }
                    waiting.extend(values.iter().map(|&value| (at, value)));
                    None
                }
                Node::Any(values) => {
                    let values = unit.list(values);
                    if self.budget.spend(values.len()).is_none() {
                        return;
                    }
                    waiting.extend(values.iter().map(|&value| (at, value)));
                    None
                }
                Node::Call(call) => {
                    let about = &unit.calls[call as usize];
                    let program = &mut into.java.program;
                    let is_class = about.on.is_some_and(|on| {
                        matches!(known.kinds[on as usize], Kind::Class(class)
                            if program.name(class) == "java/lang/Class")
                    });
                    match (
                        is_class,
                        program.name(about.name),
                        unit.list(about.arguments),
                    ) {
                        (true, "forName", [name, ..]) => {
                            match self.constant(program, (at, *name), MAX_CONSTANTS) {
                                Some(Constant::Text(class)) => Some(self.full(program, &class)),
                                _ => None,
                            }
                        }
                        _ => None,
                    }
                }
                _ => None,
            };
            if let Some(class) = class {
                if !self.all.classes.contains_key(&class)
                    && libraries::has_constants(into.java.program.name(class))
                {
                    self.not_told(into, class, Some(member), file);
                }
            }
        }
    }

    /// The class is `None` if nothing says that it is one.
    fn looks_up(
        &self,
        into: &mut Cryptography,
        file: usize,
        class: Option<Named>,
        method: Option<Option<Constant>>,
    ) {
        let is_all = method.is_none();
        let (is_factory, is_open) = match method.flatten() {
            Some(Constant::Text(name)) => (name == "getInstance", false),
            _ => (false, true),
        };
        let path = &self.all.files[file].path;
        match class {
            Some(Named::Library) => into.missed(path, LOOKED_UP),
            Some(Named::Cryptography) if is_factory || is_open => chosen(into, path),
            Some(Named::Anything) | None if is_factory => chosen(into, path),
            Some(Named::Anything) if is_open => into.missed(path, LOOKED_UP),
            None if is_open && !is_all => into.missed(path, LOOKED_UP),
            _ => {}
        }
    }

    /// What a value of `Class` stands for: `Cipher.class`, `Class.forName(name)`.
    fn class_named(&self, program: &Program, file: usize, value: Id) -> Option<Named> {
        let unit = self.unit(file);
        let named = |name: &str| {
            let name = name.replace('.', "/");
            let family = library_of(&name);
            if family == Some(BOUNCY_CASTLE) && libraries::is_bouncy_support(&name) {
                return Named::Other;
            }
            if libraries::is_accounted(&name) || family.is_some() {
                return Named::Library;
            }
            let mut groups = CRYPTOGRAPHY.iter();
            match groups.any(|group| name.starts_with(group)) || library(&name).is_some() {
                true => Named::Cryptography,
                false => Named::Other,
            }
        };
        let mut value = value;
        for _ in 0..MAX_CONSTANTS {
            self.budget.spend(8)?;
            let is_class = match self.known[file].kinds[value as usize] {
                Kind::Of(class, 0) => program.name(class) == "java/lang/Class",
                _ => false,
            };
            let other = is_class.then_some(Named::Anything);
            match unit.node(value) {
                Node::Class(on) => {
                    return Some(match self.known[file].kinds[on as usize] {
                        Kind::Class(class) => named(program.name(class)),
                        _ => Named::Anything,
                    })
                }
                // `Cipher::class.java`
                Node::Field(on, name) => match (program.name(name), unit.node(on)) {
                    ("java" | "javaObjectType", Node::Class(_)) => value = on,
                    ("javaClass", _) => return Some(Named::Anything),
                    _ => return other,
                },
                Node::Name(name) if program.name(name) == "javaClass" => {
                    return Some(Named::Anything);
                }
                Node::Local(variable) => {
                    match unit.variables[variable as usize].values.as_slice() {
                        [one] => value = *one,
                        _ => return other,
                    }
                }
                Node::Call(call) => {
                    let about = &unit.calls[call as usize];
                    match program.name(about.name) {
                        "getClass" => return Some(Named::Anything),
                        "forName" | "loadClass" | "findClass" => {}
                        _ => return other,
                    }
                    let name = unit.list(about.arguments).first()?;
                    let all = self.constant(program, (file, *name), MAX_CONSTANTS);
                    if let Some(Constant::Text(name)) = all {
                        return Some(named(&name));
                    }
                    // One that is put together, with its first part written here.
                    let start = match unit.node(*name) {
                        Node::Join(all) => unit.list(all).first(),
                        _ => None,
                    };
                    let start = start.and_then(|start| self.constant(program, (file, *start), 4));
                    return Some(match start {
                        Some(Constant::Text(start)) if named(&start) == Named::Cryptography => {
                            Named::Cryptography
                        }
                        _ => Named::Anything,
                    });
                }
                _ => return other,
            }
        }
        None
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
            let on = later
                .on
                .or(later.receiver)
                .is_some_and(|on| self.can_be(unit, on, call));
            let Some(first) = unit.list(later.arguments).first().filter(|_| on) else {
                continue;
            };
            out.extend(self.sizes(program, file, *first));
            if let Some(builder) = self.key_builder(program, file, *first) {
                out.extend(self.key_of(program, file, builder).sizes);
            }
        }
        out
    }

    /// The call that made the builder that a value comes from, where that is one
    /// for keys in Android's store.
    fn key_builder(&self, program: &Program, file: usize, value: Id) -> Option<u32> {
        let unit = self.unit(file);
        let mut value = value;
        // Real ones are ten calls long.
        for _ in 0..MAX_LINE {
            self.budget.spend(2)?;
            match unit.node(value) {
                Node::Local(variable) => {
                    let values = &unit.variables[variable as usize].values;
                    value = *values.first()?;
                }
                Node::Call(call) => {
                    let about = &unit.calls[call as usize];
                    if about.made.is_none() {
                        value = about.on.or(about.receiver)?;
                        continue;
                    }
                    let Kind::Of(path, 0) = self.known[file].kinds[value as usize] else {
                        return None;
                    };
                    return is_key_builder(program.name(path)).then_some(call);
                }
                _ => return None,
            }
        }
        None
    }

    /// The same for a call on such a builder.
    fn key(&self, program: &Program, file: usize, call: u32) -> Key {
        let about = &self.unit(file).calls[call as usize];
        let on = about.on.or(about.receiver);
        let builder = on.and_then(|on| self.key_builder(program, file, on));
        builder.map_or_else(Key::default, |builder| self.key_of(program, file, builder))
    }

    /// What the method that makes a key says of it.
    fn key_of(&self, program: &Program, file: usize, builder: u32) -> Key {
        let unit = self.unit(file);
        let method = unit.calls[builder as usize].method;
        let mut key = Key::default();
        let calls = &unit.calls[builder as usize..];
        for call in calls.iter().take_while(|call| call.method == method) {
            if self.budget.spend(4).is_none() {
                break;
            }
            let on = call.on.or(call.receiver);
            let is_own = |value: Option<Id>| {
                value.and_then(|value| self.key_builder(program, file, value)) == Some(builder)
            };
            let first = unit.list(call.arguments).first().copied();
            match program.name(call.name) {
                // Only pairs of keys sign, and only these have a specification.
                "setSignaturePaddings" if is_own(on) => key.is_pair = true,
                "setAlgorithmParameterSpec" if is_own(on) => {
                    key.is_pair = true;
                    let sizes = first.map(|first| self.sizes(program, file, first));
                    key.sizes.extend(sizes.into_iter().flatten());
                }
                "setKeySize" if is_own(on) => {
                    let sizes = first.map(|first| self.sizes(program, file, first));
                    key.sizes.extend(sizes.into_iter().flatten());
                }
                "init" | "initialize" if is_own(first) => {
                    let made = on.and_then(|on| self.made_by(file, on));
                    let Some(made) = made else {
                        key.kinds.insert(None);
                        continue;
                    };
                    let about = &unit.calls[made as usize];
                    let class = match about.on.map(|on| self.known[file].kinds[on as usize]) {
                        Some(Kind::Class(class)) => program.name(class),
                        _ => "",
                    };
                    let own = (class, program.name(about.name));
                    if own == ("java/security/KeyPairGenerator", "getInstance") {
                        key.kinds.insert(Some(KeyKind::Pair));
                        continue;
                    }
                    if own != ("javax/crypto/KeyGenerator", "getInstance") {
                        key.kinds.insert(None);
                        continue;
                    }
                    let name = unit.list(about.arguments).first();
                    let name =
                        name.and_then(|name| self.constant(program, (file, *name), MAX_CONSTANTS));
                    key.kinds.insert(match name {
                        Some(Constant::Text(name)) if name.eq_ignore_ascii_case("AES") => {
                            Some(KeyKind::Aes)
                        }
                        Some(Constant::Text(name)) if name.eq_ignore_ascii_case("DESede") => {
                            Some(KeyKind::Triple)
                        }
                        _ => None,
                    });
                }
                _ => {}
            }
        }
        key
    }

    fn password_value(&self, file: usize, mut value: Id) -> Option<Id> {
        for _ in 0..MAX_CONSTANTS {
            self.budget.spend(1)?;
            let only = self.only(file, value);
            if only == value {
                return Some(value);
            }
            value = only;
        }
        None
    }

    fn password_prf_can_change(&mut self, program: &mut Program, file: usize, call: u32) -> bool {
        if !self.password_setters.contains_key(&file) {
            let setters = (|| {
                if self
                    .handled(program, file)
                    .into_iter()
                    .any(|(_, class, name)| {
                        self.password_setter_owner(program, class, name).is_some()
                            && self.methods(class, name).is_empty()
                    })
                {
                    return None;
                }
                let unit = self.unit(file);
                let mut setters = PasswordSetters::default();
                for (number, setter) in (0..).zip(&unit.calls) {
                    self.budget.spend(1)?;
                    if program.name(setter.name) != "setAlgorithm"
                        || !matches!(self.target(program, &self.known[file], file, number),
                            Target::Outside(owner)
                                if password::encoder(program.name(owner)) == Some(password::Encoder::Pbkdf2))
                    {
                        continue;
                    }
                    let receiver = match setter.on.or(setter.receiver) {
                        Some(receiver) => unit.node(self.password_value(file, receiver)?),
                        None => Node::This,
                    };
                    match receiver {
                        Node::Call(made) => {
                            let creation = &unit.calls[made as usize];
                            if creation.made.is_none() {
                                let Target::Outside(owner) =
                                    self.target(program, &self.known[file], file, made)
                                else {
                                    return None;
                                };
                                let name = self.own_name(program, file, made, owner);
                                if password::encoder(program.name(owner))
                                    != Some(password::Encoder::Pbkdf2)
                                    || password::pbkdf2_preset(program.name(name)).is_none()
                                {
                                    return None;
                                }
                            }
                            setters.calls.insert(made);
                        }
                        Node::This => {
                            let class = unit.methods[setter.method as usize].class;
                            let class = unit.classes[class as usize].path;
                            setters.instances.extend(self.line(class).iter().copied());
                        }
                        _ => return None,
                    }
                }
                Some(setters)
            })();
            self.password_setters.insert(file, setters);
        }
        self.password_setters[&file].as_ref().is_none_or(|setters| {
            let unit = self.unit(file);
            let about = &unit.calls[call as usize];
            let class = unit.methods[about.method as usize].class;
            setters.calls.contains(&call)
                || matches!(program.name(about.name), "<super>" | "<this>")
                    && setters
                        .instances
                        .contains(&unit.classes[class as usize].path)
        })
    }

    fn password_setter_owner(&self, program: &Program, class: Name, name: Name) -> Option<Name> {
        if program.name(name) != "setAlgorithm" {
            return None;
        }
        self.line(class).iter().copied().find(|parent| {
            !self.all.classes.contains_key(parent)
                && password::encoder(program.name(*parent)) == Some(password::Encoder::Pbkdf2)
        })
    }

    fn password_argument(&self, program: &mut Program, file: usize, id: Id) -> password::Argument {
        let unit = self.unit(file);
        let id = self.password_value(file, id).unwrap_or(id);
        let mut value = match self.known[file].kinds[id as usize] {
            Kind::Of(kind, 0) => password::Argument::typed(program.name(kind), ""),
            _ => password::Argument::default(),
        };
        value.random |= unit.node(id) == Node::Nothing;
        if let Some(Constant::Number(number)) = self.constant(program, (file, id), MAX_CONSTANTS) {
            value.integer = true;
            value.number = Some(number);
        } else if let Some((class, name)) = match unit.node(id) {
            Node::Field(on, name) => match self.known[file].kinds[on as usize] {
                Kind::Class(class) => Some((class, name)),
                _ => None,
            },
            Node::Name(name) => self
                .imported(program, file, name)
                .into_iter()
                .find(|(class, _)| password::argument_type(program.name(*class)))
                .map(|(class, _)| (class, name)),
            _ => None,
        } {
            if !self.all.classes.contains_key(&class) {
                value = password::Argument::typed(program.name(class), program.name(name));
            }
        }
        let written = match unit.node(id) {
            Node::Local(local) => Some(unit.variables[local as usize].kind.name),
            _ => self.known[file].fields[id as usize].map(|field| self.all.field(field).kind.name),
        };
        value.integer |= written
            .is_some_and(|written| matches!(program.name(written), "int" | "Int" | "kotlin.Int"));
        value
    }

    fn password_field(&mut self, field: At) -> Option<(usize, Id)> {
        if self.password_fields.is_none() {
            let mut values = BTreeMap::new();
            for (file, known) in self.known.iter().enumerate() {
                let sets = &self.unit(file).sets;
                self.budget.spend(1 + sets.len())?;
                for set in sets {
                    let Some(field) = known.fields[set.to as usize] else {
                        continue;
                    };
                    values
                        .entry(field)
                        .and_modify(|value| *value = None)
                        .or_insert(Some((file, set.value)));
                }
            }
            self.password_fields = Some(values);
        }
        let writes = self.password_fields.as_ref()?.get(&field);
        match (self.all.field(field).value, writes) {
            (Some(value), None) => Some((field.0, value)),
            (None, Some(write)) => *write,
            _ => None,
        }
    }

    fn password_factory(
        &mut self,
        program: &mut Program,
        file: usize,
        value: Id,
        depth: usize,
    ) -> Option<super::Algorithm> {
        let depth = depth.checked_sub(1)?;
        let value = self.password_value(file, value)?;
        if let Some(field) = self.known[file].fields[value as usize] {
            if !self.all.field(field).is_constant {
                return None;
            }
            let (file, value) = self.password_field(field)?;
            return self.password_factory(program, file, value, depth);
        }
        let unit = self.unit(file);
        let Node::Call(factory) = unit.node(value) else {
            return None;
        };
        let made = &unit.calls[factory as usize];
        if program.name(made.name) != "getInstance"
            || !matches!(self.target(program, &self.known[file], file, factory),
                Target::Outside(owner) if program.name(owner) == SECRET_FACTORY)
        {
            return None;
        }
        let name = self.password_value(file, *unit.list(made.arguments).first()?)?;
        if let Some(Constant::Text(name)) = self.constant(program, (file, name), MAX_CONSTANTS) {
            return password_derivation(&name);
        }
        if let Node::Call(call) = unit.node(name) {
            let getter = &unit.calls[call as usize];
            if program.name(getter.name) == "getAlgorithm"
                && matches!(self.target(program, &self.known[file], file, call),
                    Target::Outside(owner) if program.name(owner) == SECRET_FACTORY)
            {
                return self.password_factory(program, file, getter.on?, depth);
            }
        }
        None
    }

    fn password_rounds(&self, program: &mut Program, file: usize, spec: Id) -> Option<Option<i32>> {
        let unit = self.unit(file);
        let spec = self.password_value(file, spec)?;
        let Node::Call(spec) = unit.node(spec) else {
            if matches!(self.known[file].kinds[spec as usize], Kind::Of(kind, 0) if pbe_spec(program.name(kind)))
            {
                return Some(None);
            }
            return None;
        };
        if !matches!(self.target(program, &self.known[file], file, spec),
            Target::Outside(owner) if pbe_spec(program.name(owner)))
        {
            return None;
        }
        let args = unit.list(unit.calls[spec as usize].arguments);
        Some(
            args.get(2)
                .and_then(|id| self.password_argument(program, file, *id).number),
        )
    }

    /// The call that a value comes from.
    fn made_by(&self, file: usize, value: Id) -> Option<u32> {
        let unit = self.unit(file);
        match unit.node(value) {
            Node::Call(call) => Some(call),
            Node::Local(variable) => {
                let first = unit.variables[variable as usize].values.first()?;
                match unit.node(*first) {
                    Node::Call(call) => Some(call),
                    _ => None,
                }
            }
            _ => None,
        }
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
        let classes: BTreeSet<Name> = classes.collect();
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
        for (name, kind) in &self.anything {
            let count = program.name(*kind).trim_matches(['(', ')']).parse();
            let count: usize = count.unwrap_or_default();
            let methods = self.all.by_name.get(name).map_or(&[][..], Vec::as_slice);
            let is_one = self.is_one(methods);
            for method in methods {
                if program.is_full() {
                    return;
                }
                let about = self.all.method(*method);
                let signature = &self.signatures[method.0][method.1 as usize];
                // What it is called on isn't told among what it is given.
                let skipped = usize::from(about.is_extension);
                if !about.fits(count + skipped) {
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
                        (index + skipped).min(last)
                    } else {
                        index + skipped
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
