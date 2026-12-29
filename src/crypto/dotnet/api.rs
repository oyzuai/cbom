//! What .NET and Bouncy Castle offer for cryptography: the types, their
//! members, and what these take and give back. An assembly says all of that at
//! each call. In source only the compiler knows.

use super::libraries;
use std::{
    collections::{HashMap, HashSet},
    sync::LazyLock,
};

/// Made by `tests/corpus/src/dotnet/api`.
const TABLE: &str = include_str!("api.txt");

// The password-specific members of external framework APIs used in source.
const PASSWORDS: &str = "\
BCrypt.Net.BCrypt
 HashPassword(string)string
 HashPassword(string,int)string
 HashPassword(string,string)string
 EnhancedHashPassword(string)string
 EnhancedHashPassword(string,int)string
 EnhancedHashPassword(string,int,BCrypt.Net.HashType)string
 EnhancedHashPassword(string,BCrypt.Net.HashType,int)string
 HashString(string)string
 HashString(string,int)string
 ValidateAndReplacePassword(?,?,?)string
 EnhancedVerify(string,string)bool
 Verify(string,string)bool
BCrypt.Net.HashType
 None=-1
 SHA256=0
 SHA384=1
 SHA512=2
BCryptNet.BCrypt
 HashPassword(string)string
 HashPassword(string,int)string
 HashPassword(string,string)string
 EnhancedHashPassword(string)string
 EnhancedHashPassword(string,int)string
 HashString(string)string
 HashString(string,int)string
 ValidateAndReplacePassword(?,?,?)string
 EnhancedVerify(string,string)bool
 Verify(string,string)bool
System.Type
 GetType()System.Type
 GetType(string)System.Type
 GetType(string,bool)System.Type
 GetType(string,bool,bool)System.Type
 GetType(string,?,?)System.Type
 GetType(string,?,?,bool)System.Type
 GetType(string,?,?,bool,bool)System.Type
 get_Assembly()System.Reflection.Assembly
System.Reflection.Assembly
 GetAssembly(System.Type)System.Reflection.Assembly
 GetType()System.Type
 GetType(string)System.Type
 GetType(string,bool)System.Type
 GetType(string,bool,bool)System.Type
 GetExecutingAssembly()System.Reflection.Assembly
 GetCallingAssembly()System.Reflection.Assembly
 GetEntryAssembly()System.Reflection.Assembly
 Load(string)System.Reflection.Assembly
 Load(?)System.Reflection.Assembly
 LoadFrom(string)System.Reflection.Assembly
 LoadFile(string)System.Reflection.Assembly
Microsoft.AspNetCore.Builder.WebApplication
 CreateBuilder()Microsoft.AspNetCore.Builder.WebApplicationBuilder
 CreateBuilder(string[])Microsoft.AspNetCore.Builder.WebApplicationBuilder
Microsoft.AspNetCore.Builder.WebApplicationBuilder
 get_Services()Microsoft.Extensions.DependencyInjection.IServiceCollection
Microsoft.Extensions.DependencyInjection.IServiceCollection
Microsoft.AspNetCore.Identity.PasswordHasherOptions
 .ctor()
 get_IterationCount()int
 set_IterationCount(int)
Microsoft.AspNetCore.Identity.PasswordHasher`1
 .ctor()
 .ctor(?)
 HashPassword(?,string)string
 VerifyHashedPassword(?,string,string)?";

pub(super) struct Type {
    /// With the namespace, and the type around it.
    pub path: Box<str>,
    /// The namespace as assemblies have it, so nothing for a type in another.
    pub space: &'static str,
    pub name: &'static str,
    pub base: Option<usize>,
    pub members: HashMap<&'static str, Vec<Overload>>,
    pub constants: HashMap<&'static str, Constant>,
    pub library: bool,
}

pub(super) struct Overload {
    /// Names of types, or `?` for one that is of no interest.
    pub takes: Vec<&'static str>,
    pub gives: &'static str,
    /// It can be called on what it takes first.
    pub extends: bool,
    /// See [`super::Member::takes_value_type`].
    pub has_value: bool,
}

#[derive(Clone, Copy)]
pub(super) enum Constant {
    Number(i64),
    Text(&'static str),
}

pub(super) struct Api {
    pub types: Vec<Type>,
    pub by_path: HashMap<Box<str>, usize>,
    /// Members that are called on what they take first, with the type they are in.
    pub extensions: HashMap<&'static str, usize>,
    telling: HashSet<&'static str>,
}

/// Methods whose names say that something is signed, or a key made of others.
pub(super) const TELLING: &[&str] = &[
    "ComputeHash",
    "CreateDecryptor",
    "CreateEncryptor",
    "DecryptCbc",
    "DecryptEcb",
    "DeriveKeyFromHash",
    "DeriveKeyFromHmac",
    "DeriveKeyMaterial",
    "EncryptCbc",
    "EncryptEcb",
    "GetECDsaPrivateKey",
    "GetECDsaPublicKey",
    "GetRSAPrivateKey",
    "GetRSAPublicKey",
    "HashData",
    "SignData",
    "SignHash",
    "TrySignData",
    "TrySignHash",
    "VerifyData",
    "VerifyHash",
];

/// The whole name of a type, of which the table has the start short.
pub(super) fn whole(name: &str) -> Box<str> {
    match name.strip_prefix('~') {
        Some(rest) => format!("System.Security.Cryptography.{rest}").into(),
        None => name.into(),
    }
}

pub(super) static API: LazyLock<Api> = LazyLock::new(|| {
    let mut api = Api {
        types: Vec::new(),
        by_path: HashMap::new(),
        extensions: HashMap::new(),
        telling: TELLING.iter().copied().collect(),
    };
    let mut bases = Vec::new();
    for line in TABLE
        .lines()
        .chain(PASSWORDS.lines())
        .filter(|line| !line.starts_with('#'))
    {
        let Some(member) = line.strip_prefix(' ') else {
            let (path, base) = line.split_once(' ').unwrap_or((line, ""));
            let (_, name) = path.rsplit_once(['.', '~']).unwrap_or(("", path));
            bases.push(base);
            api.by_path.insert(whole(path), api.types.len());
            // Source says `PasswordHasher<User>` for "PasswordHasher`1".
            let written = name.split('`').next().unwrap_or(name);
            if !matches!(path, "System.Type" | "System.Reflection.Assembly") {
                api.telling.insert(written);
            }
            api.types.push(Type {
                path: whole(path),
                space: space(path, &api.by_path),
                name,
                base: None,
                members: HashMap::new(),
                constants: HashMap::new(),
                library: false,
            });
            continue;
        };
        let at = api.types.len() - 1;
        let about = api.types.last_mut().expect("a type comes first");
        // A constant can have a bracket in it, and a method no such sign.
        let Some((name, rest)) = member
            .split_once('(')
            .filter(|(name, _)| !name.contains('='))
        else {
            let (name, value) = member.split_once('=').expect("it is one or the other");
            let value = match value.strip_prefix('"') {
                Some(text) => Constant::Text(text),
                None => Constant::Number(value.parse().expect("a number")),
            };
            about.constants.insert(name, value);
            continue;
        };
        let (takes, gives) = rest.rsplit_once(')').expect("it has two");
        let extends = takes.starts_with("this ");
        let takes = takes.trim_start_matches("this ").split(',');
        about.members.entry(name).or_default().push(Overload {
            takes: takes.filter(|kind| !kind.is_empty()).collect(),
            gives: gives.trim_end_matches('*'),
            extends,
            has_value: gives.ends_with('*'),
        });
        if extends {
            api.extensions.insert(name, at);
        }
    }
    for (at, base) in bases.into_iter().enumerate() {
        api.types[at].base = api.by_path.get(&whole(base)).copied();
    }
    for owner in libraries::owners() {
        api.telling.insert(owner.name);
        let at = if let Some(&at) = api.by_path.get(owner.path) {
            at
        } else {
            let at = api.types.len();
            api.by_path.insert(owner.path.into(), at);
            api.types.push(Type {
                path: owner.path.into(),
                space: owner.space,
                name: owner.name,
                base: None,
                members: HashMap::new(),
                constants: HashMap::new(),
                library: true,
            });
            at
        };
        let of = &mut api.types[at];
        for (rules, getter) in [(owner.class.methods, false), (owner.class.constants, true)] {
            for rule in rules {
                let gives = rule.returns.map_or("", libraries::text);
                for symbol in rule.symbols {
                    let name = libraries::text(symbol);
                    let name = if getter {
                        Box::leak(format!("get_{name}").into_boxed_str())
                    } else {
                        name
                    };
                    of.members.entry(name).or_insert_with(|| {
                        vec![Overload {
                            takes: Vec::new(),
                            gives,
                            extends: false,
                            has_value: false,
                        }]
                    });
                }
            }
        }
    }
    // The receiver can be named by a global alias in another file.
    api.telling.extend(libraries::call_names());
    api
});

/// A type in another one says no namespace. Those around come first.
fn space(path: &'static str, before: &HashMap<Box<str>, usize>) -> &'static str {
    const SHORT: &str = "System.Security.Cryptography";
    match path.rsplit_once('.') {
        Some((outer, _)) if before.contains_key(&whole(outer)) => "",
        // `~X509Certificates.PublicKey`
        Some((outer, _)) => match outer.strip_prefix('~') {
            Some("X509Certificates") => "System.Security.Cryptography.X509Certificates",
            Some("Xml") => "System.Security.Cryptography.Xml",
            Some("Pkcs") => "System.Security.Cryptography.Pkcs",
            Some(_) => "",
            None => outer,
        },
        None => SHORT,
    }
}

/// Whether .NET has something for cryptography by this name.
pub(super) fn is_telling(name: &str) -> bool {
    API.telling.contains(name)
        || libraries::is_telling(name)
        || super::checks::is_telling(name)
        || super::addresses::is_telling(name)
        // They start programs, such as `openssl`.
        || matches!(name, "Process" | "ProcessStartInfo")
}

impl Api {
    /// The type itself and those that it is made from.
    pub fn line(&self, at: usize) -> impl Iterator<Item = usize> + '_ {
        std::iter::successors(Some(at), |at| self.types[*at].base)
    }
}
