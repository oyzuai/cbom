//! The settings of the classic .NET Framework: `web.config`, `app.config` and
//! `machine.config`. Most of what they say goes to the table for all settings.
//! What is here has a meaning of its own, as Microsoft's documentation gives it.

use super::{
    super::{
        algorithms::{named, size, Algorithm},
        dotnet, material, Evidence, Occurrence,
    },
    iis,
    meaning::{
        alone, is_crypto, is_open, low, names_any, switch, Reader, Setting, BROKEN, CHOSEN,
        ENCRYPTS, KEYED, LEFT, OPEN, OPEN_NAMED, TOO_MUCH, UNKNOWN,
    },
    names::{self, Algorithms},
    tree::cut,
    xml::{Attribute, Event, Xml},
};

const OLDER: &str =
    "keeps the way that ASP.NET protected cookies before version 4.5, which is not one algorithm";

/// Groups that only say where code is, or what an address is read by.
const OTHERS: &[&str] = &[
    "assemblies",
    "assemblybinding",
    "configsections",
    "nameentry",
    "namespaces",
    "oidentry",
    "protocolmapping",
    "remove",
    "supportedruntime",
    "systemcodedom",
];
/// The same for single settings.
const NAMES_OF_CODE: &[&str] = &[
    "assembly",
    "class",
    "configprotectionprovider",
    "defaultprovider",
    "findvalue",
    "input",
    "invariantname",
    "namespace",
    "pattern",
    "publickeytoken",
    // The key of a provider, which is encrypted itself.
    "sessionkey",
    "type",
    "x509findtype",
];

/// The longest name of what a tool fills in.
const MAX_NAME: usize = 100;

struct Level {
    name: String,
    /// What it is called, for those that have their value in an element.
    key: Option<String>,
    tls: bool,
    named: bool,
    /// Nothing in it is read.
    skipped: bool,
    /// The way a binding is protected, until it is known with what.
    waits: Option<(&'static str, u32, &'static str)>,
    /// How passwords are hashed is written here.
    hashes: bool,
    /// It is within the settings of a server for files.
    is_ftp: bool,
}

/// What of ASP.NET is told in two places.
#[derive(Default)]
struct Older {
    /// Where the version of ASP.NET is before 4.5.
    runtime: Option<u32>,
    /// Whether the keys are used in the older way, and where it says so.
    keys: Option<(bool, u32)>,
}

pub(super) fn is_config(name: &str, bytes: &[u8]) -> bool {
    let bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(bytes);
    let is_named = [
        ".config",
        ".config.transform",
        ".config.deploy",
        ".config.install.xdt",
        ".config.uninstall.xdt",
    ]
    .iter()
    .any(|end| name.ends_with(end));
    is_named && bytes.trim_ascii_start().starts_with(b"<")
}

pub(super) fn read(reader: &mut Reader, text: &str) {
    let mut levels: Vec<Level> = Vec::new();
    let mut older = Older::default();
    let mut xml = Xml::new(text);
    while let Some(event) = xml.next() {
        match event {
            Err(()) => {
                reader.missed("", xml.line(), BROKEN);
                break;
            }
            Ok(Event::Open {
                name,
                attributes,
                line,
            }) => {
                let level = open(reader, &mut levels, &mut older, name, &attributes, line);
                levels.push(level);
            }
            Ok(Event::Text(text, line)) => {
                let Some(level) = levels.last().filter(|level| !level.skipped) else {
                    continue;
                };
                // `<setting name="Mode"><value>CBC</value></setting>`
                let above = levels.iter().rev().nth(1);
                let key = above.and_then(|above| above.key.as_deref());
                let name = key.filter(|_| level.name == "value").unwrap_or(&level.name);
                // It is encrypted itself, or what a hash gave.
                if matches!(&*level.name, "ciphervalue" | "digestvalue" | "keyname") {
                    continue;
                }
                value(reader, name, &text, line, level.tls, level.named);
            }
            Ok(Event::Close) => {
                let waits = levels.pop().and_then(|level| level.waits);
                if let Some((name, line, reason)) = waits {
                    reader.missed(name, line, reason);
                }
            }
        }
    }
    match (older.keys, older.runtime) {
        (Some((true, line)), _) => reader.missed("compatibilityMode", line, OLDER),
        (None, Some(line)) => reader.missed("targetFramework", line, OLDER),
        _ => {}
    }
}

/// A name without what is before its colon.
fn local(name: &str) -> &str {
    name.rsplit(':').next().unwrap_or(name)
}

fn open(
    reader: &mut Reader,
    levels: &mut [Level],
    older: &mut Older,
    name: &str,
    attributes: &[Attribute],
    line: u32,
) -> Level {
    // Each text in it uses them again.
    let name = low(&cut(local(name)));
    let get = |wanted: &str| {
        let own = |of: &&Attribute| of.name.eq_ignore_ascii_case(wanted);
        attributes.iter().find(own)
    };
    let above = levels.last();
    // What a transformation takes out of another file.
    let is_gone = get("xdt:Transform").is_some_and(|of| {
        let action = of.value.trim();
        action.starts_with("Remove") && !action.starts_with("RemoveAttributes")
    });
    let mut level = Level {
        tls: above.is_some_and(|above| above.tls) || super::meaning::is_tls(&name),
        named: above.is_some_and(|above| above.named) || is_crypto(&name),
        skipped: above.is_some_and(|above| above.skipped) || is_gone || OTHERS.contains(&&*name),
        key: None,
        waits: None,
        hashes: above.is_some_and(|above| above.hashes),
        is_ftp: above.is_some_and(|above| above.is_ftp) || name == "ftpserver",
        name,
    };
    if level.skipped {
        return level;
    }
    let work = attributes.len().saturating_add(levels.len().min(8));
    if reader.file.budget.spend(work.saturating_mul(16)).is_none() {
        reader.missed("", line, TOO_MUCH);
        level.skipped = true;
        return level;
    }
    if let Some(of) = get("type") {
        provider(reader, &get, of);
    }
    // The rest of it is in another file.
    let file = get("file").filter(|_| level.name == "appsettings");
    for of in get("configSource").into_iter().chain(file) {
        if !of.value.trim().is_empty() {
            reader.includes(&of.value.replace('\\', "/"), of.line);
        }
    }
    let key = get("key").or_else(|| get("name"));
    level.key = key.map(|key| cut(&key.value).into_owned());
    let within = match above {
        Some(above) if above.name == "onetoonemappings" => iis::Within::Mappings,
        _ if level.is_ftp => iis::Within::Ftp,
        _ => iis::Within::Other,
    };
    if iis::element(reader, &level.name, &get, within, line) {
        return level;
    }
    // Those that were read here, and mean nothing by their names alone.
    let mut told: &[&str] = &[];
    match &*level.name {
        "machinekey" => {
            machine_key(reader, &get, older, line);
            return level;
        }
        "httpruntime" => {
            let version = get("targetFramework").filter(|of| is_before_4_5(&of.value));
            older.runtime = version.map(|of| of.line);
            told = &["targetframework"];
        }
        "membership" => {
            if let Some(of) = get("hashAlgorithmType").filter(|of| !of.value.is_empty()) {
                level.hashes = true;
                chosen(
                    reader,
                    "hashAlgorithmType",
                    of,
                    names::algorithms(&of.value),
                );
            }
            told = &["hashalgorithmtype"];
        }
        "cryptoclass" => {
            for of in attributes {
                chosen(reader, "cryptoClass", of, class(&of.value));
            }
            return level;
        }
        "httpstransport" | "sslstreamsecurity" => {
            reader.tls(
                if level.name == "httpstransport" {
                    "httpsTransport"
                } else {
                    "sslStreamSecurity"
                },
                line,
            );
        }
        "windowsstreamsecurity" => {
            if get("protectionLevel").is_none_or(|of| of.value == "EncryptAndSign") {
                reader.missed("windowsStreamSecurity", line, ENCRYPTS);
            }
        }
        "security" => {
            level.waits = security(reader, levels, &get);
            told = &["mode"];
        }
        "transport" => {
            let kind = get("clientCredentialType").map(|of| &*of.value);
            if let Some(waits) = levels.last_mut().map(|above| &mut above.waits) {
                if waits.is_some_and(|(.., reason)| reason == ENCRYPTS)
                    && matches!(kind, Some("Certificate" | "None"))
                {
                    let (_, line, _) = waits.take().expect("it was looked at");
                    reader.tls("mode", line);
                }
            }
        }
        "message" if get("algorithmSuite").is_some() => {
            if let Some(above) = levels.last_mut() {
                above.waits = above.waits.filter(|(.., reason)| *reason != KEYED);
            }
        }
        "appcontextswitchoverrides" => {
            if let Some(of) = get("value") {
                switches(reader, of);
            }
            return level;
        }
        _ => {}
    }
    for of in attributes {
        let own = low(local(of.name));
        let is_format = of.name.starts_with("xmlns") || of.name.starts_with("xdt:");
        if is_format || told.contains(&&*own) {
            continue;
        }
        match &*own {
            "passwordformat" => password(reader, of, level.hashes),
            "algorithmsuite" | "defaultalgorithmsuite" => {
                chosen(reader, "algorithmSuite", of, suite(&of.value));
            }
            // How a binding for `https` finds its certificate, which it says itself.
            "sslflags" => {}
            "configprotectionprovider" if of.value == "DataProtectionConfigurationProvider" => {
                reader.set(
                    &named("DPAPI").map_or(Vec::new(), |of| vec![of]),
                    "configProtectionProvider",
                    of.line,
                );
            }
            // With what cipher is written where the encrypted text is.
            "configprotectionprovider" if of.value == "RsaProtectedConfigurationProvider" => {
                let rsa: Vec<_> = named("RSA").into_iter().collect();
                reader.set(&rsa, "configProtectionProvider", of.line);
            }
            _ if NAMES_OF_CODE.contains(&&*own) => {}
            "value" => {
                let name = level.key.as_deref().unwrap_or(&level.name);
                value(reader, name, &of.value, of.line, level.tls, level.named);
            }
            // It is shown with its value, and says nothing alone.
            "key" | "name" => {}
            _ => value(
                reader,
                local(of.name),
                &of.value,
                of.line,
                level.tls,
                level.named,
            ),
        }
    }
    level
}

/// What protects sections of the settings, by its class. The defaults are those
/// in Microsoft's source: 3DES, unless `useFIPS` asks for AES, with a key that
/// RSA encrypts.
fn provider<'a>(
    reader: &mut Reader,
    get: &dyn Fn(&str) -> Option<&'a Attribute<'a>>,
    of: &Attribute,
) {
    let class = of.value.split(',').next().unwrap_or_default().trim();
    match class.rsplit('.').next().unwrap_or(class) {
        "RsaProtectedConfigurationProvider" => {
            for (option, off, on) in [
                ("useOAEP", "RSAES-PKCS1", "RSAES-OAEP"),
                ("useFIPS", "3DES", "AES"),
            ] {
                let given = get(option);
                let line = given.map_or(of.line, |given| given.line);
                let value = given.map_or("false", |given| given.value.trim());
                let algorithm = match &*low(value) {
                    "false" => named(off),
                    "true" => named(on),
                    _ if is_open(&variables(value)) => {
                        reader.missed(option, line, CHOSEN);
                        continue;
                    }
                    _ => {
                        reader.missed(option, line, UNKNOWN);
                        continue;
                    }
                };
                let algorithm: Vec<_> = algorithm.into_iter().collect();
                reader.set(&algorithm, "RsaProtectedConfigurationProvider", line);
            }
        }
        // Its own key is written beside it, encrypted with RSA.
        "AesProtectedConfigurationProvider" => {
            let is_oaep = get("useOAEP").and_then(|of| switch(of.value.trim()));
            let sent = match is_oaep {
                Some(true) => "RSAES-OAEP",
                _ => "RSAES-PKCS1",
            };
            let both: Vec<_> = [named("AES"), named(sent)].into_iter().flatten().collect();
            reader.set(&both, "AesProtectedConfigurationProvider", of.line);
        }
        "CngProtectedConfigurationProvider" => {
            reader.missed("CngProtectedConfigurationProvider", of.line, KEYED);
        }
        "DpapiProtectedConfigurationProvider" => {
            let dpapi: Vec<_> = named("DPAPI").into_iter().collect();
            reader.set(&dpapi, "DpapiProtectedConfigurationProvider", of.line);
        }
        _ => {}
    }
}

/// A setting for the table of all, unless its value has a form of its own.
fn value(reader: &mut Reader, name: &str, value: &str, line: u32, tls: bool, group: bool) {
    let value = value.trim();
    // Names are looked for in it more than once.
    if reader
        .file
        .budget
        .spend(value.len().saturating_mul(4))
        .is_none()
    {
        return reader.missed(name, line, TOO_MUCH);
    }
    if let Some(rest) = value.strip_prefix("[enc:") {
        return iis::encrypted(reader, name, rest, line);
    }
    let value = variables(value);
    if let Some(uri) = uri(&value) {
        match uri {
            Uri::Known(algorithms) => reader.set(&algorithms, name, line),
            Uri::Unknown if low(name).ends_with("algorithm") => reader.missed(name, line, UNKNOWN),
            Uri::Unknown | Uri::Nothing => {}
        }
        return;
    }
    if matches!(
        &*low(name),
        "sslprotocols" | "securityprotocol" | "securityprotocols"
    ) {
        return protocols(reader, name, &value, line);
    }
    if connection(reader, &value, line) {
        return;
    }
    reader.setting(&Setting {
        name,
        shown: name,
        value: &value,
        line,
        tls,
        named: group,
        kind: "",
        beside: &alone,
    });
}

/// What one setting chooses, or why that isn't known.
fn chosen(reader: &mut Reader, shown: &str, of: &Attribute, algorithms: Option<Algorithms>) {
    match algorithms {
        Some(algorithms) => reader.set(&algorithms, shown, of.line),
        None if is_open(&variables(&of.value)) => reader.missed(shown, of.line, CHOSEN),
        None => reader.missed(shown, of.line, UNKNOWN),
    }
}

/// The keys for cookies, view state and what else ASP.NET gives to a browser.
fn machine_key<'a>(
    reader: &mut Reader,
    get: &dyn Fn(&str) -> Option<&'a Attribute<'a>>,
    older: &mut Older,
    line: u32,
) {
    if let Some(of) = get("compatibilityMode") {
        older.keys = Some((of.value.starts_with("Framework20"), of.line));
    }
    let all = |names: &[&str]| names.iter().filter_map(|name| named(name)).collect();
    let validation: Option<Algorithms> = get("validation").and_then(|of| {
        Some(match of.value.to_ascii_uppercase().as_str() {
            "SHA1" => all(&["HMAC-SHA-1"]),
            // They encrypt too, and check with this.
            "AES" => all(&["AES", "HMAC-SHA-1"]),
            "3DES" => all(&["3DES", "HMAC-SHA-1"]),
            other => names::algorithms(other.strip_prefix("ALG:").unwrap_or(other))?,
        })
    });
    if let Some(of) = get("validation") {
        chosen(reader, "validation", of, validation.clone());
    } else {
        reader.missed("machineKey", line, KEYED);
    }
    let written = |name: &str| {
        let of = get(name)?;
        let value = variables(&of.value);
        let key = value.split(',').next().unwrap_or_default().trim();
        let is_key = !key.is_empty() && !is_open(key) && !key.eq_ignore_ascii_case("AutoGenerate");
        // Two digits for each byte.
        let is_hex = key.bytes().all(|byte| byte.is_ascii_hexdigit());
        is_key.then_some((of.line, is_hex.then_some(key.len().saturating_mul(4))))
    };
    let decryption_key = written("decryptionKey");
    let is_filled_in = get("decryptionKey").is_some_and(|of| is_open(&variables(&of.value)));
    let decryption: Option<Algorithms> = get("decryption").and_then(|of| {
        let name = of.value.to_ascii_uppercase();
        let bits = decryption_key.and_then(|(_, bits)| bits);
        let name = match name.strip_prefix("ALG:").unwrap_or(&name) {
            "AUTO" if is_filled_in => return None,
            // A key of this length can only be for DES.
            "AUTO" if bits == Some(64) => "DES",
            "AUTO" => "AES",
            name => name,
        };
        let mut algorithms = names::algorithms(name)?;
        if let [algorithm] = &mut algorithms[..] {
            let bits = bits.filter(|bits| matches!(bits, 128 | 192 | 256));
            if algorithm.name == "AES" && algorithm.parameter.is_none() {
                *algorithm = algorithm.with(bits.and_then(|bits| size(bits as i32)));
            }
        }
        Some(algorithms)
    });
    match get("decryption") {
        Some(of) if of.value.eq_ignore_ascii_case("Auto") && decryption.is_none() => {
            reader.missed("decryption", of.line, CHOSEN);
        }
        Some(of) => chosen(reader, "decryption", of, decryption.clone()),
        None => {}
    }
    // Only that they are there is told.
    for (name, key, algorithms) in [
        ("validationKey", written("validationKey"), validation),
        ("decryptionKey", decryption_key, decryption),
    ] {
        if let Some((line, _)) = key {
            let of = algorithms.and_then(|all| all.last().copied());
            let place = Occurrence {
                evidence: Evidence::Config,
                location: reader.file.path.to_owned(),
                line: Some(reader.at(line)),
                symbol: name.to_owned(),
                caller: reader.caller.clone(),
                source: None,
            };
            let of = of.map_or_else(|| "Unknown".to_owned(), Algorithm::full_name);
            material::key_at(reader.into, &of, "secret-key", false, place, 0);
        }
    }
}

fn is_before_4_5(version: &str) -> bool {
    let mut parts = version.trim().split('.').map(str::parse::<u32>);
    match (parts.next(), parts.next()) {
        (Some(Ok(major)), Some(Ok(minor))) => (major, minor) < (4, 5),
        (Some(Ok(major)), None) => major <= 4,
        _ => false,
    }
}

/// How passwords are kept: by an algorithm, or by what is set elsewhere.
fn password(reader: &mut Reader, of: &Attribute, hashes: bool) {
    match &*of.value.to_ascii_lowercase() {
        "" | "clear" => {}
        "hashed" if hashes => {}
        "hashed" | "encrypted" => reader.missed("passwordFormat", of.line, KEYED),
        value => chosen(reader, "passwordFormat", of, names::algorithms(value)),
    }
}

/// How a binding of WCF protects what it sends, and what is still to be told.
fn security<'a>(
    reader: &mut Reader,
    levels: &[Level],
    get: &dyn Fn(&str) -> Option<&'a Attribute<'a>>,
) -> Option<(&'static str, u32, &'static str)> {
    if let Some(of) = get("authenticationMode") {
        let is_told = get("defaultAlgorithmSuite").is_some();
        return (!is_told).then_some(("authenticationMode", of.line, KEYED));
    }
    let of = get("mode")?;
    // `<wsHttpBinding><binding><security>`
    let mut above = levels.iter().rev().take(2);
    let is_http = above.any(|level| level.name.contains("http") && level.name.ends_with("binding"));
    match &*of.value {
        "Transport" if !is_http => Some(("mode", of.line, ENCRYPTS)),
        "Transport" | "TransportWithMessageCredential" => {
            reader.tls("mode", of.line);
            None
        }
        "Message" => Some(("mode", of.line, KEYED)),
        value if is_open(&variables(value)) => Some(("mode", of.line, CHOSEN)),
        _ => None,
    }
}

/// `Basic256Sha256Rsa15`: a cipher, a digest and how the key is sent.
fn suite(name: &str) -> Option<Algorithms> {
    let name = if name == "Default" { "Basic256" } else { name };
    let (cipher, bits, rest) = match name.strip_prefix("TripleDes") {
        Some(rest) => ("3DES", None, rest),
        None => {
            let (bits, rest) = name.strip_prefix("Basic")?.split_at_checked(3)?;
            let bits = Some(bits).filter(|bits| matches!(*bits, "128" | "192" | "256"))?;
            ("AES", Some(size(bits.parse().ok()?)?), rest)
        }
    };
    let (digest, rest) = match rest.strip_prefix("Sha256") {
        Some(rest) => ("SHA-256", rest),
        None => ("SHA-1", rest),
    };
    let sent = match rest {
        "" => "RSAES-OAEP",
        "Rsa15" => "RSAES-PKCS1",
        _ => return None,
    };
    Some(vec![
        named(cipher)?.with(bits),
        named(digest)?,
        named(sent)?,
    ])
}

/// The names of `SslProtocols` and `SecurityProtocolType`, where `Tls` is the
/// first version and `None` leaves it to Windows.
pub(super) fn protocols(reader: &mut Reader, shown: &str, value: &str, line: u32) {
    for word in value
        .split([',', '|', ' ', ';'])
        .filter(|word| !word.is_empty())
    {
        let word = word.rsplit('.').next().unwrap_or(word);
        let versions: &[&'static str] = match &*word.to_ascii_lowercase() {
            "ssl2" => &["SSL 2.0"],
            "ssl3" => &["SSL 3.0"],
            "tls" => &["1.0"],
            "tls11" => &["1.1"],
            "tls12" => &["1.2"],
            "tls13" => &["1.3"],
            "default" => &["SSL 3.0", "1.0"],
            "none" | "systemdefault" => {
                reader.tls(shown, line);
                reader.missed(shown, line, LEFT);
                continue;
            }
            _ => {
                let reason = if is_open(word) { CHOSEN } else { UNKNOWN };
                reader.missed(shown, line, reason);
                continue;
            }
        };
        reader.tls(shown, line).versions.extend(versions);
    }
}

/// `Switch.System.Net.DontEnableSchUseStrongCrypto=true;…` goes back to what
/// older versions of .NET did. Off is what Windows chooses, as without them.
fn switches(reader: &mut Reader, of: &Attribute) {
    const KNOWN: &[&str] = &[
        "Switch.System.Net.DontEnableSchUseStrongCrypto",
        "Switch.System.Net.DontEnableSystemDefaultTlsVersions",
        "Switch.System.ServiceModel.DisableUsingServicePointManagerSecurityProtocols",
        "Switch.System.ServiceModel.DontEnableSystemDefaultTlsVersions",
    ];
    for part in of.value.split(';') {
        let (name, value) = part.split_once('=').unwrap_or((part, ""));
        let on = switch(value.trim());
        let known = KNOWN
            .iter()
            .find(|known| known.eq_ignore_ascii_case(name.trim()));
        match (known, on) {
            (_, Some(false)) => {}
            (Some(known), Some(true)) => reader.missed(known, of.line, LEFT),
            (Some(known), None) => reader.missed(known, of.line, CHOSEN),
            (None, _) if names_any(name) => {
                reader.missed("AppContextSwitchOverrides", of.line, UNKNOWN);
            }
            _ => {}
        }
    }
}

/// How a database or a queue is reached: `Server=a;Encrypt=True;Password=…`.
/// `false` when the text is something else. Only names from here are shown.
fn connection(reader: &mut Reader, text: &str, line: u32) -> bool {
    if !text.contains('=') || !text.contains([';', ',']) {
        return false;
    }
    let mut is_one = false;
    for part in text.split([';', ',']) {
        let Some((name, value)) = part.split_once('=') else {
            continue;
        };
        let value = value.trim().trim_matches(['"', '\'']).trim();
        let is_off = switch(value) == Some(false);
        match &*low(name) {
            "encrypt" | "usessl" | "ssl" | "useencryption" if !is_off => match value {
                _ if is_open(value) => reader.missed("Encrypt", line, CHOSEN),
                _ if switch(value) == Some(true) => drop(reader.tls("Encrypt", line)),
                _ if ["mandatory", "strict"].contains(&&*value.to_ascii_lowercase()) => {
                    reader.tls("Encrypt", line);
                }
                _ => {}
            },
            "sslmode" if !is_off => {
                let shown = "SslMode";
                match is_open(value) {
                    true => reader.missed(shown, line, CHOSEN),
                    false => reader.setting(&Setting {
                        name: shown,
                        shown,
                        value,
                        line,
                        tls: true,
                        named: false,
                        kind: "",
                        beside: &alone,
                    }),
                }
            }
            "tlsversion" | "sslprotocols" if !is_off => {
                protocols(reader, "TlsVersion", &value.replace(['.', 'v'], ""), line);
            }
            "defaultendpointsprotocol" if value.eq_ignore_ascii_case("https") => {
                reader.tls("DefaultEndpointsProtocol", line);
            }
            "encrypt" | "usessl" | "ssl" | "useencryption" | "sslmode" | "tlsversion"
            | "sslprotocols" | "datasource" | "server" | "host" | "initialcatalog" | "database"
            | "userid" | "uid" | "user" | "password" | "pwd" | "accountname" | "accountkey"
            | "endpoint" | "integratedsecurity" | "metadata" | "sharedaccesskey" => {}
            _ => continue,
        }
        is_one = true;
    }
    is_one
}

/// The algorithm of a class in .NET: `System.Security.Cryptography.SHA1Managed,
/// mscorlib, Version=…`. One of the program's own can do anything.
fn class(name: &str) -> Option<Algorithms> {
    let name = name.split(',').next()?.trim();
    let own = name.strip_prefix("System.Security.Cryptography.")?;
    dotnet::algorithm(own, "").map(|algorithm| vec![algorithm])
}

enum Uri {
    Known(Algorithms),
    /// How a text is brought into one form, or what is encrypted.
    Nothing,
    Unknown,
}

/// The addresses that XML has for algorithms.
fn uri(value: &str) -> Option<Uri> {
    let rest = value.strip_prefix("http://www.w3.org/")?;
    let (space, name) = rest.split_once('#').unwrap_or((rest, ""));
    let all = |names: &[&str]| Some(names.iter().filter_map(|name| named(name)).collect());
    let found = match (space, name) {
        ("2001/04/xmlenc" | "2009/xmlenc11", _) => match name {
            "tripledes-cbc" => named("3DES").map(|of| vec![of.in_mode("cbc")]),
            "kw-tripledes" => all(&["3DES"]),
            "rsa-1_5" => all(&["RSAES-PKCS1"]),
            "rsa-oaep-mgf1p" | "rsa-oaep" => all(&["RSAES-OAEP"]),
            _ => match name.strip_prefix("kw-aes") {
                Some(bits) => names::algorithms(&format!("AES-{bits}-KW")),
                None => names::algorithms(name),
            },
        },
        ("2000/09/xmldsig" | "2001/04/xmldsig-more" | "2007/05/xmldsig-more", _) => {
            match name.split_once('-') {
                Some(("rsa", digest)) => names::algorithms(&format!("{digest}-with-rsa")),
                Some(("dsa", digest)) => names::algorithms(&format!("{digest}-with-dsa")),
                Some(("ecdsa", digest)) => names::algorithms(&format!("{digest}-with-ecdsa")),
                _ => names::algorithms(name),
            }
        }
        _ => return Some(Uri::Nothing),
    };
    let is_other = matches!(
        name,
        "Element" | "Content" | "enveloped-signature" | "base64" | ""
    );
    Some(match found {
        Some(algorithms) => Uri::Known(algorithms),
        None if is_other => Uri::Nothing,
        None => Uri::Unknown,
    })
}

/// With a mark for each place that a tool fills in when it is installed:
/// `#{Name}`, `${Name}`, `$(Name)`, `{{Name}}`, `__Name__` and `%Name%`.
pub(super) fn variables(value: &str) -> String {
    const MARKS: &[(&str, &str)] = &[
        ("#{", "}"),
        ("${", "}"),
        ("$(", ")"),
        ("{{", "}}"),
        ("__", "__"),
        ("%", "%"),
    ];
    let mut out = String::new();
    let mut rest = value;
    while let Some(at) = rest.find(['#', '$', '{', '_', '%']) {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let found = MARKS.iter().find_map(|(start, end)| {
            let inner = rest.strip_prefix(start)?;
            let is_part = |byte: &u8| byte.is_ascii_alphanumeric() || b"-_. :[]".contains(byte);
            // No name is longer, and what is behind it is looked at again.
            let length = inner.bytes().take(MAX_NAME).take_while(is_part).count();
            // `__` can be part of a name as well as its end.
            let length = match *start {
                "__" => inner[..length].find("__")?,
                _ => length,
            };
            let after = inner[length..].strip_prefix(end)?;
            (length > 0).then_some((&inner[..length], after))
        });
        match found {
            Some((name, after)) => {
                out.push(if is_crypto(name) { OPEN_NAMED } else { OPEN });
                rest = after;
            }
            None => {
                let mut letters = rest.chars();
                out.extend(letters.next());
                rest = letters.as_str();
            }
        }
    }
    out.push_str(rest);
    out
}
