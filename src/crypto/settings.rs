//! Text files: settings, scripts and lists. What a setting means depends on the
//! program that reads it. Those in a language that is known are read by what
//! they set. Another text that names cryptography is reported as not read, and
//! one that doesn't has nothing to report. Certificates and keys in it are found
//! as in any other file.

mod apache;
mod batch;
mod bicep;
mod caddy;
mod chef;
mod cloud;
mod docker;
mod dotnet;
mod haproxy;
pub(super) mod hive;
mod iis;
mod ipsec;
mod java;
mod jetty;
mod liberty;
mod lines;
mod meaning;
pub(super) mod names;
mod nginx;
pub(super) mod policy;
mod postfix;
mod powershell;
mod puppet;
mod recipe;
mod shell;
mod signature_names;
mod sql;
mod stunnel;
mod suites;
mod template;
mod terraform;
mod tls_groups;
mod tomcat;
mod toml;
mod tree;
mod vpn;
mod web;
mod wifi;
mod wildfly;
pub(super) mod xml;
pub(super) use xml::{web_implicit_usings, WebImportFile, DEPENDENCY_INJECTION, WEB_USINGS};
mod yaml;

use super::{algorithms::size, material, Cryptography, File};
use crate::Budget;
use aho_corasick::AhoCorasick;
pub(super) use caddy::CertificateFiles;
pub(super) use meaning::{is_crypto, OPEN, OPEN_NAMED};
use meaning::{Reader, BROKEN, NOT_READ, OTHER_SETTINGS, TOO_MUCH, UNKNOWN};
use std::{borrow::Cow, sync::LazyLock};

/// The same OpenSSL group names can occur in source and configuration.
pub(super) fn openssl_agreement(name: &str) -> Option<super::Algorithm> {
    tls_groups::agreement(tls_groups::openssl_group(name)?)
}

/// The languages that settings and scripts are written in.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Format {
    /// Also JSON, and both with what a template puts into them.
    Yaml,
    Terraform,
    Docker,
    Nginx,
    Apache,
    Haproxy,
    Wifi(wifi::Profile),
    Wlan,
    Stunnel,
    Postfix,
    PostfixMaster,
    OpenVpn,
    Kerberos,
    Caddy,
    /// `name = value` in lines, as in OpenSSL's settings.
    Lines,
    Plain,
    Ipsec,
    Ini,
    Env,
    Toml,
    Ssh {
        fragment: bool,
    },
    /// `name:hash` in lines.
    Passwords,
    Shell,
    Powershell,
    Batch,
    Bicep,
    Puppet,
    Chef,
    /// What `reg export` writes.
    Registry,
    Sql,
    /// A file that Ansible has encrypted.
    Vault,
    /// `name=value` in lines, as Java has them.
    Properties,
    AndroidPins,
    JvmOptions,
    JavaArguments,
    /// XML of Tomcat, and of applications for it.
    Tomcat,
    /// XML of other servers for Java.
    Jetty,
    /// What it is started with.
    JettyStart,
    Liberty,
    Wildfly,
    /// For `jboss-cli`.
    WildflyScript,
    /// XML for the classic .NET Framework.
    Dotnet,
}

impl Format {
    /// It does something, and doesn't only say how.
    pub(super) fn is_code(self) -> bool {
        matches!(
            self,
            Self::Batch | Self::Powershell | Self::Shell | Self::Sql
        )
    }
}

/// Larger ones are data, and not settings.
const MAX_TEXT: usize = 16 << 20;
/// Why a vault says nothing about what is in it.
const HIDDEN: &str = "is encrypted, so what is in it can't be read";
/// Texts in texts.
const MAX_DEPTH: u8 = 6;

fn ssh_fragment(path: &str) -> bool {
    path.rsplit_once('/').is_some_and(|(parent, _)| {
        parent.split('/').any(|part| {
            part.eq_ignore_ascii_case("ssh_config.d") || part.eq_ignore_ascii_case("sshd_config.d")
        })
    })
}

/// The language of a text, by its name and how it begins.
pub(super) fn format(path: &str, bytes: &[u8]) -> Option<Format> {
    if is_vault(bytes) {
        return Some(Format::Vault);
    }
    let path = path.to_ascii_lowercase();
    let path = path.trim_end_matches(".gz").trim_end_matches(".zst");
    let name = path.rsplit('/').next().unwrap_or(path);
    static NETWORK_SECURITY_CONFIG: [u8; 27] = crate::turned(b"network_security_config.xml");
    // `nginx.conf.j2` is what its name says before the end.
    let inner = without_template(name);
    if inner != name {
        let folders = &path[..path.len() - name.len()];
        let text = String::from_utf8_lossy(&bytes[..bytes.len().min(MAX_TEXT)]);
        let text = template::without(&text);
        return format(&format!("{folders}{inner}"), text.as_bytes());
    }
    // `nginx.conf.template` too, if that has a language of its own.
    let inner = GENERAL.iter().find_map(|end| name.strip_suffix(end));
    if let Some(inner) = inner.filter(|inner| inner.contains('.')) {
        let folders = &path[..path.len() - name.len()];
        let known = format(&format!("{folders}{inner}"), bytes);
        if known.is_some_and(|known| known != Format::Yaml) {
            return known;
        }
    }
    let first = bytes
        .split(|byte| *byte == b'\n')
        .next()
        .unwrap_or_default();
    if let Some(program) = first.strip_prefix(b"#!") {
        let program = String::from_utf8_lossy(program);
        let mut words = program.split_whitespace().map(|word| {
            let name = word.rsplit('/').next().unwrap_or(word);
            name.to_owned()
        });
        let is_shell = |word: String| {
            matches!(
                word.as_str(),
                "sh" | "bash" | "dash" | "ash" | "zsh" | "ksh" | "mksh"
            )
        };
        return words.any(is_shell).then_some(Format::Shell);
    }
    let start = name.split('.').next().unwrap_or(name);
    // Also `Dockerfile_windows`, but not `dockerfile-parse.js`.
    let start = match name.contains('.') {
        true => start,
        false => start.split(['_', '-']).next().unwrap_or(start),
    };
    if matches!(start, "dockerfile" | "containerfile") || name.ends_with(".dockerfile") {
        return Some(Format::Docker);
    }
    let is_passwords = [".htpasswd", "htpasswd", "shadow", "shadow-"].contains(&name);
    if is_passwords && bytes.contains(&b':') {
        return Some(Format::Passwords);
    }
    let is_ssh = |name: &str| name == "sshd_config" || name == "ssh_config";
    let fragment = ssh_fragment(path);
    if is_ssh(name) || fragment || path.ends_with(".ssh/config") {
        return Some(Format::Ssh { fragment });
    }
    if name.starts_with("openssl.c") {
        return Some(Format::Lines);
    }
    if let Some(profile) = wifi::Profile::from_name(name) {
        return Some(Format::Wifi(profile));
    }
    if name.ends_with(".xml") && wifi::profile(bytes) {
        return Some(Format::Wlan);
    }
    if name.starts_with("stunnel") && name.ends_with(".conf") {
        let text = String::from_utf8_lossy(&bytes[..bytes.len().min(MAX_TEXT)]);
        if ipsec::has_connections(&text) {
            return Some(Format::Ipsec);
        }
        return Some(Format::Stunnel);
    }
    if matches!(name, "krb5.conf" | "kdc.conf") {
        return Some(Format::Kerberos);
    }
    if name.ends_with(".ovpn")
        || name.ends_with(".conf")
            && (path.split('/').any(|part| part == "openvpn") || name.starts_with("openvpn"))
    {
        return Some(Format::OpenVpn);
    }
    if matches!(name, "main.cf" | "main.cf.proto" | "main.cf.tls") {
        return Some(Format::Postfix);
    }
    if matches!(name, "master.cf" | "master.cf.proto") {
        return Some(Format::PostfixMaster);
    }
    if name == "caddyfile" || name.ends_with(".caddyfile") {
        return Some(Format::Caddy);
    }
    if name == "jvm.options"
        || name.ends_with(".vmoptions")
        || path.contains("jvm.options.d/") && name.ends_with(".options")
    {
        return Some(Format::JvmOptions);
    }
    if name == "pipfile" {
        return Some(Format::Toml);
    }
    if name.starts_with(".env") {
        return Some(Format::Env);
    }
    if dotnet::is_config(name, bytes) {
        return Some(Format::Dotnet);
    }
    let extension = name.rsplit_once('.').map_or("", |(_, extension)| extension);
    // A text for people that is filled in.
    if name.ends_with(".md.gotmpl") {
        return None;
    }
    match extension {
        "yaml" | "yml" | "json" | "tpl" | "gotmpl" | "template" => Some(Format::Yaml),
        "pp" => {
            let text = String::from_utf8_lossy(&bytes[..bytes.len().min(MAX_TEXT)]);
            puppet::is_puppet(path, &text).then_some(Format::Puppet)
        }
        "bicep" | "bicepparam" => Some(Format::Bicep),
        "tf" | "tfvars" | "hcl" | "tofu" => Some(Format::Terraform),
        "sh" | "bash" | "zsh" | "ksh" | "ash" => Some(Format::Shell),
        "ps1" | "psm1" | "psd1" => Some(Format::Powershell),
        "bat" | "cmd" => Some(Format::Batch),
        "reg" => Some(Format::Registry),
        "sql" | "psql" | "ddl" | "pgsql" => Some(Format::Sql),
        "htpasswd" => Some(Format::Passwords),
        "properties" => Some(Format::Properties),
        "security" if java::is_security(name, bytes) => Some(Format::Properties),
        // What the system allows, for Java.
        "config" if path.contains("crypto-policies/") => Some(Format::Properties),
        "xml" | "default" => tomcat::server(name, bytes).or_else(|| {
            (name.as_bytes() == crate::mark(&NETWORK_SECURITY_CONFIG))
                .then_some(Format::AndroidPins)
        }),
        "cli" => {
            let text = String::from_utf8_lossy(&bytes[..bytes.len().min(MAX_TEXT)]);
            wildfly::is_script(&text).then_some(Format::WildflyScript)
        }
        "ini" if jetty::is_start(path, name, bytes) => Some(Format::JettyStart),
        "cnf" => Some(Format::Lines),
        "ini" => Some(Format::Ini),
        "env" => Some(Format::Env),
        "toml" => Some(Format::Toml),
        "htaccess" => Some(Format::Apache),
        // Those of servers have no name of their own.
        "conf" | "" | "vhost" | "nginx" | "inc" | "cfg" => {
            let is_nginx = path.contains("nginx/") || name.starts_with("nginx");
            let is_apache = ["apache2/", "httpd/", "apache/"]
                .iter()
                .any(|folder| path.contains(folder))
                || matches!(name, "httpd.conf" | "apache2.conf");
            if extension.is_empty() && !is_nginx && !is_apache {
                return std::str::from_utf8(&bytes[..bytes.len().min(MAX_TEXT)])
                    .ok()
                    .filter(|text| ipsec::has_connections(text))
                    .map(|_| Format::Ipsec);
            }
            let text = String::from_utf8_lossy(&bytes[..bytes.len().min(MAX_TEXT)]);
            if extension != "cfg" && nginx::is_nginx(&text, is_nginx) {
                Some(Format::Nginx)
            } else if extension != "cfg" && apache::is_apache(&text, is_apache) {
                Some(Format::Apache)
            } else if haproxy::is_haproxy(&text) {
                Some(Format::Haproxy)
            } else if ipsec::is_config(name) || extension == "inc" && ipsec::has_connections(&text)
            {
                Some(Format::Ipsec)
            } else if matches!(extension, "conf" | "cfg") {
                Some(Format::Plain)
            } else {
                None
            }
        }
        _ => None,
    }
}

pub(super) fn is_java_arguments(name: &str, bytes: &[u8]) -> bool {
    java::arguments::is_file(name, bytes)
}

/// How a file begins that Ansible has encrypted.
const VAULT: &[u8] = b"$ANSIBLE_VAULT;";

pub(super) fn is_vault(bytes: &[u8]) -> bool {
    bytes.starts_with(VAULT)
}

const JINJA: &[&str] = &[".j2", ".jinja", ".jinja2"];
/// Templates of many kinds have these.
const GENERAL: &[&str] = &[".template", ".tmpl", ".tpl"];
const RUBY: &[&str] = &[".erb", ".epp"];

/// What a file of Ruby is besides: the language of what a page is in, or a recipe
/// of Chef.
pub(super) fn around(path: &str, bytes: &[u8]) -> Option<Format> {
    if chef::is_chef(path, bytes) {
        return Some(Format::Chef);
    }
    let is_ruby = RUBY
        .iter()
        .any(|end| path.to_ascii_lowercase().ends_with(end));
    is_ruby.then(|| format(path, bytes)).flatten()
}

/// The name of the file that a template is for.
fn without_template(name: &str) -> &str {
    let mut ends = JINJA.iter().chain(RUBY);
    ends.find_map(|end| name.strip_suffix(end)).unwrap_or(name)
}

/// What a template puts into a text is marked in it.
fn filled<'t>(reader: &mut Reader, text: &'t str, format: Format) -> Option<Cow<'t, str>> {
    let path = reader.file.path.to_ascii_lowercase();
    let ends = |ends: &[&str]| ends.iter().any(|end| path.ends_with(end));
    if ends(JINJA) {
        template::fill(reader, text, true, Some(format)).map(Cow::Owned)
    } else if ends(RUBY) {
        template::fill_ruby(text, format == Format::Apache).map(Cow::Owned)
    } else if ends(GENERAL) && format != Format::Yaml && text.contains("{{") {
        template::fill(reader, text, false, None).map(Cow::Owned)
    } else {
        Some(Cow::Borrowed(text))
    }
}

/// `$ANSIBLE_VAULT;1.1;AES256`
fn vault(reader: &mut Reader, text: &str, line: u32) {
    let first = text.lines().next().unwrap_or_default().trim_end();
    if first.split(';').nth(2) != Some("AES256") {
        return reader.missed("ANSIBLE_VAULT", line, UNKNOWN);
    }
    for name in template::VAULT.split(' ') {
        let algorithms = names::algorithms(name).unwrap_or_default();
        reader.set(&algorithms, "ANSIBLE_VAULT", line);
    }
}

/// UTF-16, which programs of Windows write, by the mark that it begins with.
fn wide(bytes: &[u8]) -> Option<String> {
    let (first, bytes) = bytes.split_first_chunk::<2>()?;
    let read = match first {
        [0xff, 0xfe] => u16::from_le_bytes,
        [0xfe, 0xff] => u16::from_be_bytes,
        _ => return None,
    };
    let (units, _) = bytes.as_chunks::<2>();
    let units = units.iter().map(|two| read(*two));
    let text = char::decode_utf16(units).map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER));
    Some(text.collect())
}

/// Whether this is a script of Windows in UTF-16.
pub(super) fn is_wide(path: &str, bytes: &[u8]) -> bool {
    let is_marked = bytes.starts_with(&[0xff, 0xfe]) || bytes.starts_with(&[0xfe, 0xff]);
    let is_known = |format| {
        matches!(
            format,
            Format::Batch | Format::Powershell | Format::Registry
        )
    };
    is_marked
        && (format(path, b"").is_some_and(is_known)
            || path.to_ascii_lowercase().ends_with(".xml") && wifi::profile(bytes))
}

/// A file in a language that is known.
pub(super) fn known(into: &mut Cryptography, file: &File, format: Format, marks: &material::Marks) {
    let strict = matches!(
        format,
        Format::Plain | Format::Ipsec | Format::Toml | Format::AndroidPins
    );
    if marks.ssh {
        for line in file.bytes.split(|byte| *byte == b'\n') {
            material::ssh_key(into, file, line);
        }
    }
    if file.bytes.len() > MAX_TEXT {
        return into.missed(file.path, TOO_MUCH);
    }
    let text = if strict {
        match std::str::from_utf8(file.bytes) {
            Ok(text) => Cow::Borrowed(text),
            Err(_) if format != Format::Plain => return into.missed(file.path, BROKEN),
            Err(_) => {
                if meaning::names_any(&String::from_utf8_lossy(file.bytes)) {
                    into.missed(file.path, OTHER_SETTINGS);
                }
                return;
            }
        }
    } else {
        match wide(file.bytes) {
            Some(text) => Cow::Owned(text),
            None => String::from_utf8_lossy(file.bytes),
        }
    };
    if format == Format::AndroidPins
        && text.chars().any(|c| {
            matches!(c, '\x00'..='\x08' | '\x0b' | '\x0c' | '\x0e'..='\x1f' | '\u{fffe}' | '\u{ffff}')
        })
    {
        return into.missed(file.path, BROKEN);
    }
    let mut reader = Reader {
        into,
        file,
        before: 0,
        flat: false,
        caller: None,
        source: None,
        depth: 0,
        installed: false,
        said: 0,
        next_key: 0,
        reason_limit: None,
    };
    match filled(&mut reader, &text, format) {
        Some(text) => of(&mut reader, &text, format),
        None => reader.missed("", 1, BROKEN),
    }
}

/// A program that code starts, as far as that is known.
#[derive(Clone)]
pub(super) enum Start {
    /// As it is written for a shell.
    Line(String),
    /// Word by word, and whether these are all.
    Words(Vec<String>, bool),
}

/// The words of a command, and whether these are all.
#[derive(Clone)]
pub(super) struct Words {
    /// Each with everything that it can be.
    pub all: Vec<Vec<String>>,
    pub is_all: bool,
}

impl Words {
    /// Every command that these can be, if there aren't more than `most`.
    pub(super) fn commands(self, most: usize) -> Vec<Start> {
        let mut each = vec![Vec::new()];
        let mut is_all = self.is_all;
        for word in self.all {
            let count = word.len();
            if count == 0 || each.len() * count > most {
                is_all = false;
                each.iter_mut()
                    .for_each(|words| words.push(OPEN.to_string()));
                continue;
            }
            if let [only] = &word[..] {
                each.iter_mut().for_each(|words| words.push(only.clone()));
                continue;
            }
            let mut next = Vec::with_capacity(each.len() * count);
            for words in each {
                for one in &word {
                    let mut words: Vec<String> = words.clone();
                    words.push(one.clone());
                    next.push(words);
                }
            }
            each = next;
        }
        let starts = each.into_iter().map(|words| Start::Words(words, is_all));
        starts.collect()
    }
}

/// Where a program is started.
pub(super) struct Place<'a, Environment> {
    pub path: &'a str,
    /// Zero if it isn't known.
    pub line: u32,
    /// The file that the line is of, if that is another one.
    pub source: Option<&'a str>,
    pub caller: &'a str,
    /// It is in a package that others made.
    pub installed: bool,
    /// It is given something to read.
    pub is_fed: bool,
    /// Names and values that it finds in its environment.
    pub settings: Environment,
}

/// A command in code of another language, which has a mark for each value that
/// isn't known. Without one it is only the settings, which are for all of them.
pub(super) fn started<'a>(
    into: &mut Cryptography,
    budget: &Budget,
    place: Place<'_, impl IntoIterator<Item = (&'a str, &'a str)>>,
    start: Option<Start>,
) {
    let file = File {
        path: place.path,
        bytes: &[],
        budget,
    };
    let mut reader = Reader {
        into,
        file: &file,
        // There is none if the line isn't known.
        before: place.line.wrapping_sub(1),
        flat: true,
        caller: Some(place.caller.to_owned()).filter(|caller| !caller.is_empty()),
        source: place.source.map(str::to_owned),
        depth: 0,
        installed: place.installed,
        said: 0,
        next_key: 0,
        reason_limit: None,
    };
    for (name, value) in place.settings {
        let work = 16 * (name.len() + value.len());
        if budget.spend(work).is_none() {
            reader.missed("", 1, TOO_MUCH);
            break;
        }
        shell::set(&mut reader, name, value, 1);
    }
    match start {
        Some(Start::Line(text)) => shell::read(&mut reader, &text),
        Some(Start::Words(words, _)) if in_windows(&words).is_some() => {
            let line = in_windows(&words).unwrap_or_default().join(" ");
            if budget.spend(line.len()).is_none() {
                return reader.missed("", 1, TOO_MUCH);
            }
            batch::read(&mut reader, &line);
        }
        Some(Start::Words(words, is_all)) => {
            shell::started(&mut reader, words, is_all, place.is_fed);
        }
        None => {}
    }
}

/// `cmd /c certutil …` has a line for the shell of Windows.
fn in_windows(words: &[String]) -> Option<&[String]> {
    let (name, rest) = words.split_first()?;
    let name = name.to_ascii_lowercase();
    if name.trim_end_matches(".exe") != "cmd" {
        return None;
    }
    let is = |word: &String| word.eq_ignore_ascii_case("/c") || word.eq_ignore_ascii_case("/k");
    rest.get(rest.iter().position(is)? + 1..)
}

/// A command in a program of another language, which has it in this line.
pub(super) fn command(
    into: &mut Cryptography,
    file: &File,
    text: &str,
    line: u32,
    caller: Option<String>,
) {
    let mut reader = Reader {
        into,
        file,
        before: line.saturating_sub(1),
        flat: true,
        caller,
        source: None,
        depth: 1,
        installed: false,
        said: 0,
        next_key: 0,
        reason_limit: None,
    };
    if file.budget.spend(text.len()).is_none() {
        return reader.missed("", 1, TOO_MUCH);
    }
    of(&mut reader, text, Format::Shell);
}

fn of(reader: &mut Reader, text: &str, format: Format) {
    // Windows ends its lines with two letters.
    let text = match text.contains('\r') {
        true => Cow::Owned(text.replace("\r\n", "\n")),
        false => Cow::Borrowed(text),
    };
    match format {
        Format::Yaml => yaml::read(reader, &text),
        Format::Bicep => bicep::read(reader, &text),
        Format::Puppet => puppet::read(reader, &text),
        Format::Chef => chef::read(reader, &text),
        Format::Terraform => terraform::read(reader, &text),
        Format::Docker => docker::read(reader, &text),
        Format::Nginx => nginx::read(reader, &text),
        Format::Apache => apache::read(reader, &text),
        Format::Haproxy => haproxy::read(reader, &text),
        Format::Wifi(profile) => wifi::read(reader, &text, profile),
        Format::Wlan => wifi::windows(reader, &text),
        Format::Stunnel => stunnel::read(reader, &text),
        Format::Postfix | Format::PostfixMaster => {
            postfix::read(reader, &text, format == Format::PostfixMaster);
        }
        Format::OpenVpn => vpn::openvpn(reader, &text),
        Format::Kerberos => vpn::kerberos(reader, &text),
        Format::Caddy => caddy::read(reader, &text),
        Format::Lines => lines::openssl(reader, &text),
        Format::Plain | Format::Ipsec | Format::Ini | Format::Env => {
            lines::plain(reader, &text, format)
        }
        Format::Toml => toml::read(reader, &text),
        Format::Passwords => lines::passwords(reader, &text),
        Format::Ssh { fragment } => lines::ssh_settings(reader, &text, fragment),
        Format::Shell => shell::read(reader, &text),
        Format::Powershell => powershell::read(reader, &without_marks(&text)),
        Format::Batch => batch::read(reader, &without_marks(&text)),
        Format::Registry => batch::exported(reader, &text),
        Format::Sql => sql::read(reader, &text),
        Format::Vault => {
            vault(reader, &text, 1);
            reader.missed("", 1, HIDDEN);
        }
        Format::Properties => java::properties(reader, &text),
        Format::AndroidPins => xml::android_pins(reader, &text),
        Format::JvmOptions => java::vm_options(reader, &text),
        Format::JavaArguments => java::arguments::read(reader, &text),
        Format::Tomcat => tomcat::read(reader, &text),
        Format::JettyStart => jetty::start(reader, &text),
        Format::Jetty => jetty::read(reader, &text),
        Format::Liberty => liberty::read(reader, &text),
        Format::Wildfly => wildfly::read(reader, &text),
        Format::WildflyScript => wildfly::script(reader, &text),
        Format::Dotnet => dotnet::read(reader, &text),
    }
}

/// Without the marks that Amazon's machines want around a script.
fn without_marks(text: &str) -> Cow<'_, str> {
    const MARKS: &[&str] = &[
        "<powershell>",
        "</powershell>",
        "<persist>true</persist>",
        "<persist>false</persist>",
        "<script>",
        "</script>",
    ];
    if !text.contains("</powershell>") && !text.contains("</script>") {
        return Cow::Borrowed(text);
    }
    let without = |text: String, mark: &&str| text.replace(mark, "");
    Cow::Owned(MARKS.iter().fold(text.to_owned(), without))
}

/// A text in another, such as a file in a ConfigMap. It begins in this line, and
/// `flat` says that its line ends are written as `\n`. Its language is known, or
/// told by its name.
fn embedded(
    reader: &mut Reader,
    name: &str,
    text: &str,
    line: u32,
    flat: bool,
    known: Option<Format>,
) {
    if reader.depth >= MAX_DEPTH || reader.file.budget.spend(text.len()).is_none() {
        return reader.missed(name, line, TOO_MUCH);
    }
    let before = reader.at(line).wrapping_sub(1);
    reader.into.text(name);
    let mut inner = Reader {
        into: &mut *reader.into,
        file: reader.file,
        before,
        flat: flat || reader.flat,
        caller: reader.caller.clone(),
        source: reader.source.clone(),
        depth: reader.depth + 1,
        installed: reader.installed,
        said: 0,
        next_key: reader.next_key,
        reason_limit: None,
    };
    let known = known.or_else(|| format(name, text.as_bytes()));
    let fits =
        |format: &Format| !matches!(format, Format::Yaml) || yaml::fits(reader.file.budget, text);
    let known = known.or_else(|| told(text).filter(fits));
    match known {
        Some(format) => of(&mut inner, text, format),
        // What a setting is called can say that there is nothing to choose in it.
        None if meaning::is_told(name) => {}
        None => {
            let mut inside = false;
            for (number, row) in (1..).zip(text.lines()) {
                // The key of a server, as SSH keeps it.
                if row.contains(" AAAA") {
                    continue;
                }
                let mut named = row.contains(meaning::OPEN_NAMED);
                outside(row.as_bytes(), &mut inside, |part| {
                    named |= meaning::is_crypto(&String::from_utf8_lossy(part));
                });
                if named {
                    inner.missed(name, number, UNKNOWN);
                    break;
                }
            }
        }
    }
    reader.said += inner.said;
    reader.next_key = inner.next_key;
}

/// The language of a text without a name, by how it begins.
fn told(text: &str) -> Option<Format> {
    let mut rows = text.lines().map(str::trim_end);
    let first = rows.find(|row| !row.is_empty() && !row.starts_with(['#', '-']))?;
    let word = first.split_whitespace().next()?;
    const SQL: &[&str] = &[
        "ALTER", "CREATE", "INSERT", "SELECT", "SET", "UPDATE", "WITH",
    ];
    if SQL.iter().any(|start| word.eq_ignore_ascii_case(start)) && first.len() > word.len() {
        return Some(Format::Sql);
    }
    let is_name = |name: &str| {
        !name.is_empty()
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    };
    // What Amazon's machines run when they start.
    if word == "<powershell>" {
        return Some(Format::Powershell);
    }
    if word == "<script>" && !text.contains("</script>\n<") {
        return Some(Format::Batch);
    }
    let (name, value) = first.split_once(':')?;
    let is_yaml = is_name(name)
        && (value.is_empty() || value.starts_with(' '))
        && !first.ends_with([';', ',', '{', '('])
        && rows.any(|row| {
            row.starts_with(' ') || row.split_once(':').is_some_and(|(name, _)| is_name(name))
        });
    is_yaml.then_some(Format::Yaml)
}

/// A value in base64, as a Secret of Kubernetes has them. Certificates and keys
/// in it are found, and nothing else of it is told.
fn hidden(reader: &mut Reader, value: &str, line: u32) {
    let Some(bytes) = material::base64(value.as_bytes()) else {
        return;
    };
    if reader.file.budget.spend(bytes.len()).is_none() {
        return reader.missed("", line, TOO_MUCH);
    }
    let file = File {
        bytes: &bytes,
        ..*reader.file
    };
    material::embedded(reader.into, &file, is_text(&bytes));
    // DER, and the key stores of Java.
    if bytes.starts_with(&[0x30, 0x82]) || bytes.starts_with(&[0xfe, 0xed, 0xfe, 0xed]) {
        if let Err(reason) = material::binary(reader.into, &file) {
            reader.missed("", line, reason);
        }
    }
}

/// Words that are only used for cryptography, also with more behind them:
/// `sha256sum`, `hmacsha1`, `aes256gcm`.
const STARTS: &[&str] = &[
    "a128gcm",
    "a192gcm",
    "a256gcm",
    "a128cbc",
    "a192cbc",
    "a256cbc",
    "a128kw",
    "a192kw",
    "a256kw",
    "aes128",
    "aes192",
    "aes256",
    "aescbc",
    "aesgcm",
    "arcfour",
    "argon2",
    "bcrypt",
    "blake2",
    "blake3",
    "blowfish",
    "boringssl",
    "brainpool",
    "camellia",
    "cast5",
    "chacha20",
    "ciphersuite",
    "curve25519",
    "curve448",
    "des3",
    "desede",
    "descbc",
    "desecb",
    "dhparam",
    "diffiehellman",
    "dilithium",
    "ecdh",
    "ecdsa",
    "ed25519",
    "ed448",
    "gnutls",
    "hkdf",
    "hmac",
    "hostkeyalg",
    "ipsec",
    "kexalgorithms",
    "keystore",
    "kyber",
    "libressl",
    "libsodium",
    "md2with",
    "md4",
    "md5",
    "mldsa",
    "mlkem",
    "olctls",
    "openpgp",
    "openssl",
    "pbes",
    "pbewith",
    "pbkdf",
    "pkcs",
    "poly1305",
    "prime256v1",
    "pubkeyacc",
    "ripemd",
    "rsaencryption",
    "rsaes",
    "rsassa",
    "salsa20",
    "scrypt",
    "scramlogin",
    "secp",
    "sect163",
    "sect193",
    "sect233",
    "sect239",
    "sect283",
    "sect409",
    "sect571",
    "sha1",
    "sha2",
    "sha3",
    "sha512",
    "shake128",
    "shake256",
    "slhdsa",
    "sntrup",
    "sphincs",
    "sslv",
    "tlscipher",
    "tlsv",
    "tripledes",
    "truststore",
    "twofish",
    "wireguard",
    "x25519",
    "x448",
    "xchacha20",
    "xsalsa20",
    "yescrypt",
];
/// Words that mean something else as the beginning of a longer one.
const WHOLE: &[&str] = &[
    "3des",
    "aes",
    "cipher",
    "ciphers",
    "crypto",
    "cryptography",
    "decrypt",
    "decryption",
    "des",
    "dhe",
    "dsa",
    "ecdhe",
    "ecies",
    "eddsa",
    "encrypt",
    "encryption",
    "es256",
    "es256k",
    "es384",
    "es512",
    "gost",
    "gpg",
    "gpg2",
    "hs256",
    "hs384",
    "hs512",
    "jks",
    "jwe",
    "jws",
    "p12",
    "pfx",
    "pgp",
    "ps256",
    "ps384",
    "ps512",
    "rc2",
    "rc4",
    "rc5",
    "rc6",
    "rs256",
    "rs384",
    "rs512",
    "rsa",
    "sha",
    "sm2",
    "sm3",
    "sm4",
    "ssl",
    "tls",
    "whirlpool",
    "x509",
];

/// All words by their first two letters or digits, and whether more may follow.
static WORDS: LazyLock<Vec<Vec<(&str, bool)>>> = LazyLock::new(|| {
    let mut words = vec![Vec::new(); LETTERS * LETTERS];
    let whole = WHOLE.iter().map(|word| (*word, false));
    for (word, longer) in STARTS.iter().map(|word| (*word, true)).chain(whole) {
        let (first, second) = (word.as_bytes()[0], word.as_bytes()[1]);
        words[pair(first, second).expect("words have letters and digits")].push((word, longer));
    }
    words
});

const LETTERS: usize = 36;

/// The number of each letter and digit, or one that is too high.
const NUMBERS: [u8; 256] = {
    let mut numbers = [u8::MAX; 256];
    let mut byte = 0;
    while byte < 128 {
        numbers[byte] = match byte as u8 {
            digit @ b'0'..=b'9' => digit - b'0',
            letter @ b'a'..=b'z' => letter - b'a' + 10,
            letter @ b'A'..=b'Z' => letter - b'A' + 10,
            _ => u8::MAX,
        };
        byte += 1;
    }
    numbers
};

fn pair(first: u8, second: u8) -> Option<usize> {
    let number = |byte: u8| usize::from(NUMBERS[usize::from(byte)]);
    let (first, second) = (number(first), number(second));
    (first < LETTERS && second < LETTERS).then_some(first * LETTERS + second)
}

/// Text to its end, in any of the ways to write letters that are not ASCII.
pub(super) fn is_text(bytes: &[u8]) -> bool {
    let odd = |byte: &u8| matches!(byte, 0..=8 | 0x0e..=0x1a | 0x1c..=0x1f | 0x7f);
    if bytes.iter().any(odd) {
        return false;
    }
    std::str::from_utf8(bytes).is_ok()
        || bytes.iter().filter(|byte| !byte.is_ascii()).count() < bytes.len() / 8
}

pub(super) const UNREAD_TEXT: &str = NOT_READ;

pub(super) fn read(into: &mut Cryptography, file: &File, marks: &material::Marks) {
    if is_wireguard(file.bytes, 1000) {
        return known(into, file, Format::Plain, marks);
    }
    let mut named = None;
    // The body of a key can spell a word by chance.
    let mut inside = false;
    for line in file.bytes.split(|byte| *byte == b'\n') {
        // The shortest word has three letters.
        if line.len() < 3 && !inside {
            continue;
        }
        if marks.ssh && material::ssh_key(into, file, line) {
            continue;
        }
        if named.is_some() {
            if !marks.ssh {
                break;
            }
        } else if !marks.pem {
            named = word(line);
        } else {
            outside(line, &mut inside, |part| {
                named = named.or_else(|| word(part))
            });
        }
    }
    if named.is_some() {
        into.missed(file.path, NOT_READ);
    }
}

/// Settings of WireGuard never name what it uses, because there is no choice.
fn is_wireguard(bytes: &[u8], max_rows: usize) -> bool {
    let has = |start: &[u8]| {
        let mut lines = bytes.split(|byte| *byte == b'\n').take(max_rows);
        lines.any(|line| line.trim_ascii().starts_with(start))
    };
    has(b"[Interface]") && (has(b"PrivateKey") || has(b"[Peer]"))
}

/// What of a line is not part of a certificate or key. They can begin and end
/// in the middle of one, and one that never ends must not hide what follows.
fn outside(line: &[u8], inside: &mut bool, mut part: impl FnMut(&[u8])) {
    // Most lines are short or have no such mark.
    static FIND: LazyLock<[AhoCorasick; 3]> =
        LazyLock::new(|| ["-----BEGIN ", "-----END ", "-----"].map(|text| crate::finder(&[text])));
    let [begin, end, dashes] = &*FIND;
    let find = |text: &AhoCorasick, rest: &[u8]| {
        let found = (rest.len() >= 5).then(|| text.find(rest))?;
        found.map(|found| (found.start(), found.end()))
    };
    let mut rest = line;
    loop {
        let Some((at, behind)) = find(if *inside { end } else { begin }, rest) else {
            *inside &= is_body(rest);
            if !*inside {
                part(rest);
            }
            return;
        };
        if !*inside {
            part(&rest[..at]);
        }
        rest = &rest[behind..];
        let label = find(dashes, rest).map_or(0, |(_, behind)| behind);
        rest = &rest[label..];
        *inside = !*inside;
    }
}

/// A line within a certificate or key.
fn is_body(line: &[u8]) -> bool {
    let line = line.trim_ascii();
    [&b"Proc-Type:"[..], b"DEK-Info:"]
        .iter()
        .any(|start| line.starts_with(start))
        || line
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || b"+/=".contains(byte))
}

/// More than the longest word has.
const LONGEST: usize = 20;

/// The first word for cryptography. It is written in many ways: `SHA-256`,
/// `sha_256`, `SHA 256`, `useSha256`. A digest next to its algorithm's name, as
/// in `sha256:0a1b`, says which file is meant and uses nothing.
pub(super) fn word(line: &[u8]) -> Option<&'static str> {
    name_in(line, false)
}

fn word_or_group(line: &[u8]) -> Option<&'static str> {
    name_in(line, true)
}

fn name_in(line: &[u8], groups: bool) -> Option<&'static str> {
    let mut at = 0;
    while at < line.len() {
        if groups {
            if line[at] == meaning::OPEN_NAMED as u8 {
                return Some("variable");
            }
            if (at == 0 || group_separator(line[at - 1])) && line[at].is_ascii_alphabetic() {
                // Group names are short, even when the value is a long list.
                let rest = &line[at..];
                let end = rest
                    .iter()
                    .take(33)
                    .take_while(|&&byte| !group_separator(byte))
                    .count();
                if end < 33 && rest[..end].iter().any(u8::is_ascii_digit) {
                    if let Some(group) = std::str::from_utf8(&rest[..end])
                        .ok()
                        .and_then(names::group)
                    {
                        return Some(group);
                    }
                }
            }
        }
        let begins = line[at].is_ascii_alphanumeric()
            && (at == 0 || !line[at - 1].is_ascii_alphanumeric() || is_hump(line, at));
        if begins {
            if let Some((word, end)) = word_at(line, at) {
                match digest(word, &line[end..]) {
                    Some(length) => {
                        at = end + length;
                        continue;
                    }
                    None => return Some(word),
                }
            }
        }
        at += 1;
    }
    None
}

fn group_separator(byte: u8) -> bool {
    byte.is_ascii_whitespace() || b"\"',:;/[](){}=!*?|".contains(&byte)
}

/// Where a new word starts without anything between: `useSha`.
fn is_hump(line: &[u8], at: usize) -> bool {
    line[at].is_ascii_uppercase() && line[at - 1].is_ascii_lowercase()
}

/// The word that starts here, and where it ends in the line.
fn word_at(line: &[u8], start: usize) -> Option<(&'static str, usize)> {
    let is_between = |byte: &u8| matches!(byte, b'-' | b'_' | b' ' | b'.' | b'/');
    let second = match line.get(start + 1)? {
        between if is_between(between) => line.get(start + 2)?,
        letter => letter,
    };
    let words = &WORDS[pair(line[start], *second)?];
    if words.is_empty() {
        return None;
    }
    let mut letters = [0; LONGEST];
    // Where in the line each letter ends, and whether the word may end there.
    let mut ends = [(0, false); LONGEST];
    let (mut count, mut at) = (0, start);
    while count < LONGEST && at < line.len() {
        letters[count] = line[at].to_ascii_lowercase();
        at += 1;
        let next = line.get(at).copied().unwrap_or(b' ');
        let number = line[at - 1].is_ascii_alphabetic() && next.is_ascii_digit();
        let ends_here =
            !next.is_ascii_alphanumeric() || number || is_hump(line, at.min(line.len() - 1));
        ends[count] = (at, ends_here);
        count += 1;
        if is_between(&next) {
            at += 1;
        }
        if !line.get(at).is_some_and(u8::is_ascii_alphanumeric) {
            break;
        }
    }
    let known = words.iter().find(|(word, longer)| {
        letters[..count].starts_with(word.as_bytes())
            && (*longer || ends[word.len() - 1].1)
            // In small letters it is a word of several languages.
            && (*word != "des" || line[start..].starts_with(b"DES"))
    });
    // The rest of the number belongs to it: `sha2` is found in `sha256`.
    known.map(|(word, _)| {
        let mut end = ends[word.len() - 1].0;
        while line.get(end).is_some_and(u8::is_ascii_digit) {
            end += 1;
        }
        (*word, end)
    })
}

/// How long the digest after the name of its algorithm is, if there is one.
fn digest(word: &str, rest: &[u8]) -> Option<usize> {
    if !word.starts_with("sha") && word != "md5" {
        return None;
    }
    let before = rest
        .iter()
        .take_while(|byte| b"\"' :=-".contains(byte))
        .count();
    if before == 0 || before > 4 {
        return None;
    }
    let value = &rest[before..];
    let part = |byte: &&u8| byte.is_ascii_alphanumeric() || b"+/=-_".contains(byte);
    let value = &value[..value.iter().take_while(part).count()];
    let is_digest = value.len() >= 6 && value.iter().all(u8::is_ascii_hexdigit)
        || value.ends_with(b"=")
        || value.len() >= 40;
    is_digest.then_some(before + value.len())
}

#[cfg(test)]
mod tests {
    use super::word;

    #[test]
    fn settings_are_told_from_digests() {
        for (line, expected) in [
            ("ssl_ciphers HIGH:!aNULL;", Some("ssl")),
            ("server.ssl.key-store-type=PKCS12", Some("ssl")),
            ("SSLProtocol: TLSv1", Some("tlsv")),
            ("algorithm: SHA256", Some("sha2")),
            ("image: app@sha256:0a1b2c", None),
            ("\"sha512\": \"sha512-AbC==\"", None),
            ("\"integrity\": \"sha1-2jmj7l5rSw0yVb/vlWAYkK/YBwk=\"", None),
            ("the rsaquo of a page", None),
            ("algorithm: SHA-256", Some("sha2")),
            ("digest = sha_256", Some("sha2")),
            ("uses SHA 256 for it", Some("sha2")),
            ("mac: HmacSHA1", Some("hmac")),
            ("exchange: x25519", Some("x25519")),
            ("alg=ES256", Some("es256")),
            ("enc: A256GCM", Some("a256gcm")),
            ("sha224", Some("sha2")),
            ("hash: argon2id", Some("argon2")),
            ("echo x | sha256sum", Some("sha2")),
            ("gpg --sign file", Some("gpg")),
            ("hashlib.new(\"ripemd160\")", Some("ripemd")),
            ("HashAlgorithm::Create(\"SHA-1\")", Some("sha1")),
            ("AES-256-GCM", Some("aes256")),
            ("useAes: true", Some("aes")),
            ("rsa2048", Some("rsa")),
            ("le nom des sections", None),
            ("algorithm=DES", Some("des")),
            ("cipher: des-cbc", Some("cipher")),
            ("mode: des-cbc", Some("descbc")),
            ("SHA256:", Some("sha2")),
            ("name: hello", None),
        ] {
            assert_eq!(word(line.as_bytes()), expected, "{line}");
        }
    }
}
