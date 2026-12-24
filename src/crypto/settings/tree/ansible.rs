//! Tasks of Ansible: a list of settings, where the name of a setting is the module
//! that does the work. Some of them do cryptography without saying which, as their
//! documentation has it.

use super::{Leaf, Thing, Tree};
use crate::crypto::settings::{
    embedded, format,
    meaning::{alone, is_open, low, Reader, Setting, CHOSEN, KEYED, UNKNOWN},
    names,
    powershell::schannel,
    size, Format,
};

/// Modules that are read here, by the last part of their name.
const OWN: &[&str] = &[
    "acme_account",
    "acme_certificate",
    "get_certificate",
    "get_url",
    "htpasswd",
    "java_keystore",
    "luks_device",
    "openssh_cert",
    "openssh_keypair",
    "openssl_csr",
    "openssl_csr_pipe",
    "openssl_dhparam",
    "openssl_pkcs12",
    "openssl_privatekey",
    "openssl_privatekey_convert",
    "openssl_privatekey_pipe",
    "openssl_publickey",
    "openssl_signature",
    "uri",
    "x509_certificate",
    "x509_certificate_pipe",
    "win_get_url",
    "win_regedit",
    "win_uri",
    "x509_crl",
];

/// Modules that run a command.
const COMMANDS: &[&str] = &[
    "command",
    "expect",
    "raw",
    "shell",
    "win_command",
    "win_shell",
];

/// Those that put a text into a file.
const WRITERS: &[&str] = &["blockinfile", "copy", "lineinfile", "replace"];

/// What each module is given.
pub(super) struct Module {
    name: String,
    line: u32,
    /// Names, values and lines. What is in a group has the group's name too.
    given: Vec<(String, String, u32)>,
}

/// `community.crypto.openssl_csr` is also written `openssl_csr`.
fn short(name: &str) -> &str {
    name.rsplit('.').next().unwrap_or(name)
}

impl Tree {
    /// Takes the modules that are known out of a list of tasks.
    pub(in crate::crypto::settings) fn ansible(&mut self, documents: &[(usize, usize)]) {
        // Everything in the document is a list.
        let mut is_list = vec![false; self.levels.len()];
        for (level, _) in documents {
            is_list[*level] = true;
        }
        let is_document = is_list.clone();
        for level in self.levels.iter().skip(1) {
            is_list[level.up] &= !is_document[level.up] || level.name.is_empty();
        }
        for leaf in &self.leaves {
            is_list[leaf.level] = false;
        }
        for (at, level) in self.levels.iter().enumerate().skip(1) {
            if !is_document[at] {
                is_list[at] = is_list[level.up];
            }
        }
        if !is_list.contains(&true) {
            return;
        }
        let skipped = self.things.len();
        self.things.push(Thing {
            skip: true,
            ..Thing::default()
        });
        // The module that a level belongs to.
        let mut of: Vec<Option<usize>> = vec![None; self.levels.len()];
        let mut modules: Vec<Module> = Vec::new();
        for (at, level) in self.levels.iter_mut().enumerate().skip(1) {
            if !is_list[at] {
                continue;
            }
            level.is_task = true;
            of[at] = of[level.up];
            if of[at].is_none() && OWN.contains(&short(&level.name)) {
                of[at] = Some(modules.len());
                modules.push(Module {
                    name: level.name.to_string(),
                    line: 0,
                    given: Vec::new(),
                });
            }
            if of[at].is_some() {
                level.thing = skipped;
            }
        }
        for leaf in &mut self.leaves {
            if let Some(module) = of[leaf.level] {
                let level = &self.levels[leaf.level];
                let name = match OWN.contains(&short(&level.name)) {
                    true => leaf.name.to_string(),
                    false => format!("{}.{}", level.name, leaf.name),
                };
                let module = &mut modules[module];
                if module.line == 0 {
                    module.line = leaf.line;
                }
                module
                    .given
                    .push((name, std::mem::take(&mut leaf.value), leaf.line));
            } else if is_list[leaf.level] && OWN.contains(&short(&leaf.name)) {
                // `openssl_csr: path=a digest=sha256`
                let value = std::mem::take(&mut leaf.value);
                let words = value.split_whitespace();
                let given = words.filter_map(|word| word.split_once('='));
                modules.push(Module {
                    name: leaf.name.to_string(),
                    line: leaf.line,
                    given: given
                        .map(|(name, value)| (super::cut(name).into(), value.into(), leaf.line))
                        .collect(),
                });
            }
        }
        self.modules = modules;
    }

    /// Whether a setting is a module or something in one that is read as what it
    /// is: a command, or a text for a file.
    pub(super) fn task(
        &self,
        reader: &mut Reader,
        leaf: &Leaf,
        beside: &dyn Fn(&[&str]) -> Option<String>,
    ) -> bool {
        let level = &self.levels[leaf.level];
        if !level.is_task {
            return false;
        }
        let (own, above) = (short(&leaf.name), short(&level.name));
        let is_command = COMMANDS.contains(&own) || own == "cmd" && COMMANDS.contains(&above);
        if is_command {
            let module = if own == "cmd" { above } else { own };
            let format = match module {
                "win_shell" => Format::Powershell,
                "win_command" => Format::Batch,
                _ => Format::Shell,
            };
            embedded(reader, own, &leaf.value, leaf.line, leaf.flat, Some(format));
            return true;
        }
        if above == "win_powershell" && own == "script" {
            let format = Some(Format::Powershell);
            embedded(reader, own, &leaf.value, leaf.line, leaf.flat, format);
            return true;
        }
        if !WRITERS.contains(&above) {
            return false;
        }
        match own {
            // What is looked for, and not what is written.
            "regexp" | "regex" | "insertafter" | "insertbefore" | "marker" | "search_string"
            | "after" | "before" => return true,
            "line" | "block" | "content" | "replace" => {}
            _ => return false,
        }
        if beside(&["state"]).is_some_and(|state| state == "absent") {
            return true;
        }
        let Some(file) = beside(&["path", "dest", "destfile"]) else {
            return false;
        };
        let known = format(&file, leaf.value.as_bytes());
        if known.is_none() {
            return false;
        }
        embedded(reader, &file, &leaf.value, leaf.line, leaf.flat, known);
        true
    }
}

impl Module {
    fn get(&self, names: &[&str]) -> Option<(&str, u32)> {
        let is_one = |given: &&(String, String, u32)| names.contains(&&*given.0);
        let (_, value, line) = self.given.iter().find(is_one)?;
        Some((value.trim(), *line))
    }

    pub(super) fn tell(&self, reader: &mut Reader) {
        let state = self.get(&["state"]).map_or("", |(state, _)| state);
        if state == "absent" {
            return;
        }
        let own = short(&self.name);
        match own {
            "openssl_privatekey" | "openssl_privatekey_pipe" => {
                self.key(reader, "RSA");
            }
            "openssh_keypair" => self.key(reader, "rsa"),
            "openssl_dhparam" => {
                let (bits, line) = self.get(&["size"]).unwrap_or(("4096", self.line));
                if is_open(bits) {
                    return self.open(reader, "size", line);
                }
                let bits = bits.parse().ok().and_then(size);
                let dh = names::algorithms("DH").unwrap_or_default();
                let sized: Vec<_> = dh.iter().map(|dh| dh.with(bits)).collect();
                reader.set(&sized, &self.name, line);
            }
            "openssl_csr" | "openssl_csr_pipe" | "x509_crl" => {
                self.or(reader, &["digest"], "sha256");
            }
            "x509_certificate" | "x509_certificate_pipe" => {
                match self.get(&["provider"]).map(|(provider, _)| provider) {
                    Some("selfsigned") => self.or(reader, &["selfsigned_digest"], "sha256"),
                    Some("ownca") => self.or(reader, &["ownca_digest"], "sha256"),
                    _ => reader.missed(&self.name, self.line, KEYED),
                }
            }
            "luks_device" => {
                // Opening one uses what it was made with.
                let named = self.get(&["cipher"]);
                match named {
                    Some((cipher, line)) => self.disk(reader, cipher, line),
                    None if state == "closed" => {}
                    None => reader.missed(&self.name, self.line, KEYED),
                }
                for name in ["hash", "pbkdf.algorithm"] {
                    if let Some((value, line)) = self.get(&[name]) {
                        self.one(reader, name, value, line);
                    }
                }
            }
            "win_regedit" => {
                let path = self.get(&["path", "key"]).unwrap_or(("", self.line)).0;
                let (name, _) = self.get(&["name", "entry", "value"]).unwrap_or(("", 0));
                let (value, line) = self.get(&["data"]).unwrap_or(("", self.line));
                schannel(reader, path, name, value, line);
            }
            "htpasswd" => self.or(reader, &["hash_scheme", "crypt_scheme"], "apr_md5_crypt"),
            "get_url" | "uri" | "win_get_url" | "win_uri" => {
                if let Some((url, line)) = self.get(&["url"]) {
                    let begin = url.get(..8).unwrap_or_default();
                    if begin.eq_ignore_ascii_case("https://") {
                        reader.tls(&self.name, line);
                        if let Some((value, line)) = self.get(&["validate_certs"]) {
                            reader.setting(&Setting {
                                name: "validate_certs",
                                shown: &format!("{}.validate_certs", self.name),
                                value,
                                line,
                                tls: false,
                                named: false,
                                kind: "",
                                beside: &alone,
                            });
                        }
                    }
                }
                if let Some((name, line)) = self.get(&["checksum_algorithm"]) {
                    self.one(reader, "checksum_algorithm", name, line);
                } else if own == "win_get_url" && self.get(&["checksum"]).is_some() {
                    self.one(reader, "checksum", "sha1", self.line);
                } else if let Some((sum, line)) = self.get(&["checksum"]) {
                    match sum.split_once(':') {
                        Some((name, _)) => self.one(reader, "checksum", name, line),
                        None if sum.is_empty() => {}
                        None => reader.missed("checksum", line, CHOSEN),
                    }
                }
            }
            "get_certificate" => {
                reader.tls(&self.name, self.line);
            }
            "openssl_publickey" | "openssl_privatekey_convert" => {}
            "openssh_cert" => match self.get(&["signature_algorithm"]) {
                Some((value, line)) => self.one(reader, "signature_algorithm", value, line),
                None => reader.missed(&self.name, self.line, KEYED),
            },
            _ => reader.missed(&self.name, self.line, KEYED),
        }
    }

    /// What a setting names, or what the module takes without it.
    fn or(&self, reader: &mut Reader, names: &[&str], default: &str) {
        match self.get(names) {
            Some((value, line)) => self.one(reader, names[0], value, line),
            None => self.one(reader, "", default, self.line),
        }
    }

    fn one(&self, reader: &mut Reader, name: &str, value: &str, line: u32) {
        let shown = match name {
            "" => self.name.clone(),
            name => format!("{}.{name}", self.name),
        };
        // The names that Python's passlib has.
        let plain = value.trim_start_matches("host_");
        let value = match plain {
            "plaintext" => return,
            "apr_md5_crypt" | "md5_crypt" => "MD5",
            "des_crypt" => "DES",
            "ldap_sha1" | "ldap_salted_sha1" => "SHA-1",
            "portable_apache24" | "portable_apache22" | "portable" | "linux_apache24"
            | "linux_apache22" | "linux" | "openbsd" | "netbsd" | "freebsd" => {
                return reader.missed(&shown, line, KEYED);
            }
            _ => plain.strip_suffix("_crypt").unwrap_or(plain),
        };
        match names::algorithms(value) {
            Some(algorithms) => reader.set(&algorithms, &shown, line),
            None if is_open(value) => reader.missed(&shown, line, CHOSEN),
            None => reader.missed(&shown, line, UNKNOWN),
        }
    }

    /// A pair of keys.
    fn key(&self, reader: &mut Reader, kind: &str) {
        let said = self.get(&["type"]);
        let (kind, line) = said.unwrap_or((kind, self.line));
        let is_rsa = kind.eq_ignore_ascii_case("rsa");
        let size = self.get(&["size"]).map(|(size, _)| size);
        let name = match &*low(kind) {
            "rsa" | "dsa" => {
                let size = size.or(is_rsa.then_some("4096"));
                match size {
                    Some(size) if is_open(size) => {
                        self.open(reader, "size", line);
                        kind.to_owned()
                    }
                    Some(size) => format!("{kind}{size}"),
                    None => kind.to_owned(),
                }
            }
            "ecc" => match self.get(&["curve"]) {
                Some((curve, _)) if is_open(curve) => return self.open(reader, "curve", line),
                Some((curve, _)) => curve.to_owned(),
                None => return reader.missed(&self.name, line, UNKNOWN),
            },
            "ecdsa" => match size.unwrap_or("256") {
                size if is_open(size) => return self.open(reader, "size", line),
                size => format!("P-{size}"),
            },
            _ => kind.to_owned(),
        };
        self.one(reader, said.map_or("", |_| "type"), &name, line);
    }

    fn open(&self, reader: &mut Reader, name: &str, line: u32) {
        reader.missed(&format!("{}.{name}", self.name), line, CHOSEN);
    }

    /// `aes-xts-plain64` has two keys, and its size is that of both.
    fn disk(&self, reader: &mut Reader, cipher: &str, line: u32) {
        let mut parts = cipher.split('-');
        let (name, mode) = (parts.next().unwrap_or_default(), parts.next());
        let size = self.get(&["keysize"]).map(|(size, _)| size);
        let size = size.and_then(|size| size.parse::<u32>().ok());
        let size = match mode {
            Some("xts") => size.map(|size| size / 2),
            _ => size,
        };
        let full = match (mode, size) {
            (Some(mode), Some(size)) => format!("{name}-{size}-{mode}"),
            (Some(mode), None) => format!("{name}-{mode}"),
            _ => name.to_owned(),
        };
        self.one(reader, "cipher", &full, line);
    }
}
