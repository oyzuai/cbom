//! Shell scripts, and commands wherever they are written. A script says which
//! programs it runs and with which options. What those do by themselves is only
//! known for the ones listed here.

use super::{
    super::{
        address::{is_tls, ADDRESS, HANDED},
        algorithms::ssh,
        algorithms::tls,
        checks::{self, Checks, ADDRESS_UNCHECKED},
        Evidence, Finding,
    },
    java,
    meaning::{
        alone, is_crypto, is_open, is_place, low, names_any, CipherList, Reader, Setting,
        SshChoice, BROKEN, CHOSEN, KEYED, LEFT, OPEN, OPEN_NAMED, RUNS, TOO_MUCH, UNKNOWN,
    },
    names::{self, Algorithms},
    powershell::{shell_of_windows, windows},
    web, Format,
};
use std::collections::{HashMap, HashSet};

/// Commands in commands.
const MAX_DEEP: usize = 50;
/// Variables that are kept to see whether they are addresses.
const MAX_ADDRESSES: usize = 10_000;

pub(super) fn read(reader: &mut Reader, text: &str) {
    if reader.file.budget.spend(text.len()).is_none() {
        return reader.missed("", 1, TOO_MUCH);
    }
    let mut script = Script {
        text,
        at: 0,
        line: 1,
        commands: Vec::new(),
        waiting: Vec::new(),
        addresses: HashMap::new(),
    };
    if let Err(line) = script.until(None, 0) {
        reader.missed("", line, BROKEN);
    }
    let own: HashSet<String> = script
        .commands
        .iter()
        .filter(|command| command.is_function)
        .filter_map(|command| command.words.first().cloned())
        .collect();
    for (position, mut command) in script.commands.into_iter().enumerate() {
        command.position = position + 1;
        let name = command.words.first();
        if !name.is_some_and(|name| own.contains(name)) {
            run(reader, &command);
            continue;
        }
        // `retry openssl md5 x`, with a function that runs what it is given.
        let is_message = MESSAGES.contains(&command.words[0].trim_start_matches('_'));
        if command.words.get(1).is_some_and(|word| is_program(word)) && !is_message {
            run(
                reader,
                &Command {
                    words: command.words[1..].to_vec(),
                    ..command
                },
            );
        }
    }
}

/// A command as a list of words, such as in a manifest of Kubernetes.
pub(super) fn command(reader: &mut Reader, words: Vec<String>, line: u32) {
    if let [whole] = &words[..] {
        if whole.contains([' ', '\n']) && !whole.starts_with("--") {
            return super::embedded(reader, "command", whole, line, false, Some(Format::Shell));
        }
    }
    run(
        reader,
        &Command {
            words,
            line,
            is_list: true,
            ..Command::default()
        },
    );
}

/// A command as a list of words that other code starts.
pub(super) fn started(reader: &mut Reader, words: Vec<String>, is_all: bool, is_fed: bool) {
    let work = words.iter().map(|word| 16 * (word.len() + 1)).sum();
    if reader.file.budget.spend(work).is_none() {
        return reader.missed("", 1, TOO_MUCH);
    }
    let name = words.first().map_or("", String::as_str);
    let name = name.rsplit('/').next().unwrap_or(name);
    let is_told = !name.is_empty() && !is_open(name);
    if !is_told || !is_all && !PLAIN.contains(&name) {
        reader.missed(&shown(name, &[]), 1, RUNS);
    }
    let command = Command {
        is_list: !is_told,
        words,
        line: 1,
        is_fed,
        ..Command::default()
    };
    run(reader, &command);
}

/// A program that a script of another kind runs.
pub(super) fn program(reader: &mut Reader, words: Vec<String>, line: u32) {
    run(
        reader,
        &Command {
            words,
            line,
            ..Command::default()
        },
    );
}

#[derive(Default)]
struct Command {
    words: Vec<String>,
    line: u32,
    position: usize,
    /// `NAME=value` in front of it, or alone.
    sets: Vec<(String, String)>,
    /// Where its output goes, if that is a file.
    target: Option<String>,
    /// Text for it from within the script, and the line where that begins.
    input: Option<(String, u32)>,
    /// Another command reads what it writes.
    is_piped: bool,
    /// It reads what another writes.
    is_fed: bool,
    /// The file that it reads.
    from: Option<String>,
    is_function: bool,
    /// It is not from a script, and can be the arguments of another program.
    is_list: bool,
}

struct Script<'t> {
    text: &'t str,
    at: usize,
    line: u32,
    commands: Vec<Command>,
    /// Texts that begin in the next line: the word that ends each, whether tabs
    /// before it count, whether values are put in, and whose they are.
    waiting: Vec<(String, bool, bool, usize)>,
    /// Variables so far, and whether each only had addresses with TLS.
    addresses: HashMap<String, bool>,
}

/// The line where it can't be read any more.
type Read<T> = Result<T, u32>;

impl Script<'_> {
    fn peek(&self) -> Option<char> {
        self.text[self.at..].chars().next()
    }

    fn next(&mut self) -> Option<char> {
        let letter = self.peek()?;
        self.at += letter.len_utf8();
        self.line += u32::from(letter == '\n');
        Some(letter)
    }

    fn takes(&mut self, text: &str) -> bool {
        let is_next = self.text[self.at..].starts_with(text);
        if is_next {
            self.at += text.len();
        }
        is_next
    }

    /// Commands up to the end, or to the bracket that ends them.
    fn until(&mut self, end: Option<char>, deep: usize) -> Read<()> {
        if deep > MAX_DEEP {
            return Err(self.line);
        }
        let begun = self.line;
        // Commands within this one are done first, so its place is kept for it.
        let mut now = Command::default();
        loop {
            let Some(letter) = self.peek() else {
                self.done(&mut now);
                return if end.is_some() { Err(begun) } else { Ok(()) };
            };
            match letter {
                _ if Some(letter) == end => {
                    self.next();
                    self.done(&mut now);
                    return Ok(());
                }
                '\n' => {
                    self.next();
                    // `curl a |`, with the next command in the next line.
                    let is_fed = now.is_fed && now.words.is_empty() && now.sets.is_empty();
                    self.done(&mut now);
                    now.is_fed = is_fed;
                    self.documents()?;
                }
                '\\' if self.text[self.at..].starts_with("\\\n")
                    || self.text[self.at..].starts_with("\\\r\n") =>
                {
                    while self.next() != Some('\n') {}
                }
                ' ' | '\t' | '\r' => {
                    self.next();
                }
                '#' => {
                    while self.peek().is_some_and(|letter| letter != '\n') {
                        self.next();
                    }
                }
                ';' | '&' | '|' => {
                    self.next();
                    if letter == '&' && self.peek() == Some('>') {
                        continue;
                    }
                    now.is_piped = letter == '|' && self.peek() != Some('|');
                    self.takes("|");
                    self.takes("&");
                    let is_fed = now.is_piped;
                    self.done(&mut now);
                    now.is_fed = is_fed;
                }
                '(' => {
                    self.next();
                    if self.takes(")") {
                        now.is_function = true;
                        self.done(&mut now);
                    } else if self.takes("(") {
                        self.sum()?;
                    } else {
                        self.done(&mut now);
                        self.until(Some(')'), deep + 1)?;
                    }
                }
                // The end of a pattern in `case`.
                ')' => {
                    self.next();
                    now = Command::default();
                }
                '<' | '>' => self.redirect(&mut now, deep)?,
                _ => {
                    let line = self.line;
                    let word = self.word(deep)?;
                    if now.words.is_empty() && now.sets.is_empty() {
                        now.line = line;
                    }
                    self.add(&mut now, word);
                }
            }
        }
    }

    fn add(&mut self, now: &mut Command, word: String) {
        const WORDS: &[&str] = &[
            "if", "then", "else", "elif", "fi", "do", "done", "while", "until", "!", "{", "}",
            "time", "function", "esac",
        ];
        if now.words.is_empty() {
            if WORDS.contains(&word.as_str()) {
                now.is_function |= word == "function";
                return;
            }
            if let Some((name, value)) = word.split_once('=') {
                let name = name.trim_end_matches('+');
                if is_variable(name) {
                    self.remember(&word);
                    now.sets.push((name.to_owned(), value.to_owned()));
                    return;
                }
            }
        }
        // `function name { ...; }`
        if now.is_function && now.words.len() == 1 && word == "{" {
            return self.done(now);
        }
        const SETS: &[&str] = &["export", "local", "readonly", "declare", "typeset"];
        if now
            .words
            .first()
            .is_some_and(|name| SETS.contains(&name.as_str()))
        {
            self.remember(&word);
        }
        now.words.push(word);
    }

    /// `URL="https://a/$VERSION"`
    fn remember(&mut self, word: &str) {
        let Some((name, value)) = word.split_once('=') else {
            return;
        };
        let is_added = name.ends_with('+');
        let is_tls = is_added || is_tls(value.as_bytes());
        let name = name.trim_end_matches('+');
        if let Some(known) = self.addresses.get_mut(name) {
            *known &= is_tls;
        } else if self.addresses.len() < MAX_ADDRESSES && name.len() <= super::super::MAX_NAME {
            self.addresses.insert(name.to_owned(), is_tls && !is_added);
        }
    }

    /// Puts down what a variable is, as far as it is known.
    fn variable(&self, text: &str, out: &mut String) {
        let is_part = |c: char| c.is_ascii_alphanumeric() || c == '_';
        let end = text.find(|c| !is_part(c)).unwrap_or(text.len());
        // Something of it that changes its beginning.
        let is_whole = !text[end..].starts_with([':', '#', '/', '+', '-', '[']);
        if out.is_empty() && is_whole && self.addresses.get(&text[..end]) == Some(&true) {
            out.push_str("https://");
        }
        out.push(marked(text));
    }

    fn done(&mut self, now: &mut Command) {
        let done = std::mem::take(now);
        let is_empty = done.words.is_empty() && done.sets.is_empty() && done.input.is_none();
        let next = self.commands.len();
        // A text that follows is for it.
        if !is_empty || self.waiting.iter().any(|(.., of)| *of == next) {
            self.commands.push(done);
        }
    }

    /// `>file`, `<<END`, `<<<text`, `2>&1`.
    fn redirect(&mut self, now: &mut Command, deep: usize) -> Read<()> {
        if self.takes("<<<") {
            self.blanks();
            let line = self.line;
            now.input = Some((self.word(deep)?, line));
        } else if self.takes("<<") {
            let tabs = self.takes("-");
            self.blanks();
            let is_quoted = matches!(self.peek(), Some('\'' | '"' | '\\'));
            let end = self.word(deep)?;
            // Each command in the line has to look at all of them.
            if self.waiting.len() > MAX_DEEP {
                return Err(self.line);
            }
            // The command is put down once its line is over.
            self.waiting
                .push((end, tabs, !is_quoted, self.commands.len()));
        } else if self.takes("<(") || self.takes(">(") {
            self.until(Some(')'), deep + 1)?;
            now.words.push(OPEN.to_string());
        } else {
            let is_out = self.takes(">");
            if !is_out {
                self.takes("<");
            }
            self.takes(">");
            self.takes("|");
            if self.takes("&") {
                self.takes("-");
            }
            self.blanks();
            if self
                .peek()
                .is_some_and(|letter| !"\n;|&()".contains(letter))
            {
                let file = self.word(deep)?;
                if !is_out {
                    now.from = Some(file);
                } else if !file.bytes().all(|byte| byte.is_ascii_digit()) {
                    now.target = Some(file);
                }
            }
        }
        Ok(())
    }

    fn blanks(&mut self) {
        while self.takes(" ") || self.takes("\t") {}
    }

    /// The texts that were announced in the line before.
    fn documents(&mut self) -> Read<()> {
        for (end, tabs, is_filled, of) in std::mem::take(&mut self.waiting) {
            let begun = self.line;
            let start = self.at;
            let stop = loop {
                if self.at >= self.text.len() {
                    return Err(begun);
                }
                let rest = &self.text[self.at..];
                let row = &rest[..rest.find('\n').unwrap_or(rest.len())];
                let at = self.at;
                self.at += (row.len() + 1).min(rest.len());
                self.line += 1;
                let row = row.trim_end_matches('\r');
                let row = if tabs {
                    row.trim_start_matches('\t')
                } else {
                    row
                };
                if row == end {
                    break at;
                }
            };
            let text = &self.text[start..stop];
            let text = match is_filled {
                true => filled(text),
                false => text.to_owned(),
            };
            let text = match tabs {
                true => text
                    .lines()
                    .map(|row| row.trim_start_matches('\t').to_owned() + "\n")
                    .collect(),
                false => text,
            };
            if let Some(command) = self.commands.get_mut(of) {
                command.input = Some((text, begun));
            }
        }
        Ok(())
    }

    fn word(&mut self, deep: usize) -> Read<String> {
        if deep > MAX_DEEP {
            return Err(self.line);
        }
        let mut out = String::new();
        while let Some(letter) = self.peek() {
            match letter {
                ' ' | '\t' | '\r' | '\n' | ';' | '|' | '&' | '<' | '>' | ')' => break,
                // `f()` and patterns like `@(a|b)`.
                '(' if out.ends_with(['=', '@', '?', '*', '+', '!']) => {
                    self.next();
                    self.list(&mut out, deep)?;
                }
                '(' => break,
                '\'' => {
                    self.next();
                    let begun = self.line;
                    loop {
                        match self.next().ok_or(begun)? {
                            '\'' => break,
                            letter => out.push(letter),
                        }
                    }
                }
                '"' => {
                    self.next();
                    let begun = self.line;
                    loop {
                        match self.peek().ok_or(begun)? {
                            '"' => break,
                            '\\' => {
                                self.next();
                                match self.next().ok_or(begun)? {
                                    '\n' => {}
                                    letter @ ('"' | '\\' | '$' | '`') => out.push(letter),
                                    letter => out.extend(['\\', letter]),
                                }
                            }
                            '$' | '`' => self.value(&mut out, deep)?,
                            letter => {
                                self.next();
                                out.push(letter);
                            }
                        }
                    }
                    self.next();
                }
                '\\' => {
                    self.next();
                    if self.takes("\r\n") {
                        self.line += 1;
                    } else if let Some(letter) = self.next().filter(|letter| *letter != '\n') {
                        out.push(letter);
                    }
                }
                '$' | '`' => self.value(&mut out, deep)?,
                _ => {
                    self.next();
                    out.push(letter);
                }
            }
        }
        Ok(out)
    }

    /// `NAME=(a b)`: words, as one text.
    fn list(&mut self, out: &mut String, deep: usize) -> Read<()> {
        let begun = self.line;
        loop {
            match self.peek().ok_or(begun)? {
                ')' => {
                    self.next();
                    return Ok(());
                }
                ' ' | '\t' | '\r' | '\n' | '|' | ';' | '&' | '<' | '>' => {
                    self.next();
                    if !out.ends_with(' ') {
                        out.push(' ');
                    }
                }
                '#' => {
                    while self.peek().is_some_and(|letter| letter != '\n') {
                        self.next();
                    }
                }
                '(' => {
                    self.next();
                }
                _ => {
                    let word = self.word(deep + 1)?;
                    out.push_str(&word);
                }
            }
        }
    }

    /// Goes past `$((1 + 2))`, behind both its first brackets.
    fn sum(&mut self) -> Read<()> {
        let begun = self.line;
        let mut deep = 2;
        while deep > 0 {
            match self.next().ok_or(begun)? {
                '(' => deep += 1,
                ')' => deep -= 1,
                _ => {}
            }
        }
        Ok(())
    }

    /// At `$` or a backtick: what a variable or command puts here.
    fn value(&mut self, out: &mut String, deep: usize) -> Read<()> {
        let begun = self.line;
        if self.takes("`") {
            let mut inner = String::new();
            loop {
                match self.next().ok_or(begun)? {
                    '`' => break,
                    '\\' => inner.extend(self.next()),
                    letter => inner.push(letter),
                }
            }
            let mut script = Script {
                text: &inner,
                at: 0,
                line: begun,
                commands: Vec::new(),
                waiting: Vec::new(),
                addresses: HashMap::new(),
            };
            if deep > MAX_DEEP {
                return Err(begun);
            }
            script.until(None, deep + 1)?;
            self.within(script.commands);
            out.push(OPEN);
            return Ok(());
        }
        self.next();
        if self.takes("((") {
            self.sum()?;
            out.push(OPEN);
        } else if self.takes("(") {
            let waiting = std::mem::take(&mut self.waiting);
            let first = self.commands.len();
            self.until(Some(')'), deep + 1)?;
            // Those of the line around it are for a command further on now.
            let more = self.commands.len() - first;
            self.waiting = waiting;
            for (.., of) in &mut self.waiting {
                *of += more;
            }
            out.push(OPEN);
        } else if self.takes("{") {
            let start = self.at;
            let mut open = 1;
            while open > 0 {
                match self.next().ok_or(begun)? {
                    '{' => open += 1,
                    '}' => open -= 1,
                    '\\' => {
                        self.next();
                    }
                    _ => {}
                }
            }
            self.variable(&self.text[start..self.at - 1], out);
        } else if self.peek() == Some('\'') {
            // The word goes on with a text in quotes.
        } else {
            let rest = &self.text[self.at..];
            let is_part = |c: char| c.is_ascii_alphanumeric() || c == '_';
            let mut end = rest.find(|c| !is_part(c)).unwrap_or(rest.len());
            if end == 0 {
                match self.peek() {
                    Some(sign @ ('@' | '*' | '#' | '?' | '!' | '-' | '$')) => {
                        end = sign.len_utf8();
                    }
                    _ => {
                        out.push('$');
                        return Ok(());
                    }
                }
            }
            self.variable(&rest[..end], out);
            self.at += end;
        }
        Ok(())
    }

    fn within(&mut self, commands: Vec<Command>) {
        for (.., of) in &mut self.waiting {
            *of += commands.len();
        }
        self.commands.extend(commands);
    }
}

fn marked(name: &str) -> char {
    match is_crypto(name) {
        true => OPEN_NAMED,
        false => OPEN,
    }
}

fn is_variable(name: &str) -> bool {
    let name = name.split('[').next().unwrap_or(name);
    name.starts_with(|c: char| c.is_ascii_alphabetic() || c == '_')
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Text with a mark for each value that the shell puts into it.
fn filled(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(at) = rest.find(['$', '\\', '`']) {
        out.push_str(&rest[..at]);
        let sign = rest.as_bytes()[at];
        rest = &rest[at + 1..];
        match sign {
            b'\\' => {
                if !rest.starts_with(['$', '`', '\\']) {
                    out.push('\\');
                } else {
                    out.push_str(&rest[..1]);
                    rest = &rest[1..];
                }
            }
            b'`' => {
                let end = rest.find('`').unwrap_or(rest.len());
                out.push(marked(&rest[..end]));
                rest = rest.get(end + 1..).unwrap_or_default();
            }
            _ => {
                let closing = match rest.as_bytes().first() {
                    Some(b'{') => '}',
                    Some(b'(') => ')',
                    _ => {
                        let is_part = |c: char| c.is_ascii_alphanumeric() || c == '_';
                        let end = rest.find(|c| !is_part(c)).unwrap_or(rest.len());
                        out.push(if end == 0 { '$' } else { marked(&rest[..end]) });
                        rest = &rest[end..];
                        continue;
                    }
                };
                let end = rest.find(closing).unwrap_or(rest.len());
                out.push(marked(&rest[..end]));
                rest = rest.get(end + 1..).unwrap_or_default();
            }
        }
    }
    out.push_str(rest);
    out
}

/// Programs that only run another one, which follows in the words after.
const RUNNERS: &[&str] = &[
    "sudo",
    "doas",
    "env",
    "exec",
    "nohup",
    "command",
    "nice",
    "xargs",
    "time",
    "busybox",
    "timeout",
    "chroot",
    "stdbuf",
    "ionice",
    "gosu",
    "su-exec",
    "tini",
    "dumb-init",
    "builtin",
];

/// Programs that do nothing with an algorithm that is named to them.
const PLAIN: &[&str] = &[
    "apk",
    "apt",
    "apt-get",
    "basename",
    "brew",
    "cat",
    "cd",
    "chgrp",
    "chmod",
    "chown",
    "choco",
    "cp",
    "cut",
    "declare",
    "diff",
    "dirname",
    "dnf",
    "docker-php-ext-install",
    "du",
    "egrep",
    "exit",
    "expr",
    "fgrep",
    "file",
    "gem",
    "grep",
    "groupadd",
    "head",
    "install",
    "jq",
    "kill",
    "ldconfig",
    "ln",
    "local",
    "ls",
    "mkdir",
    "mktemp",
    "microdnf",
    "mv",
    "npm",
    "pacman",
    "pip",
    "pip3",
    "pnpm",
    "printenv",
    "ps",
    "read",
    "readlink",
    "readonly",
    "realpath",
    "return",
    "rm",
    "rmdir",
    "set",
    "shift",
    "sleep",
    "sort",
    "stat",
    "tail",
    "tar",
    "tdnf",
    "test",
    "touch",
    "tr",
    "type",
    "typeset",
    "umask",
    "uniq",
    "unset",
    "unzip",
    "update-ca-certificates",
    "useradd",
    "wc",
    "which",
    "yarn",
    "yq",
    "yum",
    "zypper",
    "[",
    "[[",
    "gpgconf",
    "gpg-agent",
    ":",
    "case",
    "for",
    "in",
    "true",
    "false",
    "poetry",
    "conda",
    "rpm",
    "dpkg",
];

/// What scripts call their functions that only tell a person something.
const MESSAGES: &[&str] = &[
    "debug", "die", "err", "error", "fail", "fatal", "info", "log", "msg", "notice", "skip",
    "trace", "verbose", "warn", "warning",
];

/// Programs for one algorithm.
const TOOLS: &[(&str, &str)] = &[
    ("md5sum", "MD5"),
    ("md5", "MD5"),
    ("sha1sum", "SHA-1"),
    ("sha224sum", "SHA-224"),
    ("sha256sum", "SHA-256"),
    ("sha384sum", "SHA-384"),
    ("sha512sum", "SHA-512"),
    ("sha1", "SHA-1"),
    ("sha256", "SHA-256"),
    ("sha512", "SHA-512"),
    ("sha3sum", "SHA3-224"),
    ("b2sum", "BLAKE2b"),
    ("b3sum", "BLAKE3"),
    ("gmd5sum", "MD5"),
    ("gsha256sum", "SHA-256"),
];

const SHELLS: &[&str] = &["sh", "bash", "dash", "ash", "zsh", "ksh"];

/// Whether this is a program that is known here, so that whatever is in front of
/// it only runs it.
pub(super) fn is_program(word: &str) -> bool {
    let name = word.rsplit('/').next().unwrap_or(word);
    const MORE: &[&str] = &[
        "openssl",
        "ssh-keygen",
        "ssh",
        "scp",
        "sftp",
        "gpg",
        "gpg2",
        "codesign",
        "minisign",
        "jarsigner",
        "cosign",
        "keytool",
        "java",
        "java.exe",
        "cryptsetup",
        "htpasswd",
        "shasum",
        "curl",
        "wget",
        "find",
        "eval",
        "psql",
        "mysql",
    ];
    [MORE, SHELLS, RUNNERS, PLAIN]
        .iter()
        .any(|all| all.contains(&name))
        || TOOLS.iter().any(|(tool, _)| *tool == name)
}

/// Only what a variable or another command gives.
fn is_only_open(word: &str) -> bool {
    !word.is_empty() && word.chars().all(|c| matches!(c, OPEN | OPEN_NAMED))
}

/// A script that is run or read by its path, which is looked for at the end.
fn script(reader: &mut Reader, call: &Call, path: &str) {
    const SYSTEM: &[&str] = &["/etc/os-release", "/usr/lib/os-release", "/etc/lsb-release"];
    // They only set what the system is called.
    if SYSTEM.contains(&path) || path == "/dev/null" {
        return;
    }
    let name = path.rsplit('/').next().unwrap_or(path);
    if name.is_empty() || is_open(name) || path.starts_with("/dev/") {
        return call.missed(reader, RUNS);
    }
    let place = format!("{}:{}", reader.file.path, reader.at(call.line));
    reader.into.needs(name, super::super::NO_SCRIPT, place);
}

/// `sh -c text`, `sh file`, and what a shell reads where it has neither.
fn shell(reader: &mut Reader, command: &Command, call: &Call) {
    let has_text =
        |word: &String| word.starts_with('-') && !word.starts_with("--") && word.ends_with('c');
    if let Some(at) = call.words.iter().position(has_text) {
        if let Some(text) = call.words.get(at + 1) {
            super::embedded(
                reader,
                call.name,
                text,
                call.line,
                false,
                Some(Format::Shell),
            );
        }
        return;
    }
    if call.name == "su" {
        return;
    }
    let mut words = call.words.iter();
    let file = loop {
        match words.next().map(String::as_str) {
            // What follows is for the script that it reads.
            Some("-s") | None => break None,
            // They have a name behind them.
            Some("-o" | "+o" | "-O" | "+O" | "--rcfile" | "--init-file") => {
                words.next();
            }
            Some(word) if word.starts_with(['-', '+']) => {}
            Some(word) => break Some(word),
        }
    };
    match file.or(command.from.as_deref()) {
        Some(file) => script(reader, call, file),
        None if command.is_fed && command.input.is_none() => call.missed(reader, RUNS),
        None => {}
    }
}

/// `find . -exec md5sum {} \;`
fn find(reader: &mut Reader, call: &Call) {
    let mut rest = call.words;
    let mut position = 0;
    let starts = |word: &String| matches!(word.as_str(), "-exec" | "-execdir" | "-ok" | "-okdir");
    while let Some(at) = rest.iter().position(starts) {
        rest = &rest[at + 1..];
        let ends = |word: &String| word == ";" || word == "+";
        let end = rest.iter().position(ends).unwrap_or(rest.len());
        if reader.depth >= super::MAX_DEPTH {
            return call.missed(reader, TOO_MUCH);
        }
        reader.depth += 1;
        position += 1;
        run(
            reader,
            &Command {
                words: rest[..end].to_vec(),
                line: call.line,
                position,
                ..Command::default()
            },
        );
        reader.depth -= 1;
        rest = &rest[end..];
    }
}

type SshOption<'a> = (char, &'a str);

/// Read the client options and separate the command sent to the destination.
fn ssh_arguments(
    mut words: &[String],
    autossh: bool,
) -> (Vec<SshOption<'_>>, &[String], Option<&'static str>) {
    let mut options = Vec::new();
    let mut destination = false;
    let mut terminated = false;
    let mut boundary_open = false;
    let mut remote_hint = None;
    let mut problem = None;
    let last_option = words
        .iter()
        .rev()
        .position(|word| word.len() > 1 && word != "--" && word.starts_with('-'));
    'arguments: while let Some((word, rest)) = words.split_first() {
        if !terminated && word == "--" {
            terminated = true;
        } else if let Some(flags) = word
            .strip_prefix('-')
            .filter(|flags| !terminated && !flags.is_empty())
        {
            words = rest;
            for (at, flag) in flags.char_indices() {
                if "BDEFIJLOPQRSWbceilmopw".contains(flag) || autossh && flag == 'M' {
                    let attached = &flags[at + flag.len_utf8()..];
                    let value = if attached.is_empty() {
                        let Some((value, tail)) = words.split_first() else {
                            problem = Some(BROKEN);
                            break 'arguments;
                        };
                        words = tail;
                        value.as_str()
                    } else {
                        attached
                    };
                    if matches!(flag, 'c' | 'J' | 'm' | 'o') {
                        options.push((flag, value));
                    }
                    break;
                }
                if !"1246ACGKMNTVXYZafgknqstvxy".contains(flag) {
                    problem = Some(UNKNOWN);
                    break 'arguments;
                }
            }
            continue;
        } else if !terminated
            && word.starts_with([OPEN, OPEN_NAMED])
            && last_option.is_some_and(|at| at < rest.len())
        {
            boundary_open = true;
            if !destination
                && remote_hint.is_none()
                && rest
                    .first()
                    .is_some_and(|arg| !arg.starts_with(['-', OPEN, OPEN_NAMED]))
            {
                remote_hint = Some(rest);
            }
        } else if destination {
            break;
        } else {
            destination = true;
        }
        words = rest;
    }
    if boundary_open {
        (options, remote_hint.unwrap_or_default(), Some(CHOSEN))
    } else {
        let remote = if problem.is_some() { &[][..] } else { words };
        (options, remote, problem)
    }
}

fn run(reader: &mut Reader, command: &Command) {
    let line = command.line;
    for (name, value) in &command.sets {
        set(reader, name, value, line);
    }
    // `java -Dhttps.protocols=TLSv1.2`, and all that start it.
    let mut others = Vec::new();
    if command
        .words
        .iter()
        .any(|word| java::option(word).is_some())
    {
        for word in &command.words {
            match java::option(word) {
                Some((name, value)) => java::property(reader, name, value, line),
                None => others.push(word.clone()),
            }
        }
    }
    let mut words = match others.is_empty() {
        true => &command.words[..],
        false => &others[..],
    };
    let mut name = "";
    let mut is_fed = false;
    // The arguments in a manifest are for the program of the image.
    while let Some((first, rest)) = words
        .split_first()
        .filter(|(first, _)| !first.starts_with('-'))
    {
        name = first.rsplit('/').next().unwrap_or(first);
        words = rest;
        is_fed |= name == "xargs";
        // `$SUDO openssl md5 x`
        if is_only_open(first) && rest.first().is_some_and(|next| is_program(next)) {
            continue;
        }
        if !RUNNERS.contains(&name) {
            break;
        }
        // The options and settings of the one that runs it.
        let of = name;
        while let Some(word) = words.first() {
            let takes = match of {
                "sudo" | "xargs" | "gosu" | "nice" | "doas" => {
                    ["-u", "-g", "-n", "-I", "-P", "-L", "-d", "-s"].contains(&word.as_str())
                        && of != "gosu"
                }
                _ => false,
            };
            if let Some((name, value)) = word.split_once('=').filter(|(name, _)| is_variable(name))
            {
                set(reader, name, value, line);
            } else if !word.starts_with('-') && !word.starts_with(|c: char| c.is_ascii_digit()) {
                break;
            }
            words = &words[(1 + usize::from(takes)).min(words.len())..];
        }
        if of == "gosu" || of == "su-exec" || of == "chroot" {
            words = &words[1.min(words.len())..];
        }
    }
    let call = Call {
        name,
        words,
        line,
        shown: shown(name, words),
    };
    if let Some((input, start)) = &command.input {
        given(reader, command, &call, input, *start);
    }
    // Texts that are run have a depth, and this one is put together again.
    let all = |reader: &mut Reader, words: &[String]| {
        let text = words.join(" ");
        if !text.trim().is_empty() {
            super::embedded(reader, name, &text, line, false, Some(Format::Shell));
        }
    };
    if matches!(
        name,
        "ssh" | "autossh" | "scp" | "sftp" | "ssh-copy-id" | "ssh-keyscan"
    ) {
        let read = |reader: &mut Reader| {
            connects(reader, &call, is_fed);
            let remote = connect(reader, &call);
            all(reader, remote);
        };
        if command.position == 0 {
            read(reader);
        } else {
            reader.at_setting(format!("command {}", command.position), read);
        }
        return;
    }
    connects(reader, &call, is_fed);
    match name {
        _ if is_only_open(name) && !command.is_list => {
            call.missed(reader, RUNS);
            other(reader, &call);
        }
        "eval" => all(reader, words),
        "trap" if !call.first().is_some_and(|word| word.starts_with('-')) => {
            all(reader, &words[..1.min(words.len())]);
        }
        "trap" => {}
        "find" if command.position != 0 => reader
            .at_setting(format!("command {}", command.position), |reader| {
                find(reader, &call)
            }),
        "find" => find(reader, &call),
        "." | "source" => {
            if let Some(path) = call.first() {
                script(reader, &call, path);
            }
        }
        "cosign"
            if matches!(
                call.first(),
                Some("sign" | "sign-blob" | "attest" | "attest-blob")
            ) =>
        {
            call.missed(reader, SIGNING_KEY);
        }
        "jarsigner" if !call.has(&["-verify", "-help", "--help"]) && !words.is_empty() => {
            if let Some(algorithm) = call.after(&["-sigalg"]) {
                call.uses(reader, algorithm, Some("sign"));
            } else {
                call.missed(reader, SIGNING_KEY)
            }
            for option in ["-digestalg", "-tsadigestalg"] {
                if let Some(digest) = call.after(&[option]) {
                    call.uses(reader, digest, None)
                }
            }
        }
        "codesign" if call.has(&["-s", "--sign"]) || call.after(&["--sign"]).is_some() => {
            if let Some(digests) = call.after(&["--digest-algorithm"]) {
                for digest in digests.split(',') {
                    call.uses(reader, digest, None)
                }
            }
            if call.after(&["-s", "--sign"]) == Some("-") {
                call.missed(
                    reader,
                    "makes an ad hoc code signature without a signing identity",
                );
            } else {
                call.missed(reader, SIGNING_KEY)
            }
        }
        "minisign" if call.has(&["-S"]) => call.uses(reader, "Ed25519", Some("sign")),
        "openssl" => openssl(reader, &call),
        "ssh-keygen" => ssh_keygen(reader, &call),
        "gpg" | "gpg2" => gpg(reader, &call),
        "keytool" => keytool(reader, &call),
        "java" | "java.exe" => {
            java::arguments::references(reader, words, line);
            other(reader, &call);
        }
        "cryptsetup" => cryptsetup(reader, &call),
        "htpasswd" => htpasswd(reader, &call),
        "shasum" => {
            let bits = call.after(&["-a", "--algorithm"]).unwrap_or("1");
            call.uses(reader, &format!("sha{bits}"), None);
        }
        "curl" | "wget" => download(reader, &call),
        "su" => shell(reader, command, &call),
        _ if SHELLS.contains(&name) => shell(reader, command, &call),
        "psql" | "mysql" | "sqlite3" | "sqlcmd" => {
            let text = call.after(&["-c", "--command", "-e", "--execute", "-Q", "-q"]);
            if let Some(text) = text {
                super::embedded(reader, name, text, line, false, Some(Format::Sql));
            }
            // The connection has settings of its own.
            for word in words.iter().filter(|word| Some(word.as_str()) != text) {
                if let Some((_, value)) = word.split_once("sslmode=") {
                    let end = value.find(['&', ' ']).unwrap_or(value.len());
                    set(reader, "sslmode", &value[..end], line);
                }
            }
        }
        "wg" => {
            if matches!(call.first(), Some("genkey" | "pubkey")) {
                call.uses(reader, "X25519", Some("keygen"));
            }
        }
        "age-keygen" => call.uses(reader, "X25519", Some("keygen")),
        // They only write it somewhere, which matters if that is a file.
        "echo" | "printf" => {
            let is_written = command.target.is_some() || command.is_piped;
            // What a variable has in it was told where that was set.
            let is_known = |word: &String| match command.target {
                Some(_) => is_crypto(word),
                None => is_crypto(&word.replace(OPEN_NAMED, "")),
            };
            if is_written && words.iter().any(is_known) {
                let target = command.target.as_deref().unwrap_or_default();
                let text = words.join(" ");
                if !target.starts_with("/dev/") && !target.contains("GITHUB_OUTPUT") {
                    super::embedded(reader, target, &format!("{text}\n"), line, true, None);
                }
            }
        }
        "export" | "ENV" | "ARG" => {
            for word in words {
                if let Some((name, value)) = word.split_once('=') {
                    set(reader, name, value, line);
                }
            }
        }
        "powershell" | "pwsh" | "powershell.exe" | "pwsh.exe" => {
            shell_of_windows(reader, words, line);
        }
        _ if PLAIN.contains(&name) => {}
        _ if windows(
            reader,
            name.trim_end_matches(".exe"),
            &call.shown,
            words,
            line,
        ) => {}
        _ => {
            if let Some((_, algorithm)) = TOOLS.iter().find(|(tool, _)| *tool == name) {
                return call.uses(reader, algorithm, None);
            }
            if name.ends_with(".sh") && !command.is_list {
                script(reader, &call, name);
            }
            other(reader, &call);
        }
    }
}

pub(super) fn set(reader: &mut Reader, name: &str, value: &str, line: u32) {
    if value.contains('\n') {
        return super::embedded(reader, name, value, line, false, None);
    }
    reader.setting(&Setting {
        name,
        shown: name,
        value,
        line,
        tls: false,
        named: false,
        kind: "",
        beside: &alone,
    });
}

/// Text that a script gives to a command, or writes to a file through one.
fn given(reader: &mut Reader, command: &Command, call: &Call, input: &str, start: u32) {
    // A password, or what a hash is made of.
    let is_data = TOOLS.iter().any(|(tool, _)| *tool == call.name)
        || matches!(
            call.name,
            "openssl" | "gpg" | "gpg2" | "shasum" | "ssh-add" | "docker"
        );
    if is_data && !is_crypto(&input.replace(OPEN_NAMED, "")) {
        return;
    }
    let format = match call.name {
        "sh" | "bash" | "dash" | "ash" | "zsh" | "ksh" | "ssh" => Some(Format::Shell),
        "psql" | "mysql" | "sqlite3" | "sqlcmd" => Some(Format::Sql),
        "kubectl" | "oc" => Some(Format::Yaml),
        _ => None,
    };
    let file = match call.name {
        "tee" => call.words.iter().rfind(|word| !word.starts_with('-')),
        _ => command.target.as_ref(),
    };
    let name = file.map_or("", String::as_str);
    super::embedded(reader, name, input, start, false, format);
}

/// A program that isn't known. Its options can still say what they are for.
fn other(reader: &mut Reader, call: &Call) {
    let line = call.line;
    let mut words = call.words.iter().peekable();
    let is_message = MESSAGES.contains(&call.name.trim_start_matches('_'));
    if names_any(call.name) && !is_place("", call.name) {
        reader.missed(&call.shown, line, UNKNOWN);
    }
    while let Some(word) = words.next() {
        let option = word.trim_start_matches('-');
        let (name, value) = match option.split_once('=') {
            Some((name, value)) => (name, value),
            None if word.starts_with('-') => {
                let next = words.next_if(|next| !next.starts_with('-'));
                (option, next.map_or("", String::as_str))
            }
            None => {
                // `helm --set tls.minVersion=1.2` was told before.
                // A command for a database, or a whole file, as one word.
                if word.contains([' ', '\n']) && super::told(word).is_some() {
                    super::embedded(reader, &call.shown, word, line, false, None);
                    continue;
                }
                if is_crypto(word) && !is_place("", word) && !is_message {
                    reader.missed(
                        &call.shown,
                        line,
                        if is_open(word) { CHOSEN } else { UNKNOWN },
                    );
                }
                continue;
            }
        };
        if name == "set" || name == "e" || name == "env" || name == "build-arg" {
            if let Some((name, value)) = value.split_once('=') {
                set(reader, name, value, line);
                continue;
            }
        }
        if value.is_empty() {
            if names_any(name) {
                reader.missed(&call.shown, line, UNKNOWN);
            }
            continue;
        }
        // The name of a file or of a key.
        if matches!(name, "I" | "f" | "o" | "n" | "C") && !value.contains([' ', '\n']) {
            continue;
        }
        // `-pPASSWORD` is one word for the programs of MySQL.
        let is_long = word.starts_with("--") || !name.bytes().any(|byte| byte.is_ascii_digit());
        if !is_long && name.len() > 2 {
            if is_crypto(name) || is_crypto(value) {
                reader.missed(&call.shown, line, UNKNOWN);
            }
            continue;
        }
        let shown = match is_name(name) {
            true => format!("{} --{name}", call.shown),
            false => call.shown.clone(),
        };
        let shown = shown.trim_start();
        if value.contains([' ', '\n']) && super::told(value).is_some() {
            super::embedded(reader, shown, value, line, false, None);
            continue;
        }
        reader.setting(&Setting {
            name,
            shown,
            value,
            line,
            tls: false,
            named: false,
            kind: "",
            beside: &alone,
        });
    }
}

struct Call<'a> {
    name: &'a str,
    words: &'a [String],
    line: u32,
    /// The program, and what it is told to do where it does several things.
    shown: String,
}

/// Whether this can be what a program or an option is called. Anything else may
/// be a password that got there by mistake, and is not repeated.
fn is_name(text: &str) -> bool {
    let fits = |byte: u8| byte.is_ascii_alphanumeric() || b"-_./+:?[]".contains(&byte);
    text.len() <= 60 && text.bytes().all(fits)
}

/// What OpenSSL, WireGuard and `cryptsetup` are told to do.
const VERBS: &[&str] = &[
    "asn1parse",
    "ca",
    "ciphers",
    "cms",
    "crl",
    "crl2pkcs7",
    "dgst",
    "dhparam",
    "dsa",
    "dsaparam",
    "ec",
    "ecparam",
    "enc",
    "gendsa",
    "genkey",
    "genpkey",
    "genrsa",
    "kdf",
    "mac",
    "md5",
    "ocsp",
    "passwd",
    "pkcs12",
    "pkcs7",
    "pkcs8",
    "pkey",
    "pkeyparam",
    "pkeyutl",
    "prime",
    "pubkey",
    "rand",
    "req",
    "rsa",
    "rsautl",
    "s_client",
    "s_server",
    "s_time",
    "sess_id",
    "sha1",
    "sha256",
    "sha384",
    "sha512",
    "smime",
    "speed",
    "spkac",
    "srp",
    "storeutl",
    "ts",
    "verify",
    "version",
    "x509",
    "luksFormat",
    "luksOpen",
    "open",
    "reencrypt",
    "luksAddKey",
    "benchmark",
];

fn shown(name: &str, words: &[String]) -> String {
    let name = name.replace([OPEN, OPEN_NAMED], "?");
    if !is_name(&name) {
        return "a command".to_owned();
    }
    let is_verb = |word: &&String| VERBS.contains(&word.as_str());
    let known = ["openssl", "wg", "cryptsetup"].contains(&&*name);
    match words.first().filter(is_verb).filter(|_| known) {
        Some(verb) => format!("{name} {verb}"),
        None => name,
    }
}

impl<'a> Call<'a> {
    fn first(&self) -> Option<&'a str> {
        self.words.first().map(String::as_str)
    }

    fn has(&self, options: &[&str]) -> bool {
        self.words
            .iter()
            .any(|word| options.contains(&word.as_str()))
    }

    /// The word behind an option, or `--option=word`.
    fn after(&self, options: &[&str]) -> Option<&'a str> {
        self.words.iter().enumerate().find_map(|(at, word)| {
            if options.contains(&word.as_str()) {
                return self.words.get(at + 1).map(String::as_str);
            }
            let (option, value) = word.split_once('=')?;
            options.contains(&option).then_some(value)
        })
    }

    fn found(&self, reader: &mut Reader, algorithms: &Algorithms, function: Option<&'static str>) {
        for algorithm in algorithms {
            // A hash can't be what makes the key or the signature.
            let function = function.filter(|_| algorithm.only_function().is_none());
            reader.found(
                *algorithm,
                function,
                &self.shown,
                self.line,
                Evidence::OwnCall,
            );
        }
    }

    /// An algorithm by a name from the script, or from here.
    fn uses(&self, reader: &mut Reader, name: &str, function: Option<&'static str>) {
        match names::algorithms(name) {
            Some(algorithms) => self.found(reader, &algorithms, function),
            None if is_open(name) => reader.missed(&self.shown, self.line, CHOSEN),
            None => reader.missed(&self.shown, self.line, UNKNOWN),
        }
    }

    fn tls<'r>(&self, reader: &'r mut Reader) -> &'r mut Finding {
        reader.found(tls(), None, &self.shown, self.line, Evidence::OwnCall)
    }

    fn missed(&self, reader: &mut Reader, reason: &'static str) {
        reader.missed(&self.shown, self.line, reason);
    }
}

pub(super) const SIGNING_KEY: &str =
    "requests a signature whose algorithm depends on the signing key or provider";

fn openssl(reader: &mut Reader, call: &Call) {
    let Some((verb, rest)) = call.words.split_first() else {
        return;
    };
    let before = reader.said;
    let mut function = match verb.as_str() {
        "genrsa" | "gendsa" | "genpkey" | "ecparam" | "req" => Some("keygen"),
        "enc" if rest.iter().any(|word| word == "-d") => Some("decrypt"),
        "enc" => Some("encrypt"),
        _ => None,
    };
    if verb == "dgst" {
        if call.has(&["-sign"]) {
            call.missed(reader, SIGNING_KEY)
        }
        for (option, does) in [("-sign", "sign"), ("-verify", "verify")] {
            if rest.iter().any(|word| word == option) {
                function = Some(does);
            }
        }
    }
    match verb.as_str() {
        "s_client" | "s_server" | "s_time" => {
            call.tls(reader);
        }
        "ciphers" => {
            if let Some(list) = rest.iter().find(|word| !word.starts_with('-')) {
                let list = CipherList::of(list);
                reader.cipher_list(&list, &call.shown, call.line, Evidence::OwnCall);
            }
            return;
        }
        "rand" | "version" | "verify" | "prime" | "list" | "help" | "asn1parse" | "errstr"
        | "speed" | "crl2pkcs7" | "rehash" | "base64" => return,
        "genrsa" | "gendsa" | "dhparam" => {
            let name = match verb.as_str() {
                "genrsa" => "RSA",
                "gendsa" => "DSA",
                _ => "DH",
            };
            let bits = rest.iter().rev().find_map(|word| match is_open(word) {
                true => Some(None),
                false => Some(super::super::algorithms::size(word.parse().ok()?)),
            });
            if bits == Some(None) {
                call.missed(reader, CHOSEN);
            }
            let algorithms = names::algorithms(name).unwrap_or_default();
            // Only a size makes new ones. Without it they are read from a file.
            if bits.is_some() || verb != "dhparam" {
                let sized = algorithms.iter().map(|one| one.with(bits.flatten()));
                call.found(reader, &sized.collect(), Some("keygen"));
            }
        }
        "passwd" => {
            for (option, hash) in [("-6", "SHA-512"), ("-5", "SHA-256"), ("-1", "MD5")] {
                if rest.iter().any(|word| word == option) {
                    call.uses(reader, hash, None);
                }
            }
            if rest.iter().any(|word| word == "-apr1") {
                call.uses(reader, "MD5", None);
            }
        }
        _ if is_open(verb) => return call.missed(reader, CHOSEN),
        _ => {
            if let Some(algorithms) = names::algorithms(verb).filter(|_| !is_verb(verb)) {
                call.found(reader, &algorithms, function);
            }
        }
    }
    let mut kind = None;
    let (mut size, mut hmac) = (None, false);
    let mut digests = Vec::new();
    let mut words = rest.iter();
    while let Some(word) = words.next() {
        let Some(option) = word.strip_prefix('-') else {
            continue;
        };
        let option = option.trim_start_matches('-');
        match option {
            "algorithm" | "newkey" | "name" | "pkeyopt" | "md" | "digest" | "keypbe"
            | "certpbe" | "v2" | "v2prf" | "v1" | "cipher" | "ciphersuites" | "groups"
            | "curves" | "sigalgs" | "sigopt" | "macopt" | "mac" | "prf" | "macalg"
            | "pkeyopt_passin" => {
                let Some(value) = words.next() else { break };
                match option {
                    "algorithm" | "newkey" => {
                        let (name, bits) = value.split_once(':').unwrap_or((value, ""));
                        kind = Some(name.to_owned());
                        size = Some(bits.to_owned()).filter(|bits| !bits.is_empty());
                    }
                    "name" if verb == "ecparam" => {
                        kind = Some("EC".to_owned());
                        size = Some(value.clone());
                    }
                    "name" | "pkeyopt_passin" => {}
                    "pkeyopt" | "sigopt" | "macopt" => {
                        let (name, value) = value.split_once(':').unwrap_or((value, ""));
                        match name {
                            "rsa_keygen_bits"
                            | "ec_paramgen_curve"
                            | "group"
                            | "bits"
                            | "dh_paramgen_prime_len" => size = Some(value.to_owned()),
                            "rsa_padding_mode" => {
                                let name = match value {
                                    "pss" => "RSASSA_PSS",
                                    "oaep" => "RSAES_OAEP",
                                    "pkcs1" => "RSASSA_PKCS1_V1_5",
                                    _ => value,
                                };
                                call.uses(reader, name, function);
                            }
                            "digest" | "rsa_oaep_md" | "rsa_mgf1_md" | "md" => {
                                call.uses(reader, value, None);
                            }
                            // The key itself is given with others.
                            _ => {}
                        }
                    }
                    "cipher" if matches!(verb.as_str(), "s_client" | "s_server") => {
                        let list = CipherList::of(value);
                        reader.cipher_list(&list, &call.shown, call.line, Evidence::OwnCall);
                    }
                    "ciphersuites" => {
                        let list = CipherList::of(value);
                        reader.cipher_list(&list, &call.shown, call.line, Evidence::OwnCall);
                    }
                    "groups" | "curves" => {
                        for group in value.split(':') {
                            match names::group(group) {
                                Some(group) => {
                                    reader.named_group(
                                        group,
                                        &call.shown,
                                        call.line,
                                        Evidence::OwnCall,
                                    );
                                }
                                None => call.missed(reader, UNKNOWN),
                            }
                        }
                    }
                    "sigalgs" => value
                        .split(':')
                        .for_each(|one| call.uses(reader, one, None)),
                    "v1" | "mac" | "macalg" if names::algorithms(value).is_none() => {
                        call.missed(reader, UNKNOWN);
                    }
                    "keypbe" | "certpbe" if value == "NONE" => {}
                    _ => call.uses(reader, value, None),
                }
            }
            "hmac" => {
                // The key follows.
                words.next();
                hmac = true;
            }
            "pbkdf2" => call.uses(reader, "PBKDF2", None),
            "scrypt" => call.uses(reader, "scrypt", None),
            _ if VALUES.contains(&option) => {
                words.next();
            }
            // What it makes is a certificate.
            "x509" => {}
            _ if option.starts_with("no_") => {}
            _ => {
                if let Some(version) = protocol(option) {
                    call.tls(reader).versions.insert(version);
                } else if is_open(option) {
                    call.missed(reader, CHOSEN);
                } else if let Some(algorithms) = names::algorithms(option) {
                    let is_hash = algorithms.iter().any(|one| one.primitive == Some("hash"));
                    match is_hash {
                        true => digests.push(option),
                        false => call.found(reader, &algorithms, function),
                    }
                } else if names_any(option) {
                    call.missed(reader, UNKNOWN);
                }
            }
        }
    }
    for digest in digests {
        let digest = if hmac {
            format!("hmac{digest}")
        } else {
            digest.to_owned()
        };
        call.uses(reader, &digest, None);
        hmac = false;
    }
    if hmac {
        call.uses(reader, "HMAC", None);
        call.missed(reader, KEYED);
    }
    if let Some(kind) = kind {
        let of = |name: &str| names::algorithms(name);
        match (of(&kind), size) {
            (Some(algorithms), Some(size)) => match of(&format!("{kind}:{size}"))
                .or_else(|| of(&size))
                .filter(|_| !is_open(&size))
            {
                Some(sized) => {
                    let parameter = sized[0].parameter;
                    let sized = algorithms.iter().map(|one| one.with(parameter));
                    call.found(reader, &sized.collect(), Some("keygen"));
                }
                None => {
                    call.found(reader, &algorithms, Some("keygen"));
                    call.missed(reader, if is_open(&size) { CHOSEN } else { UNKNOWN });
                }
            },
            (Some(algorithms), None) => call.found(reader, &algorithms, Some("keygen")),
            (None, _) => call.uses(reader, &kind, None),
        }
    }
    // These do their work with what this version of OpenSSL, or the key, has in it.
    let is_left_open = match verb.as_str() {
        "pkcs8" => call.has(&["-topk8"]) && !call.has(&["-nocrypt"]),
        "ocsp" => call.has(&["-rkey", "-rsigner", "-signkey", "-signer"]),
        "crl" => call.has(&["-gendelta"]),
        _ => false,
    };
    if reader.said == before && is_left_open {
        return call.missed(reader, KEYED);
    }
    let only_reads = call.has(&["-noout", "-text", "-pubout", "-pubin"])
        || matches!(verb.as_str(), "x509" | "pkcs12")
            && !call.has(&["-req", "-export", "-signkey"])
        || matches!(
            verb.as_str(),
            "rsa" | "pkey" | "ec" | "dsa" | "crl" | "pkcs7" | "pkcs8" | "dhparam" | "ocsp"
        )
        || verb == "ecparam" && !call.has(&["-genkey"]);
    if reader.said == before && !only_reads {
        call.missed(reader, KEYED);
    }
}

/// Commands that are called like an algorithm.
fn is_verb(verb: &str) -> bool {
    matches!(verb, "rsa" | "ec" | "dsa" | "dh")
}

/// Options of OpenSSL with a value that has nothing to say, or is a secret.
const VALUES: &[&str] = &[
    "in",
    "out",
    "inkey",
    "key",
    "keyout",
    "keyform",
    "inform",
    "outform",
    "pass",
    "passin",
    "passout",
    "k",
    "K",
    "iv",
    "S",
    "kfile",
    "config",
    "subj",
    "addext",
    "extfile",
    "extensions",
    "reqexts",
    "days",
    "CA",
    "CAkey",
    "CAserial",
    "CAfile",
    "CApath",
    "cert",
    "certfile",
    "connect",
    "servername",
    "set_serial",
    "signature",
    "sign",
    "verify",
    "prverify",
    "writerand",
    "rand",
    "name",
    "caname",
    "iter",
    "saltlen",
    "bufsize",
    "accept",
    "port",
    "signkey",
    "paramfile",
    "engine",
    "provider",
    "password",
    "startdate",
    "enddate",
    "salt",
    "keylen",
    "alpn",
    "starttls",
    "proxy",
    "host",
    "url",
    "issuer",
    "serial",
    "peerkey",
    "secret",
];

/// `-tls1_2`
fn protocol(option: &str) -> Option<&'static str> {
    Some(match option {
        "tls1" => "1.0",
        "tls1_1" => "1.1",
        "tls1_2" => "1.2",
        "tls1_3" => "1.3",
        "ssl3" => "SSL 3.0",
        "dtls1" => "DTLS 1.0",
        "dtls1_2" => "DTLS 1.2",
        _ => return None,
    })
}

fn ssh_keygen(reader: &mut Reader, call: &Call) {
    // These look at keys, or change what isn't their algorithm.
    let looks = |word: &String| {
        let mut letters = word.chars();
        letters.next() == Some('-')
            && letters.next().is_some_and(|c| "lyFRHpceiLQkD".contains(c))
            && !word.starts_with("--")
    };
    let Some(kind) = call.after(&["-t"]) else {
        // `-tED25519` is allowed too.
        let near = call.words.iter().find_map(|word| word.strip_prefix("-t"));
        return match near {
            Some(kind) => call.uses(reader, kind, Some("keygen")),
            None if call.words.iter().any(looks) => {}
            None => call.missed(reader, KEYED),
        };
    };
    let bits = call.after(&["-b"]).unwrap_or_default();
    let sized = names::algorithms(&format!("{kind}:{bits}")).filter(|_| !is_open(bits));
    match sized.or_else(|| names::algorithms(kind)) {
        Some(algorithms) => call.found(reader, &algorithms, Some("keygen")),
        None => return call.uses(reader, kind, None),
    }
    if is_open(bits) {
        call.missed(reader, CHOSEN);
    }
}

/// `ssh -c aes256-ctr -o KexAlgorithms=...`
fn connect<'a>(reader: &mut Reader, call: &Call<'a>) -> &'a [String] {
    let client = matches!(call.name, "ssh" | "autossh");
    let (options, remote, problem) = if client {
        ssh_arguments(call.words, call.name == "autossh")
    } else {
        (Vec::new(), &[][..], None)
    };
    if let Some(reason) = problem {
        call.missed(reader, reason);
    }
    let mut precedence_open = problem.is_some();
    let mut exchange = None;
    let mut jump = None;
    let mut option = |flag: char, value: &str| {
        let (name, value) = match flag {
            'c' => ("Ciphers", value),
            'J' => ("ProxyJump", value),
            'm' => ("MACs", value),
            _ => match value.trim().split_once(['=', ' ', '\t']) {
                Some((name, value)) if !is_open(name) => {
                    (name, value.trim_start_matches(['=', ' ', '\t']))
                }
                _ => {
                    precedence_open = true;
                    call.missed(reader, if is_open(value) { CHOSEN } else { UNKNOWN });
                    return;
                }
            },
        };
        let name_lower = low(name);
        match name_lower.as_str() {
            "proxyjump" => {
                jump.get_or_insert(!value.eq_ignore_ascii_case("none"));
                return;
            }
            "proxycommand" => {
                jump.get_or_insert(false);
                return;
            }
            _ => {}
        }
        if !matches!(
            &*name_lower,
            "ciphers"
                | "macs"
                | "kexalgorithms"
                | "hostkeyalgorithms"
                | "pubkeyacceptedalgorithms"
                | "pubkeyacceptedkeytypes"
        ) {
            return;
        }
        let kex = &*name_lower == "kexalgorithms";
        let choice = if kex && precedence_open && (exchange.is_none() || problem.is_some()) {
            SshChoice::Unresolved
        } else if kex && exchange.is_some() {
            SshChoice::Shadowed
        } else {
            SshChoice::Selected
        };
        let named =
            super::meaning::ssh_list(reader, name, value, call.line, Evidence::OwnCall, choice);
        if kex && exchange.is_none() {
            exchange = Some(named && choice == SshChoice::Selected);
        }
    };
    if client {
        for (flag, value) in options {
            option(flag, value);
        }
    } else {
        for (flag, name) in [('c', "-c"), ('m', "-m")] {
            if let Some(value) = call.after(&[name]).filter(|_| call.name != "ssh-keyscan") {
                option(flag, value);
            }
        }
        for (at, word) in call.words.iter().enumerate() {
            let value = match word.strip_prefix("-o") {
                Some("") => call.words.get(at + 1).map(String::as_str),
                value => value,
            };
            if let Some(value) = value {
                option('o', value);
            }
        }
    }
    if jump == Some(true) {
        reader.at_setting("jump connection".to_owned(), |reader| {
            reader.found(ssh(), None, &call.shown, call.line, Evidence::OwnCall);
        });
    }
    reader.found(
        ssh(),
        (exchange == Some(true)).then_some("key-exchange"),
        &call.shown,
        call.line,
        Evidence::OwnCall,
    );
    remote
}

fn gpg(reader: &mut Reader, call: &Call) {
    let before = reader.said;
    // Read common armored forms only in command position. Later words
    // like -ab could be an output filename or another option's argument.
    let armored_sign = matches!(
        call.first(),
        Some("-ab" | "-ba" | "-as" | "-sa" | "-abs" | "-asb" | "-bas" | "-bsa" | "-sab" | "-sba")
    );
    if armored_sign
        || call.has(&[
            "--sign",
            "--detach-sign",
            "--clearsign",
            "--clear-sign",
            "-s",
            "-b",
        ])
    {
        call.missed(reader, SIGNING_KEY)
    }
    for option in [
        "--cipher-algo",
        "--digest-algo",
        "--cert-digest-algo",
        "--s2k-cipher-algo",
        "--s2k-digest-algo",
        "--personal-cipher-preferences",
        "--personal-digest-preferences",
    ] {
        let Some(value) = call.after(&[option]) else {
            continue;
        };
        value
            .split([' ', ','])
            .for_each(|name| call.uses(reader, name, None));
    }
    if call.has(&["--quick-gen-key", "--quick-generate-key", "--quick-add-key"]) {
        for word in call.words.iter().filter(|word| !word.starts_with('-')) {
            if let Some(algorithms) = names::algorithms(word) {
                call.found(reader, &algorithms, Some("keygen"));
            }
        }
    }
    let only_keeps = call.has(&[
        "--import",
        "--dearmor",
        "--enarmor",
        "--list-keys",
        "--list-secret-keys",
        "--export",
        "--export-secret-keys",
        "--recv-keys",
        "--recv-key",
        "--fingerprint",
        "--version",
        "--delete-keys",
        "--import-ownertrust",
        "--keyserver",
        "--card-status",
        "--show-keys",
    ]);
    if reader.said == before && !only_keeps {
        call.missed(reader, KEYED);
    }
}

fn keytool(reader: &mut Reader, call: &Call) {
    let kind = call.after(&["-keyalg"]);
    if let Some(kind) = kind {
        let size = call.after(&["-keysize", "-groupname"]).unwrap_or_default();
        let sized = names::algorithms(&format!("{kind}:{size}"));
        let sized = sized.or_else(|| {
            let bits = size.parse().ok().and_then(super::super::algorithms::size);
            let curve = || names::algorithms(size)?[0].parameter;
            let parameter = Some(bits.or_else(curve)?);
            let kind = names::algorithms(kind)?;
            Some(kind.iter().map(|one| one.with(parameter)).collect())
        });
        match sized
            .or_else(|| names::algorithms(kind))
            .filter(|_| !is_open(kind))
        {
            Some(algorithms) => call.found(reader, &algorithms, Some("keygen")),
            None => call.uses(reader, kind, None),
        }
        if is_open(size) {
            call.missed(reader, CHOSEN);
        }
    } else if call.has(&["-genkeypair", "-genkey", "-genseckey"]) {
        call.missed(reader, KEYED);
    }
    if let Some(name) = call.after(&["-sigalg"]) {
        call.uses(reader, name, Some("sign"));
    }
}

fn cryptsetup(reader: &mut Reader, call: &Call) {
    let before = reader.said;
    if let Some(cipher) = call.after(&["--cipher", "-c"]) {
        let size = call.after(&["--key-size", "-s"]).unwrap_or_default();
        // Half of the key is for the tweak.
        let size = match (size, low(cipher).contains("xts")) {
            ("512", true) => "256",
            ("256", true) => "128",
            (size, _) => size,
        };
        let parameter = size.parse().ok().and_then(super::super::algorithms::size);
        match names::algorithms(cipher) {
            Some(algorithms) => {
                let sized = algorithms.iter().map(|one| one.with(parameter));
                call.found(reader, &sized.collect(), Some("encrypt"));
            }
            None => call.uses(reader, cipher, None),
        }
    }
    for option in ["--hash", "-h", "--pbkdf"] {
        if let Some(name) = call.after(&[option]) {
            call.uses(reader, name, None);
        }
    }
    let makes = [
        "luksFormat",
        "reencrypt",
        "luksAddKey",
        "plainOpen",
        "create",
    ];
    if reader.said == before && call.has(&makes) {
        call.missed(reader, KEYED);
    }
}

fn htpasswd(reader: &mut Reader, call: &Call) {
    let mut letters = call
        .words
        .iter()
        .filter(|word| word.starts_with('-') && !word.starts_with("--"))
        .flat_map(|word| word.chars());
    let name = letters.find_map(|letter| {
        Some(match letter {
            'B' => "bcrypt",
            's' => "SHA-1",
            '2' => "SHA-256",
            '5' => "SHA-512",
            'm' => "MD5",
            'D' | 'v' => "",
            _ => return None,
        })
    });
    match name {
        Some("") => {}
        Some(name) => call.uses(reader, name, None),
        None => call.missed(reader, KEYED),
    }
}

/// The connections to addresses that a program is given.
fn connects(reader: &mut Reader, call: &Call, is_fed: bool) {
    let web = match call.name {
        "curl" | "wget" => web::download(call.name, call.words, is_fed),
        name if MESSAGES.contains(&name.trim_start_matches('_')) => return,
        name => web::other(name, call.words),
    };
    if web.tls {
        reader.checked(web.checks, &call.shown, call.line, Evidence::OwnCall);
    }
    if web.ssh {
        reader.found(ssh(), None, &call.shown, call.line, Evidence::OwnCall);
    }
    if web.open {
        let is_unchecked = web.checks == Checks::Off;
        call.missed(
            reader,
            if is_unchecked {
                ADDRESS_UNCHECKED
            } else {
                ADDRESS
            },
        );
    }
    if web.maybe {
        call.missed(reader, checks::MAYBE);
    }
    if web.handed {
        call.missed(reader, HANDED);
    }
}

fn download(reader: &mut Reader, call: &Call) {
    for word in call.words {
        let version = word
            .strip_prefix("--")
            .and_then(|word| names::version(word, false));
        if let Some(version) = version {
            call.tls(reader).versions.insert(version);
        }
    }
    if let Some(value) = call.after(&["--secure-protocol", "--tls-max"]) {
        match names::version(value, true) {
            Some(version) => {
                call.tls(reader).versions.insert(version);
            }
            None => call.missed(reader, if is_open(value) { CHOSEN } else { LEFT }),
        }
    }
    for option in ["--ciphers", "--tls13-ciphers"] {
        if let Some(value) = call.after(&[option]) {
            let list = CipherList::of(value);
            reader.cipher_list(&list, &call.shown, call.line, Evidence::OwnCall);
        }
    }
    for group in call
        .after(&["--curves"])
        .into_iter()
        .flat_map(|list| list.split(':'))
    {
        match names::group(group) {
            Some(group) => {
                reader.named_group(group, &call.shown, call.line, Evidence::OwnCall);
            }
            None => call.missed(reader, if is_open(group) { CHOSEN } else { UNKNOWN }),
        }
    }
}
