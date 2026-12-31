//! Batch files of Windows, and what `reg` exports. The programs they run are read
//! as they are in scripts for a shell or for PowerShell.

use super::{
    embedded,
    meaning::{
        alone, is_crypto, is_open, names_any, Reader, Setting, BROKEN, OPEN, OPEN_NAMED, RUNS,
        TOO_MUCH, UNKNOWN,
    },
    powershell::{needs, reg, schannel, shell_of_windows, windows},
    shell,
    tree::cut,
    Format,
};

/// Brackets in brackets.
const MAX_DEEP: usize = 50;
/// `%NAME:this=that%` is not longer.
const MAX_VALUE: usize = 1 << 10;

#[derive(Default)]
struct Command {
    words: Vec<String>,
    line: u32,
    /// The file that its output goes to.
    target: Option<String>,
    /// Another command reads what it writes.
    is_piped: bool,
}

struct Lexer<'t> {
    text: &'t str,
    at: usize,
    line: u32,
    /// `!NAME!` is a variable too.
    is_late: bool,
    commands: Vec<Command>,
    now: Command,
    /// The commands before each bracket that is open.
    open: Vec<usize>,
    /// Commands within a command, and where they are.
    inner: Vec<(String, u32)>,
}

pub(super) fn read(reader: &mut Reader, text: &str) {
    if reader.file.budget.spend(text.len()).is_none() {
        return reader.missed("", 1, TOO_MUCH);
    }
    let mut lexer = Lexer {
        text: text.trim_start_matches('\u{feff}'),
        at: 0,
        line: 1,
        is_late: text.to_ascii_lowercase().contains("enabledelayedexpansion"),
        commands: Vec::new(),
        now: Command::default(),
        open: Vec::new(),
        inner: Vec::new(),
    };
    if let Err(line) = lexer.all() {
        reader.missed("", line, BROKEN);
    }
    for (text, line) in lexer.inner {
        embedded(reader, "for", &text, line, true, Some(Format::Batch));
    }
    let mut written = Written::default();
    for command in lexer.commands {
        let Some(first) = command.words.first() else {
            continue;
        };
        let name = first.to_ascii_lowercase();
        let is_echo = name == "echo" || name.starts_with("echo.") || name.starts_with("echo:");
        if !is_echo {
            written.tell(reader);
            run(reader, &command.words, command.line, 0);
            continue;
        }
        if command.target.is_none() && !command.is_piped {
            continue;
        }
        if written.target != command.target || command.is_piped {
            written.tell(reader);
            written.line = command.line;
            written.target = command.target;
        }
        // Each is at its own line, as far as they follow each other.
        written.text.push_str(&command.words[1..].join(" "));
        written.text.push('\n');
    }
    written.tell(reader);
}

/// What `echo` writes into one file, line by line.
#[derive(Default)]
struct Written {
    text: String,
    target: Option<String>,
    line: u32,
}

impl Written {
    fn tell(&mut self, reader: &mut Reader) {
        let written = std::mem::take(self);
        let target = written.target.unwrap_or_default().replace('\\', "/");
        if !written.text.trim().is_empty() && !target.eq_ignore_ascii_case("nul") {
            embedded(reader, &target, &written.text, written.line, true, None);
        }
    }
}

impl Lexer<'_> {
    fn peek(&self) -> Option<char> {
        self.text[self.at..].chars().next()
    }

    fn skip(&mut self, length: usize) {
        let end = (self.at + length).min(self.text.len());
        let count = self.text[self.at..end].matches('\n').count();
        self.line += u32::try_from(count).unwrap_or(u32::MAX);
        self.at = end;
    }

    /// The rest of the line.
    fn row(&self) -> &str {
        let rest = &self.text[self.at..];
        &rest[..rest.find('\n').unwrap_or(rest.len())]
    }

    /// As far as a value can go, so that a long line isn't gone through again for
    /// each.
    fn near(&self) -> &str {
        let rest = &self.text[self.at..];
        let near = &rest[..rest.floor_char_boundary(MAX_VALUE)];
        &near[..near.find('\n').unwrap_or(near.len())]
    }

    fn done(&mut self) {
        let done = std::mem::take(&mut self.now);
        if !done.words.is_empty() {
            self.commands.push(done);
        }
    }

    fn all(&mut self) -> Result<(), u32> {
        while let Some(letter) = self.peek() {
            let is_start = self.now.words.is_empty();
            match letter {
                '\n' => {
                    self.skip(1);
                    self.done();
                }
                '^' if self.text[self.at + 1..].starts_with('\n') => self.skip(2),
                _ if letter.is_whitespace() => self.skip(letter.len_utf8()),
                '@' if is_start => self.skip(1),
                ':' if is_start => {
                    // `:label`, and `::` for what is only a note.
                    let end = self.row().len();
                    self.skip(end);
                }
                '&' | '|' => {
                    self.skip(1);
                    let is_both = self.peek() == Some(letter);
                    self.skip(usize::from(is_both));
                    self.now.is_piped = letter == '|' && !is_both;
                    self.done();
                }
                '(' if is_start => {
                    if self.open.len() >= MAX_DEEP {
                        return Err(self.line);
                    }
                    self.skip(1);
                    self.open.push(self.commands.len());
                }
                ')' if !self.open.is_empty() => {
                    self.skip(1);
                    self.done();
                    let start = self.open.pop().unwrap_or_default();
                    // `(echo a) > file`
                    let rest = self.row().trim_start_matches([' ', '\t', '1']);
                    if rest.starts_with('>') {
                        let before = self.now.words.len();
                        while self.peek().is_some_and(|c| c != '>') {
                            self.skip(1);
                        }
                        self.redirect();
                        self.now.words.truncate(before);
                        let target = self.now.target.take();
                        // Commands in more than one bracket are looked at once.
                        for command in self.commands[start..].iter_mut().rev() {
                            if command.target.is_some() {
                                continue;
                            }
                            command.target.clone_from(&target);
                        }
                    }
                }
                '<' | '>' => self.redirect(),
                _ => {
                    let line = self.line;
                    let word = self.word();
                    if is_start {
                        self.now.line = line;
                    }
                    self.add(word)?;
                }
            }
        }
        self.done();
        Ok(())
    }

    fn redirect(&mut self) {
        let is_out = self.peek() == Some('>');
        // `2>file`
        let is_error = is_out && self.text[..self.at].ends_with('2');
        while matches!(self.peek(), Some('<' | '>')) {
            self.skip(1);
        }
        if self.peek() == Some('&') {
            self.skip(1);
            let next = self.peek().filter(|c| c.is_ascii_digit() || *c == '-');
            return self.skip(next.map_or(0, char::len_utf8));
        }
        while matches!(self.peek(), Some(' ' | '\t')) {
            self.skip(1);
        }
        let file = self.word();
        if is_out && !is_error {
            self.now.target = Some(file);
        }
    }

    fn word(&mut self) -> String {
        let mut out = String::new();
        let mut is_quoted = false;
        let is_shell = self.now.words.first().is_some_and(|first| {
            // Only its end says what it is.
            let end = first.len().saturating_sub(32);
            let first = first.get(end..).unwrap_or(first).to_ascii_lowercase();
            first.contains("powershell") || first.contains("pwsh")
        });
        while let Some(letter) = self.peek() {
            let rest = &self.text[self.at..];
            match letter {
                '\n' => break,
                '\\' if is_shell && rest.starts_with("\\\"") => {
                    out.push('"');
                    self.skip(2);
                }
                '"' => {
                    is_quoted = !is_quoted;
                    self.skip(1);
                }
                '%' => self.value(&mut out),
                // `${{ matrix.a }}` is filled in before it runs.
                '$' if rest.starts_with("${{") && self.near().contains("}}") => {
                    let end = self.near().find("}}").unwrap_or_default();
                    out.push(mark(&rest[3..end]));
                    self.skip(end + 2);
                }
                '!' if self.is_late => {
                    let end = rest[1..].find(|c: char| !c.is_alphanumeric() && c != '_');
                    match end.filter(|end| *end > 0 && rest[end + 1..].starts_with('!')) {
                        Some(end) => {
                            out.push(mark(&rest[1..=end]));
                            self.skip(end + 2);
                        }
                        None => {
                            out.push('!');
                            self.skip(1);
                        }
                    }
                }
                _ if is_quoted => {
                    out.push(letter);
                    self.skip(letter.len_utf8());
                }
                '^' => {
                    // The next letter is itself.
                    self.skip(1);
                    match self.peek() {
                        Some('\n') => self.skip(1),
                        Some(next) => {
                            out.push(next);
                            self.skip(next.len_utf8());
                        }
                        None => {}
                    }
                }
                '&' | '|' | '<' | '>' => {
                    // `2>nul`
                    let is_number = matches!(&*out, "1" | "2");
                    if matches!(letter, '<' | '>') && is_number {
                        out.clear();
                    }
                    break;
                }
                ')' if !self.open.is_empty() => break,
                // `if x (`, and `for %%a in (b) do(`
                _ if letter.is_whitespace() => break,
                _ => {
                    out.push(letter);
                    self.skip(letter.len_utf8());
                }
            }
        }
        out
    }

    /// `%NAME%`, `%NAME:a=b%`, `%1`, `%~dp0`, `%%a`
    fn value(&mut self, out: &mut String) {
        let row = self.near();
        let rest = &row[1..];
        if let Some(rest) = rest.strip_prefix('%') {
            let rest = rest.trim_start_matches('~');
            let is_name = rest.starts_with(|c: char| c.is_ascii_alphabetic());
            out.push(if is_name { OPEN } else { '%' });
            let length = row.len() - rest.len() + usize::from(is_name);
            return self.skip(length);
        }
        if rest.starts_with(|c: char| c.is_ascii_digit() || c == '*') {
            out.push(OPEN);
            return self.skip(2);
        }
        if let Some(more) = rest.strip_prefix('~') {
            let end = more.find(|c: char| !c.is_ascii_alphabetic()).unwrap_or(0);
            if more[end..].starts_with(|c: char| c.is_ascii_digit()) {
                // The folder that the script is in.
                match more[..end].eq_ignore_ascii_case("dp") && more[end..].starts_with('0') {
                    true => out.push_str(".\\"),
                    false => out.push(OPEN),
                }
                return self.skip(end + 3);
            }
        }
        let is_part = |c: char| c.is_alphanumeric() || "_-.()".contains(c);
        let end = rest.find(|c| !is_part(c)).unwrap_or(rest.len());
        let close = match rest[end..].starts_with(':') {
            true => rest[end..].find('%').map(|at| end + at),
            false => rest[end..].starts_with('%').then_some(end),
        };
        match close.filter(|_| end > 0) {
            Some(close) => {
                out.push(mark(&rest[..end]));
                self.skip(close + 2);
            }
            None => {
                out.push('%');
                self.skip(1);
            }
        }
    }

    fn add(&mut self, word: String) -> Result<(), u32> {
        if self.now.words.is_empty() {
            // `do(`, `else(`
            let low = word.to_ascii_lowercase();
            match &*low {
                "" | "else" | "do" => return Ok(()),
                "else(" | "do(" => {
                    self.open.push(self.commands.len());
                    return Ok(());
                }
                "rem" => {
                    let end = self.row().len();
                    self.skip(end);
                    return Ok(());
                }
                "if" => return self.condition(),
                "for" => return self.each(),
                _ => {}
            }
        }
        if !word.is_empty() {
            self.now.words.push(word);
        }
        Ok(())
    }

    /// A word of `if` and `for`, which is never a command.
    fn next(&mut self) -> String {
        while matches!(self.peek(), Some(' ' | '\t')) {
            self.skip(1);
        }
        self.word()
    }

    /// Skips what `if` compares, so that its command comes next.
    fn condition(&mut self) -> Result<(), u32> {
        let mut word = self.next();
        while word.eq_ignore_ascii_case("/i") || word.eq_ignore_ascii_case("not") {
            word = self.next();
        }
        let low = word.to_ascii_lowercase();
        if ["exist", "defined", "errorlevel", "cmdextversion"].contains(&&*low) {
            self.next();
        } else if let Some((_, after)) = word.split_once("==") {
            if after.is_empty() {
                self.next();
            }
        } else {
            // `a == b`, `a equ b`, `a ==b`
            let sign = self.next();
            if !sign.starts_with("==") || sign == "==" {
                self.next();
            }
        }
        Ok(())
    }

    /// `for /f "tokens=*" %%a in ('command') do`
    fn each(&mut self) -> Result<(), u32> {
        let line = self.line;
        loop {
            while matches!(self.peek(), Some(' ' | '\t')) {
                self.skip(1);
            }
            let before = self.at;
            if self.next().eq_ignore_ascii_case("in") {
                break;
            }
            if self.at == before {
                return Err(line);
            }
        }
        while self.peek().is_some_and(char::is_whitespace) {
            self.skip(1);
        }
        let row = &self.text[self.at..];
        if !row.starts_with('(') {
            return Err(line);
        }
        let text = row[1..].trim_start();
        let start = row.len() - text.len();
        let quote = text.chars().next().filter(|c| matches!(c, '\'' | '`'));
        let end = match quote {
            Some(quote) => {
                // Its end is the last one before the bracket.
                let mut ends = text.match_indices(quote).skip(1).map(|(at, _)| at);
                let is_last = |at: &usize| text[at + 1..].trim_start().starts_with(')');
                ends.find(is_last).ok_or(line)?
            }
            None => text.find(')').ok_or(line)?,
        };
        if quote.is_some() && end > 1 {
            self.inner.push((text[1..end].to_owned(), self.line));
        }
        let rest = &text[end..];
        let close = rest.find(')').ok_or(line)?;
        self.skip(start + end + close + 1);
        Ok(())
    }
}

fn mark(name: &str) -> char {
    match is_crypto(name) {
        true => OPEN_NAMED,
        false => OPEN,
    }
}

/// A program and what it is given.
fn run(reader: &mut Reader, words: &[String], line: u32, deep: usize) {
    let Some((first, words)) = words.split_first() else {
        return;
    };
    let last = first.rsplit(['\\', '/']).next().unwrap_or(first);
    let low = last.to_ascii_lowercase();
    let is_only_open = |word: &str| word.chars().all(|c| matches!(c, OPEN | OPEN_NAMED));
    if is_only_open(last) {
        if !last.is_empty() {
            reader.missed("", line, RUNS);
        }
        return;
    }
    if [".bat", ".cmd", ".ps1", ".vbs", ".js"]
        .iter()
        .any(|end| low.ends_with(end))
    {
        return needs(reader, last, line);
    }
    let name = low.strip_suffix(".exe").unwrap_or(&low);
    let shown = match name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
    {
        true => cut(name).into_owned(),
        false => "a command".to_owned(),
    };
    match name {
        "call" | "start" if deep < MAX_DEEP => {
            // `start "title" /wait program`, and `call :label`
            let is_option = |word: &&String| word.starts_with('/');
            let skipped = words.iter().take_while(is_option).count();
            let rest = &words[skipped..];
            if !rest.first().is_some_and(|word| word.starts_with(':')) {
                run(reader, rest, line, deep + 1);
            }
        }
        "cmd" => {
            let is_run = |word: &String| {
                let word = word.to_ascii_lowercase();
                word.starts_with("/c") || word.starts_with("/k")
            };
            if let Some(at) = words.iter().position(is_run) {
                let text = words[at + 1..].join(" ");
                embedded(reader, "cmd", &text, line, false, Some(Format::Batch));
            }
        }
        "powershell" | "pwsh" => shell_of_windows(reader, words, line),
        "reg" => reg(reader, words, line),
        "set" | "setx" => {
            let is_option = |word: &&String| word.starts_with('/');
            // `set /p` asks, and `set /a` counts.
            if name == "set" && words.first().is_some_and(|word| is_option(&word)) {
                return;
            }
            let words: Vec<_> = words.iter().filter(|word| !is_option(word)).collect();
            let text = words
                .iter()
                .map(|word| &***word)
                .collect::<Vec<_>>()
                .join(" ");
            let between = if name == "set" { '=' } else { ' ' };
            if let Some((name, value)) = text.split_once(between) {
                let name = name.trim();
                reader.setting(&Setting {
                    name,
                    shown: name,
                    value: value.trim(),
                    line,
                    tls: false,
                    named: false,
                    kind: "",
                    beside: &alone,
                });
            }
        }
        _ if PLAIN.contains(&name) => {}
        _ if windows(reader, name, &shown, words, line) => {}
        _ if name.contains(' ') => {
            if names_any(name) {
                reader.missed("", line, UNKNOWN);
            }
        }
        _ => {
            let words = words.iter().cloned();
            let words = [name.to_owned()].into_iter().chain(words).collect();
            shell::program(reader, words, line);
        }
    }
}

/// Commands that only handle files and texts.
const PLAIN: &[&str] = &[
    "cd", "chdir", "copy", "del", "dir", "erase", "exit", "find", "findstr", "goto", "icacls",
    "md", "mkdir", "move", "net", "path", "pause", "popd", "prompt", "pushd", "rd", "ren", "rmdir",
    "robocopy", "setlocal", "endlocal", "shift", "sort", "taskkill", "tasklist", "timeout",
    "title", "type", "ver", "where", "xcopy",
];

/// What `reg export` writes: a place, and the values in it.
pub(super) fn exported(reader: &mut Reader, text: &str) {
    let mut path = "";
    for (line, row) in (1..).zip(text.lines()) {
        let row = row.trim();
        if let Some(place) = row.strip_prefix('[') {
            // `[-HKEY_...]` takes it away.
            let place = place.strip_suffix(']').unwrap_or(place);
            path = if place.starts_with('-') { "" } else { place };
            continue;
        }
        if path.is_empty() || row.starts_with(';') {
            continue;
        }
        let Some((name, value)) = row.split_once('=') else {
            continue;
        };
        let name = name.trim_matches('"');
        let low = path.get(path.len().saturating_sub(1024)..).unwrap_or("");
        let value = value.trim_matches('"');
        if super::hive::exported(reader, path, name, value, line) {
            continue;
        }
        if low.to_ascii_lowercase().contains("schannel\\") {
            let value = value.strip_prefix("dword:").unwrap_or(value);
            schannel(reader, low, name, value, line);
        } else if !is_open(name) && value != "-" && !value.starts_with("hex") {
            let value = value.strip_prefix("dword:").unwrap_or(value);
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
    }
}
