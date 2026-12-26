//! Puppet's own language: what is on a machine, in resources with settings.

use super::{
    meaning::Reader,
    names::{self, Algorithms},
    recipe::{tokens, Language, Parser, Read, Resource, Token},
};

/// Words before a bracket that is none of a resource.
const WORDS: &[&str] = &[
    "and", "case", "default", "else", "elsif", "if", "in", "or", "unless",
];
/// What begins with parameters. What they are by default is chosen by whoever uses
/// it, so it isn't in use here.
const TAKES: &[&str] = &["class", "define", "function", "plan"];

/// Whether this isn't Pascal, which has files with the same end.
pub(super) fn is_puppet(path: &str, text: &str) -> bool {
    if path.contains("manifests/") {
        return true;
    }
    let mut rows = text.lines().map(str::trim_start);
    let first = rows.find(|row| !row.is_empty() && !row.starts_with('#'));
    let first = first.unwrap_or_default().to_ascii_lowercase();
    let first = first.trim_start_matches('\u{feff}');
    let is_pascal = ["(*", "//", "{", "library ", "program ", "unit ", "uses "]
        .iter()
        .any(|start| first.starts_with(start));
    // These stand alone in a line, and `:=` sets a variable.
    let is_word = matches!(
        first.trim_end(),
        "begin" | "const" | "type" | "uses" | "var"
    );
    let is_pascal = is_pascal || is_word || text.contains(":=");
    !is_pascal
}

pub(super) fn read(reader: &mut Reader, text: &str) {
    let Some(tokens) = tokens(reader, text, Language::Puppet) else {
        return;
    };
    let mut parser = Parser::new(&tokens);
    let read = all(&mut parser);
    parser.tell(reader, read);
}

/// Blocks of statements have nothing of their own, so this goes through all of
/// them without looking at which is in which.
fn all(parser: &mut Parser) -> Read<()> {
    let stop = parser.tokens.len();
    let mut at = 0;
    while at < stop {
        calls(parser, at)?;
        let line = parser.line(at);
        at = match &parser.tokens[at].0 {
            Token::Name(word) if TAKES.contains(&&**word) && parser.is(at + 2, '(') => {
                parser.close(at + 2)? + 1
            }
            Token::Name(word)
                if matches!(&**word, "include" | "contain" | "require")
                    && !parser.is_sign(at + 1, "=>") =>
            {
                included(parser, at + 1, line)?
            }
            Token::Name(word)
                if parser.is(at + 1, '{')
                    && !WORDS.contains(&&**word)
                    && (at == 0 || !WORDS.contains(&parser.name(at - 1))) =>
            {
                resources(parser, word, at + 1)?.unwrap_or(at + 1)
            }
            // `File['a'] { mode => '0600' }`
            Token::Name(word)
                if parser.is(at + 1, '[') && word.starts_with(|c: char| c.is_uppercase()) =>
            {
                let end = parser.close(at + 1)?;
                match parser.is(end + 1, '{') {
                    true => resources(parser, word, end + 1)?.unwrap_or(at + 1),
                    false => at + 1,
                }
            }
            Token::Variable(name) if parser.is(at + 1, '=') => {
                let end = end(parser, at + 2, stop)?;
                // Another name for a value says nothing about it.
                if !(end == at + 3 && matches!(parser.tokens[at + 2].0, Token::Variable(_))) {
                    parser.value(0, Some(name), at + 2, end)?;
                }
                for at in at + 2..end {
                    calls(parser, at)?;
                }
                end
            }
            _ => at + 1,
        };
    }
    Ok(())
}

/// Anything else isn't a name, so it isn't shown as one.
fn is_class(name: &str) -> bool {
    let is_part = |b: u8| b.is_ascii_lowercase() || b.is_ascii_digit() || b"_:".contains(&b);
    !name.is_empty() && name.bytes().all(is_part)
}

/// `include apache::mod::ssl, nginx`
fn included(parser: &mut Parser, mut at: usize, line: u32) -> Read<usize> {
    at += usize::from(parser.is(at, '('));
    while let Some(name) = parser.plain(at, at + 1).filter(|name| is_class(name)) {
        parser.resource(&Resource {
            kind: name.trim_start_matches("::").to_owned(),
            title: None,
            line,
            given: Vec::new(),
        })?;
        at += 1;
        if !parser.is(at, ',') {
            break;
        }
        at += 1;
    }
    Ok(at)
}

/// `type { 'title': name => value; 'other': ... }`, or without a title what is so
/// for all of a type. `None` when it is another block.
fn resources(parser: &mut Parser, word: &str, open: usize) -> Read<Option<usize>> {
    let stop = parser.close(open)?;
    let mut at = open + 1;
    let first = parser.find(at, stop, &[';', ':', ','])?;
    if parser.pair(at, first).is_none() && !parser.is(first, ':') {
        return Ok(None);
    }
    while at < stop {
        let end = parser.find(at, stop, &[';'])?;
        let line = parser.line(at);
        let mark = parser.find(at, end, &[':', ','])?;
        let (title, mut from) = match parser.is(mark, ':') {
            true => (parser.plain(at, mark), mark + 1),
            false => (None, at),
        };
        let kind = match (word, title) {
            // `class { 'nginx': ... }` is the same as `nginx` itself.
            ("class", Some(title)) if is_class(title) => title.trim_start_matches("::").to_owned(),
            _ => word.to_ascii_lowercase(),
        };
        let mut resource = Resource {
            kind,
            title: title.filter(|_| word != "class"),
            line,
            given: Vec::new(),
        };
        while from < end {
            let next = parser.find(from, end, &[','])?;
            // Functions in it are looked for where it is passed over.
            if let Some((name, value)) = parser.pair(from, next) {
                resource.given.push((name.to_owned(), value, next));
            }
            from = next + 1;
        }
        parser.resource(&resource)?;
        at = end + 1;
    }
    for at in open..stop {
        calls(parser, at)?;
    }
    Ok(Some(stop + 1))
}

/// Where a value ends that no comma does: the word, what is asked of it, and what
/// it is put together with.
fn end(parser: &Parser, mut at: usize, stop: usize) -> Read<usize> {
    loop {
        while parser.is(at, '!') || parser.is(at, '-') || parser.is(at, '*') {
            at += 1;
        }
        if at >= stop {
            return Ok(stop);
        }
        if matches!(parser.name(at), "if" | "unless" | "case") {
            // `if a { b } else { c }`
            loop {
                at = parser.find(at + 1, stop, &['{', ';'])?;
                if parser.is(at, '{') {
                    at = parser.close(at)? + 1;
                }
                if !matches!(parser.name(at), "elsif" | "else") {
                    return Ok(at.min(stop));
                }
            }
        }
        at = match parser.is_open(at) {
            true => parser.close(at)? + 1,
            false => at + 1,
        };
        loop {
            if parser.is(at, '[') || parser.is(at, '(') {
                at = parser.close(at)? + 1;
            } else if parser.is(at, '.') {
                at += 2;
            } else if parser.is(at, '?') && parser.is(at + 1, '{') {
                at = parser.close(at + 1)? + 1;
            } else if parser.is(at, '|') {
                // `|$name| { ... }`
                let bar = parser.find(at + 1, stop, &['|'])?;
                match parser.is(bar + 1, '{') {
                    true => at = parser.close(bar + 1)? + 1,
                    false => return Ok(at),
                }
            } else {
                break;
            }
        }
        let is_joined = matches!(
            parser.tokens.get(at),
            Some((Token::Mark('+' | '-' | '*' | '/' | '%' | '<' | '>'), _))
                | Some((
                    Token::Sign("==" | "=~" | "!=" | "!~" | "<=" | ">=" | "<<" | ">>"),
                    _
                ))
        );
        if !is_joined && !matches!(parser.name(at), "and" | "or" | "in") {
            return Ok(at.min(stop));
        }
        at += 1;
    }
}

/// Functions that do cryptography themselves, some of them under two names.
const CALLS: &[(&str, &str)] = &[
    ("apache::pw_hash", "SHA1"),
    ("apache_pw_hash", "SHA1"),
    ("md5", "MD5"),
    ("mysql::caching_sha2_password", "SHA256"),
    ("mysql::password", "SHA1"),
    ("mysql_password", "SHA1"),
    ("sha1", "SHA1"),
    ("sha256", "SHA256"),
    ("sha512", "SHA512"),
    ("stdlib::sha256", "SHA256"),
    ("str2saltedpbkdf2", "PBKDF2-SHA512"),
    ("str2saltedsha1", "SHA1"),
    ("str2saltedsha512", "SHA512"),
];

/// Whether [`calls`] says what a function does.
pub(super) fn is_known(name: &str) -> bool {
    const OTHERS: &[&str] = &[
        "digest",
        "postgresql::postgresql_password",
        "postgresql_password",
        "pw_hash",
        "stdlib::pw_hash",
    ];
    OTHERS.contains(&name) || CALLS.iter().any(|(known, _)| *known == name)
}

fn calls(parser: &mut Parser, at: usize) -> Read<()> {
    let is_called = parser.is(at + 1, '(');
    let name = match &parser.tokens[at].0 {
        // `sha256($text)`, `$text.sha256`
        Token::Name(name) if is_called || at > 0 && parser.is(at - 1, '.') => &**name,
        // `Deferred('sha256', [$text])`
        Token::Text(name, _) if at > 1 && parser.name(at - 2) == "Deferred" => &**name,
        _ => return Ok(()),
    };
    let line = parser.line(at);
    if let Some((shown, algorithm)) = CALLS.iter().find(|(known, _)| *known == name) {
        parser.uses(names::algorithms(algorithm), shown, line);
        return Ok(());
    }
    // One of its arguments names the way to keep a password.
    let place = match name {
        // Puppet's own setting says with which.
        "digest" => {
            parser.uses(None, "digest", line);
            return Ok(());
        }
        // `generate('/usr/bin/openssl', 'rand', '16')`
        "generate" if is_called => {
            let stop = parser.close(at + 1)?;
            return parser.words(at + 2, stop);
        }
        "pw_hash" | "stdlib::pw_hash" => 1,
        "postgresql_password" | "postgresql::postgresql_password" => 3,
        _ => return Ok(()),
    };
    let shown = name.rsplit("::").next().unwrap_or(name);
    let given = match is_called {
        true => argument(parser, at + 1, place)?,
        false => None,
    };
    let Some((from, end)) = given else {
        parser.uses(None, shown, line);
        return Ok(());
    };
    match parser.plain(from, end).and_then(kept) {
        Some(algorithms) => parser.uses(Some(algorithms), shown, line),
        None => parser.chosen(shown, line),
    }
    Ok(())
}

/// Where one of the values begins and ends that a function is given.
fn argument(parser: &Parser, open: usize, place: usize) -> Read<Option<(usize, usize)>> {
    let stop = parser.close(open)?;
    let mut from = open + 1;
    for _ in 0..place {
        from = parser.find(from, stop, &[','])? + 1;
    }
    if from >= stop {
        return Ok(None);
    }
    Ok(Some((from, parser.find(from, stop, &[','])?)))
}

fn kept(kind: &str) -> Option<Algorithms> {
    match &*kind.to_ascii_lowercase() {
        "md5" => names::algorithms("MD5"),
        "sha-256" => names::algorithms("SHA-256"),
        "sha-512" => names::algorithms("SHA-512"),
        "scram-sha-256" => names::algorithms("SCRAM-SHA-256"),
        kind if kind.starts_with("bcrypt") => names::algorithms("bcrypt"),
        _ => None,
    }
}
