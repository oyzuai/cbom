//! SQL: functions that hash and encrypt, the settings for keys and connections,
//! and how passwords are kept. The databases differ, and a function is known by
//! its name, whichever database has it.

use super::{
    super::Evidence,
    meaning::{names_any, Reader, BROKEN, CHOSEN, KEYED, OPEN, RUNS, TOO_MUCH, UNKNOWN},
    names, word,
};

#[derive(Debug, PartialEq, Clone)]
enum Token<'t> {
    Name(&'t str),
    Text(String),
    Number(&'t str),
    Mark(char),
}

/// What a function does: always the same, or what an argument says.
#[derive(Clone, Copy)]
enum Does {
    Is(&'static str),
    /// The argument with the name of a hash.
    Hash(usize),
    Hmac(usize),
    Cipher(usize),
    /// The number of bits of a hash of the second kind.
    Bits(usize),
    /// How PostgreSQL's `gen_salt` calls the ways to keep a password.
    Salt(usize),
    /// The options at this place can name it. Without them it is the program's
    /// own choice.
    Pgp(usize),
    /// The key, or a setting of the database, decides.
    Keyed,
}

use Does::*;

const FUNCTIONS: &[(&str, Does, Option<&str>)] = &[
    ("md5", Is("MD5"), None),
    ("sha", Is("SHA-1"), None),
    ("sha1", Is("SHA-1"), None),
    ("sha2", Bits(1), None),
    ("sha224", Is("SHA-224"), None),
    ("sha256", Is("SHA-256"), None),
    ("sha384", Is("SHA-384"), None),
    ("sha512", Is("SHA-512"), None),
    ("digest", Hash(1), None),
    ("hmac", Hmac(2), None),
    ("crypt", Keyed, None),
    ("gen_salt", Salt(0), None),
    ("encrypt", Cipher(2), Some("encrypt")),
    ("decrypt", Cipher(2), Some("decrypt")),
    ("encrypt_iv", Cipher(3), Some("encrypt")),
    ("decrypt_iv", Cipher(3), Some("decrypt")),
    ("pgp_sym_encrypt", Pgp(2), Some("encrypt")),
    ("pgp_sym_encrypt_bytea", Pgp(2), Some("encrypt")),
    ("pgp_sym_decrypt", Keyed, None),
    ("pgp_sym_decrypt_bytea", Keyed, None),
    ("pgp_pub_encrypt", Pgp(2), Some("encrypt")),
    ("pgp_pub_decrypt", Keyed, None),
    ("aes_encrypt", Keyed, None),
    ("aes_decrypt", Keyed, None),
    ("des_encrypt", Is("3DES"), Some("encrypt")),
    ("des_decrypt", Is("3DES"), Some("decrypt")),
    ("hashbytes", Hash(0), None),
    ("standard_hash", Hash(1), None),
    ("ora_hash", Keyed, None),
    ("encryptbykey", Keyed, None),
    ("decryptbykey", Keyed, None),
    ("encryptbypassphrase", Keyed, None),
    ("decryptbypassphrase", Keyed, None),
    ("encryptbycert", Keyed, None),
    ("decryptbycert", Keyed, None),
    ("encryptbyasymkey", Keyed, None),
    ("decryptbyasymkey", Keyed, None),
    ("signbycert", Keyed, None),
    ("signbyasymkey", Keyed, None),
    ("pwdencrypt", Keyed, None),
    ("pwdcompare", Keyed, None),
];

/// Texts in texts, as the bodies of functions are.
const MAX_DEEP: u8 = 4;

pub(super) fn read(reader: &mut Reader, text: &str) {
    if reader.file.budget.spend(text.len()).is_none() || reader.depth > MAX_DEEP {
        return reader.missed("", 1, TOO_MUCH);
    }
    let mut statement: Vec<(Token, u32)> = Vec::new();
    let mut lexer = Lexer {
        text,
        at: 0,
        line: 1,
        is_copied: false,
        last_quote: text.rfind('\'').unwrap_or(0),
    };
    loop {
        match lexer.next(&statement) {
            Ok(Some((Token::Mark(';'), _))) => {
                tell(reader, &statement);
                // A dump has its data in the lines after, up to `\.`.
                lexer.is_copied = is_copy(&statement);
                statement.clear();
            }
            Ok(Some(token)) => statement.push(token),
            Ok(None) => break,
            Err(line) => {
                tell(reader, &statement);
                return reader.missed("", line, BROKEN);
            }
        }
    }
    tell(reader, &statement);
}

fn is_copy(statement: &[(Token, u32)]) -> bool {
    let is = |token: Option<&(Token, u32)>, name: &str| matches!(token, Some((Token::Name(word), _)) if word.eq_ignore_ascii_case(name));
    is(statement.first(), "copy") && statement.iter().any(|token| is(Some(token), "stdin"))
}

struct Lexer<'t> {
    text: &'t str,
    at: usize,
    line: u32,
    is_copied: bool,
    /// Where the last quote of the whole text is.
    last_quote: usize,
}

impl<'t> Lexer<'t> {
    fn skip(&mut self, count: usize) {
        let skipped = &self.text[self.at..self.at + count];
        self.line += skipped.matches('\n').count() as u32;
        self.at += count;
    }

    fn next(&mut self, before: &[(Token, u32)]) -> Result<Option<(Token<'t>, u32)>, u32> {
        if std::mem::take(&mut self.is_copied) {
            let rest = &self.text[self.at..];
            let end = rest.find("\n\\.").ok_or(self.line)?;
            self.skip(end + 3);
        }
        loop {
            let rest = &self.text[self.at..];
            let Some(letter) = rest.chars().next() else {
                return Ok(None);
            };
            let line = self.line;
            let is_name = |c: char| c.is_alphanumeric() || matches!(c, '_' | '$' | '@' | '#');
            // MySQL runs what is in these comments.
            let is_comment = rest.starts_with("--")
                || letter == '\\' && before.is_empty()
                || letter == '#' && !rest[1..].starts_with(is_name);
            if let Some(rest) = rest.strip_prefix("/*!") {
                let digits = rest.bytes().take_while(u8::is_ascii_digit).count();
                self.skip(3 + digits);
            } else if rest.starts_with("*/") {
                self.skip(2);
            } else if rest.starts_with("/*") {
                let end = rest.find("*/").ok_or(line)?;
                self.skip(end + 2);
            } else if is_comment {
                self.skip(rest.find('\n').unwrap_or(rest.len()));
            } else if letter.is_whitespace() {
                self.skip(letter.len_utf8());
            } else if letter == '\'' {
                let text = self.quoted()?;
                return Ok(Some((Token::Text(text), line)));
            } else if letter == '"' || letter == '`' || letter == '[' {
                let close = if letter == '[' { ']' } else { letter };
                let end = rest[1..].find(close).ok_or(line)?;
                self.skip(end + 2);
                // `a[1]` is a place in a list.
                return Ok(Some((Token::Name(&rest[1..1 + end]), line)));
            } else if let Some((tag, body)) = dollars(rest) {
                let end = body.find(tag).ok_or(line)?;
                self.skip(tag.len() * 2 + end);
                return Ok(Some((Token::Text(body[..end].to_owned()), line)));
            } else if letter.is_ascii_digit() {
                let end = rest.find(|c: char| !c.is_ascii_alphanumeric() && c != '.');
                let end = end.unwrap_or(rest.len());
                self.skip(end);
                return Ok(Some((Token::Number(&rest[..end]), line)));
            } else if is_name(letter) {
                let end = rest.find(|c| !is_name(c)).unwrap_or(rest.len());
                self.skip(end);
                return Ok(Some((Token::Name(&rest[..end]), line)));
            } else {
                self.skip(letter.len_utf8());
                return Ok(Some((Token::Mark(letter), line)));
            }
        }
    }

    fn quoted(&mut self) -> Result<String, u32> {
        let begun = self.line;
        self.skip(1);
        let mut out = String::new();
        loop {
            let rest = &self.text[self.at..];
            let at = rest.find(['\'', '\\']).ok_or(begun)?;
            out.push_str(&rest[..at]);
            let is_escape = rest.as_bytes()[at] == b'\\';
            self.skip(at + 1);
            let next = rest[at + 1..].chars().next();
            match next {
                Some(quote @ '\'') if !is_escape => {
                    out.push(quote);
                    self.skip(1);
                }
                // In standard SQL a backslash is only that, and closes with
                // the quote behind it.
                Some('\'') if is_escape && self.at >= self.last_quote => out.push('\\'),
                Some(letter) if is_escape => {
                    out.push(letter);
                    self.skip(letter.len_utf8());
                }
                _ => return Ok(out),
            }
        }
    }
}

/// `$$` or `$body$` in PostgreSQL, and what is behind it.
fn dollars(rest: &str) -> Option<(&str, &str)> {
    let name = rest.strip_prefix('$')?;
    let end = name.find(|c: char| !c.is_ascii_alphanumeric() && c != '_')?;
    if !name[end..].starts_with('$') || name.starts_with(|c: char| c.is_ascii_digit()) {
        return None;
    }
    Some(rest.split_at(end + 2))
}

// SQLCipher API settings. Treat the pragmas as separate declarations,
// so an intervening statement never borrows another connection's count.
fn sqlcipher(reader: &mut Reader, tokens: &[(Token, u32)]) -> bool {
    use super::super::{algorithms, WorkValue};
    let [(Token::Name(pragma), _), (Token::Name(name), line), (Token::Mark('='), _), (token, _)] =
        tokens
    else {
        return false;
    };
    if !pragma.eq_ignore_ascii_case("pragma") {
        return false;
    }
    let value = match token {
        Token::Name(s) | Token::Number(s) => *s,
        Token::Text(s) => s,
        _ => return false,
    };
    if name.eq_ignore_ascii_case("cipher") && value.eq_ignore_ascii_case("aes-256-cbc") {
        reader.found(
            algorithms::named("AES-CBC").unwrap().with(Some("256")),
            None,
            "SQLCipher cipher declaration",
            *line,
            Evidence::Config,
        );
        return true;
    }
    if name.eq_ignore_ascii_case("cipher_compatibility") {
        let (count, hash) = match value {
            "1" | "2" => (4000, "HMAC-SHA-1"),
            "3" => (64000, "HMAC-SHA-1"),
            "4" => (256000, "HMAC-SHA-512"),
            _ => return false,
        };
        let symbol = "SQLCipher cipher_compatibility";
        let place = reader.place(symbol, *line, Evidence::Config);
        reader.into.found_with_work(
            algorithms::named("PBKDF2").unwrap(),
            None,
            place,
            Box::new([("iterations", WorkValue::Number(count))]),
        );
        reader.found(
            algorithms::named(hash).unwrap(),
            None,
            symbol,
            *line,
            Evidence::Config,
        );
        return true;
    }
    let hash = if name.eq_ignore_ascii_case("cipher_kdf_algorithm") {
        match value.to_ascii_uppercase().as_str() {
            "PBKDF2_HMAC_SHA1" => "HMAC-SHA-1",
            "PBKDF2_HMAC_SHA256" => "HMAC-SHA-256",
            "PBKDF2_HMAC_SHA512" => "HMAC-SHA-512",
            _ => return false,
        }
    } else if name.eq_ignore_ascii_case("kdf_iter") {
        let Ok(n) = value.parse::<u64>() else {
            return false;
        };
        let place = reader.place("SQLCipher kdf_iter", *line, Evidence::Config);
        reader.into.found_with_work(
            algorithms::named("PBKDF2").unwrap(),
            None,
            place,
            Box::new([("iterations", WorkValue::Number(n))]),
        );
        return true;
    } else {
        return false;
    };
    for choice in ["PBKDF2", hash] {
        reader.found(
            algorithms::named(choice).unwrap(),
            None,
            "SQLCipher cipher_kdf_algorithm",
            *line,
            Evidence::Config,
        );
    }
    true
}

fn tell(reader: &mut Reader, tokens: &[(Token, u32)]) {
    if sqlcipher(reader, tokens) {
        return;
    }
    let is = |at: usize, name: &str| matches!(tokens.get(at), Some((Token::Name(word), _)) if word.eq_ignore_ascii_case(name));
    let mark = |at: usize, sign: char| matches!(tokens.get(at), Some((Token::Mark(mark), _)) if *mark == sign);
    let is_making = (0..tokens.len().min(4)).any(|at| {
        is(at, "create") && (at..at + 5).any(|at| is(at, "function") || is(at, "procedure"))
    }) || is(0, "do");
    let mut done = vec![false; tokens.len()];
    for (at, (token, line)) in tokens.iter().enumerate() {
        let line = *line;
        match token {
            // The body of a function is SQL again.
            Token::Text(text) if is_making && text.contains([';', '(']) => {
                super::embedded(reader, "", text, line, false, Some(super::Format::Sql));
                done[at] = true;
            }
            // `EXECUTE 'SELECT ' || x`, `EXEC('...' + @x)`, `PREPARE a FROM '...'`
            Token::Name(name) if is_run(tokens, at, is_making || reader.depth > 0) => {
                let start = at + 1;
                let text = run(&tokens[start..]);
                if text.contains(OPEN) {
                    reader.missed(name, line, RUNS);
                }
                if text.contains(|c: char| c != OPEN && !c.is_whitespace()) {
                    super::embedded(reader, "", &text, line, false, Some(super::Format::Sql));
                }
                for (done, (token, _)) in done[start..].iter_mut().zip(&tokens[start..]) {
                    *done |= matches!(token, Token::Text(_));
                }
                done[at] = true;
            }
            Token::Name(name) if mark(at + 1, '(') => {
                if is_making && at > 0 && (is(at - 1, "function") || is(at - 1, "procedure")) {
                    continue;
                }
                let low = name.to_ascii_lowercase();
                let known = FUNCTIONS.iter().find(|(function, ..)| *function == low);
                if let Some((function, does, how)) = known {
                    let end = at + 2 + end(&tokens[at + 2..]);
                    if reader.file.budget.spend(end - at).is_none() {
                        return reader.missed(function, line, TOO_MUCH);
                    }
                    done[at] = true;
                    let count = arguments(&tokens[at + 2..]).len();
                    // These are words for other things too.
                    let fits = match does {
                        Hash(place) | Hmac(place) | Cipher(place) => count > *place,
                        _ => true,
                    };
                    if fits {
                        call(reader, function, *does, *how, &tokens[at + 2..], line);
                        // Texts in it were looked at, or are data.
                        for (done, (token, _)) in done[at..end].iter_mut().zip(&tokens[at..end]) {
                            *done |= matches!(token, Token::Text(_) | Token::Number(_));
                        }
                    }
                }
            }
            Token::Name(name) if name.eq_ignore_ascii_case("algorithm") => {
                done[at] = true;
                let next = match (mark(at + 1, ':'), mark(at + 1, '=')) {
                    (true, _) => at + 3,
                    (_, true) => at + 2,
                    _ => at + 1,
                };
                match tokens.get(next) {
                    // `algorithm := 'HS256'`
                    Some((Token::Text(value), _)) if next > at + 1 => {
                        named(reader, "ALGORITHM", value, line);
                        done[next] = true;
                    }
                    Some((Token::Name(value), _)) if is_view(value) => {}
                    Some((Token::Name(value), _)) => {
                        named(reader, "ALGORITHM", value, line);
                        done[next] = true;
                    }
                    _ => {}
                }
            }
            Token::Name(name) if name.eq_ignore_ascii_case("identified") => {
                // `IDENTIFIED WITH caching_sha2_password BY '...'`
                let plugin = at + 2;
                if let Some((Token::Name(value), _)) =
                    tokens.get(plugin).filter(|_| is(at + 1, "with"))
                {
                    let algorithm = match &*value.to_ascii_lowercase() {
                        "mysql_native_password" => "SHA-1",
                        "caching_sha2_password" | "sha256_password" => "SHA-256",
                        _ => "",
                    };
                    if !algorithm.is_empty() {
                        named(reader, "IDENTIFIED WITH", algorithm, line);
                        done[plugin] = true;
                    }
                }
            }
            Token::Name(name) if name.eq_ignore_ascii_case("using") => {
                if let Some((Token::Text(value), _)) = tokens.get(at + 1) {
                    if at > 0 && is(at - 1, "encryption") {
                        named(reader, "ENCRYPTION USING", value, line);
                        done[at - 1] = true;
                        done[at + 1] = true;
                    }
                }
            }
            Token::Name(name)
                if name.eq_ignore_ascii_case("require")
                    && (is(at + 1, "ssl") || is(at + 1, "x509")) =>
            {
                reader.tls("REQUIRE SSL", line);
                done[at + 1] = true;
            }
            // `SET password_encryption = 'scram-sha-256'`
            Token::Name(name) if mark(at + 1, '=') || is(at + 1, "to") => {
                let value = match tokens.get(at + 2) {
                    Some((Token::Name(value), _)) => Some((*value).to_owned()),
                    Some((Token::Text(value), _)) => Some(value.clone()),
                    _ => None,
                };
                let is_setting = is(0, "set") || is(0, "alter");
                if let Some(value) =
                    value.filter(|_| is_setting && names_any(name) || is_known(name))
                {
                    named(reader, name, &value, line);
                    done[at] = true;
                    done[at + 2] = true;
                }
            }
            _ => {}
        }
    }
    // Who may use something, and what a point to go back to is called.
    let is_other = [
        "grant",
        "revoke",
        "savepoint",
        "rollback",
        "release",
        "show",
    ];
    if is_other.iter().any(|word| is(0, word)) {
        return;
    }
    for ((token, line), _) in tokens.iter().zip(done).filter(|(_, done)| !done) {
        match token {
            Token::Name(name)
                if word(name.as_bytes()).is_some() && !name.starts_with("pg_stat_") =>
            {
                // An extension brings the functions, which are told where they
                // are used.
                if !name.eq_ignore_ascii_case("pgcrypto") {
                    reader.missed(name, *line, UNKNOWN);
                }
            }
            // Data, unless it is the name of an algorithm and nothing else.
            Token::Text(text)
                if word(text.as_bytes()).is_some() && names::algorithms(text).is_some() =>
            {
                reader.missed("a text", *line, UNKNOWN);
            }
            _ => {}
        }
    }
}

/// Whether a text is run as SQL here. A prepared statement was read where it was
/// prepared, and only functions of PostgreSQL have texts in variables.
fn is_run(tokens: &[(Token, u32)], at: usize, is_inside: bool) -> bool {
    let name = |at: usize| match tokens.get(at) {
        Some((Token::Name(name), _)) => name.to_ascii_lowercase(),
        _ => String::new(),
    };
    let is_mark = |at: usize| matches!(tokens.get(at), Some((Token::Mark('('), _)));
    let is_text = |at: usize| matches!(tokens.get(at), Some((Token::Text(_), _)));
    let own = name(at);
    if own == "from" {
        return at >= 2 && name(at - 2) == "prepare";
    }
    if !matches!(&*own, "execute" | "exec")
        || at > 0 && matches!(&*name(at - 1), "grant" | "revoke")
    {
        return false;
    }
    match &*name(at + 1) {
        "" => is_text(at + 1) || is_mark(at + 1),
        "immediate" | "sp_executesql" => true,
        "n" => is_text(at + 2),
        "function" | "procedure" | "on" | "as" => false,
        _ => is_inside && own == "execute",
    }
}

/// The text that is run, with a mark for each part that isn't written here.
fn run(tokens: &[(Token, u32)]) -> String {
    let mut out = String::new();
    for (at, (token, _)) in tokens.iter().enumerate() {
        match token {
            Token::Text(text) => out.push_str(text),
            Token::Name(name) => match &*name.to_ascii_lowercase() {
                "immediate" | "sp_executesql" if at == 0 => {}
                "n" if matches!(tokens.get(at + 1), Some((Token::Text(_), _))) => {}
                // What is put into the text, or where the answer goes.
                "using" | "into" | "bulk" | "loop" => break,
                _ if out.ends_with(OPEN) => {}
                _ => out.push(OPEN),
            },
            // The values that `sp_executesql` is given.
            Token::Mark(',') if !out.is_empty() => break,
            _ => {}
        }
    }
    out
}

/// `CREATE ALGORITHM = MERGE VIEW` has another meaning.
fn is_view(value: &str) -> bool {
    [
        "merge",
        "temptable",
        "undefined",
        "instant",
        "inplace",
        "copy",
        "default",
    ]
    .iter()
    .any(|word| value.eq_ignore_ascii_case(word))
}

fn is_known(name: &str) -> bool {
    [
        "password_encryption",
        "block_encryption_mode",
        "ssl_min_protocol_version",
        "tls_version",
    ]
    .iter()
    .any(|known| name.eq_ignore_ascii_case(known))
}

/// What a setting or a clause names.
fn named(reader: &mut Reader, name: &str, value: &str, line: u32) {
    // `AES_256`, and `TRIPLE_DES_3KEY`; SQL Server calls its hashes `SHA2_256`.
    match algorithms(value) {
        Some(algorithms) => reader.set(&algorithms, name, line),
        None => reader.setting(&super::meaning::Setting {
            name,
            shown: name,
            value,
            line,
            tls: false,
            named: true,
            kind: "",
            beside: &super::meaning::alone,
        }),
    }
}

fn algorithms(name: &str) -> Option<names::Algorithms> {
    let name = name.split("/pad:").next().unwrap_or(name);
    let short = name
        .to_ascii_uppercase()
        .replace("SHA2_", "SHA")
        .replace("SHA_", "SHA");
    names::algorithms(name).or_else(|| names::algorithms(&short))
}

/// Up to the bracket that closes what was opened before.
fn end(tokens: &[(Token, u32)]) -> usize {
    let mut deep = 0;
    for (at, (token, _)) in tokens.iter().enumerate() {
        match token {
            Token::Mark('(') => deep += 1,
            Token::Mark(')') if deep == 0 => return at,
            Token::Mark(')') => deep -= 1,
            _ => {}
        }
    }
    tokens.len()
}

fn arguments<'a, 't>(tokens: &'a [(Token<'t>, u32)]) -> Vec<&'a [(Token<'t>, u32)]> {
    let tokens = &tokens[..end(tokens)];
    let (mut out, mut deep, mut start) = (Vec::new(), 0, 0);
    for (at, (token, _)) in tokens.iter().enumerate() {
        match token {
            Token::Mark('(') => deep += 1,
            Token::Mark(')') => deep -= 1,
            Token::Mark(',') if deep == 0 => {
                out.push(&tokens[start..at]);
                start = at + 1;
            }
            _ => {}
        }
    }
    if start < tokens.len() {
        out.push(&tokens[start..]);
    }
    out
}

fn call(
    reader: &mut Reader,
    function: &str,
    does: Does,
    how: Option<&'static str>,
    rest: &[(Token, u32)],
    line: u32,
) {
    let arguments = arguments(rest);
    let written = |place: usize| match arguments.get(place) {
        // PostgreSQL can say of a text what it is: `'sha256'::text`.
        Some([(Token::Text(text), _), more @ ..])
            if more
                .iter()
                .all(|(token, _)| matches!(token, Token::Mark(':') | Token::Name(_))) =>
        {
            Some(text.clone())
        }
        Some([(Token::Number(number), _)]) => Some((*number).to_owned()),
        _ => None,
    };
    let known = match does {
        Is(name) => names::algorithms(name),
        Keyed => return reader.missed(function, line, KEYED),
        Pgp(place) => {
            let options = written(place).unwrap_or_default();
            let name = options.split(',').find_map(|option| {
                let (name, value) = option.split_once('=')?;
                (name.trim() == "cipher-algo").then(|| value.trim().to_owned())
            });
            match name.as_deref() {
                None => return reader.missed(function, line, KEYED),
                Some("bf") => names::algorithms("blowfish"),
                Some(name) => names::algorithms(name),
            }
        }
        Bits(place) => match written(place).as_deref() {
            Some("0") => names::algorithms("SHA-256"),
            Some(bits) => names::algorithms(&format!("SHA-{bits}")),
            None => return reader.missed(function, line, CHOSEN),
        },
        Salt(place) => match written(place).as_deref() {
            Some("bf") => names::algorithms("bcrypt"),
            Some("md5") => names::algorithms("MD5"),
            Some("des" | "xdes") => names::algorithms("DES"),
            Some("sha256crypt") => names::algorithms("SHA-256"),
            Some("sha512crypt") => names::algorithms("SHA-512"),
            Some(_) => None,
            None => return reader.missed(function, line, CHOSEN),
        },
        Hash(place) | Hmac(place) | Cipher(place) => {
            let Some(name) = written(place) else {
                return reader.missed(function, line, CHOSEN);
            };
            match does {
                Hmac(_) => names::algorithms(&format!("hmac{name}")),
                // This is what `pgcrypto` calls Blowfish.
                Cipher(_) if name == "bf" || name.starts_with("bf-") => {
                    names::algorithms(&name.replacen("bf", "blowfish", 1))
                }
                _ => algorithms(&name),
            }
        }
    };
    match known {
        Some(algorithms) => {
            for algorithm in algorithms {
                let how = how.filter(|_| algorithm.only_function().is_none());
                reader.found(algorithm, how, function, line, Evidence::OwnCall);
            }
        }
        None => reader.missed(function, line, UNKNOWN),
    }
}
