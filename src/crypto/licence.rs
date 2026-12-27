//! Whether a text is a licence, or a list of them. Its name alone doesn't say so: a
//! file called `LICENSE` can hold a key, code or settings just as well.

use super::settings;

/// Whether each line that names cryptography does so as a licence does, and none has
/// something in it that could be a key.
pub(super) fn is_one(bytes: &[u8]) -> bool {
    bytes.split(|byte| *byte == b'\n').all(|line| {
        let mut words = line.split(u8::is_ascii_whitespace);
        !words.any(is_key) && (settings::word(line).is_none() || is_list(line) || is_said(line))
    })
}

/// The letters of a key in base64 or in hexadecimal digits. Addresses have others too.
fn is_key(word: &[u8]) -> bool {
    let is_letter = |byte: &u8| byte.is_ascii_alphanumeric() || b"+/=-_".contains(byte);
    let longest = word
        .split(|byte| !is_letter(byte))
        .max_by_key(|part| part.len());
    longest.is_some_and(|part| {
        part.len() >= 40
            && part.iter().any(u8::is_ascii_digit)
            && part.iter().any(u8::is_ascii_alphabetic)
            && !is_address(word)
    })
}

fn is_address(word: &[u8]) -> bool {
    word.windows(3).any(|three| three == b"://")
}

/// `sha2 0.11.3: MIT OR Apache-2.0`, `crypto-js@4.2.0`, `== aes 0.8.4 ==`
fn is_list(line: &[u8]) -> bool {
    let is_name = |byte: &u8| byte.is_ascii_alphanumeric() || b"@/._+-".contains(byte);
    let is_version = |word: &[u8]| {
        let word = word.rsplit(|byte| *byte == b'@').next().unwrap_or(word);
        let word = word.strip_prefix(b"v").unwrap_or(word);
        word.first().is_some_and(u8::is_ascii_digit)
            // TLS has one dot in its own.
            && word.iter().filter(|byte| **byte == b'.').count() >= 2
    };
    let mut any = false;
    let mut words = line
        .split(|byte| byte.is_ascii_whitespace() || b",:()".contains(byte))
        .filter(|word| !word.iter().all(|byte| *byte == b'='));
    words.all(|word| {
        any |= is_version(word);
        word.iter().all(is_name) && !is_option(word)
    }) && any
}

/// Whole words for a reader, and no code, command or setting.
fn is_said(line: &[u8]) -> bool {
    let mut count = 0;
    let mut names_licence = false;
    for (at, word) in line
        .split(u8::is_ascii_whitespace)
        .filter(|word| !word.is_empty())
        .enumerate()
    {
        if is_option(word) || at == 0 && word[0].is_ascii_lowercase() && is_command(word) {
            return false;
        }
        if is_address(word) {
            continue;
        }
        let start = word.iter().position(|byte| !byte.is_ascii_punctuation());
        let end = word.iter().rposition(|byte| !byte.is_ascii_punctuation());
        let (Some(start), Some(end)) = (start, end) else {
            continue;
        };
        let inside = &word[start..=end];
        // `name(s)`
        let is_code = |byte: &u8| b"=;$|&\\`{}[]<>(\"".contains(byte);
        if inside.iter().any(is_code) && !inside.ends_with(b"(s") {
            return false;
        }
        names_licence |= [&b"licen"[..], b"Licen", b"LICEN"]
            .iter()
            .any(|start| inside.windows(start.len()).any(|part| part == *start));
        let is_letter = |byte: &u8| byte.is_ascii_alphabetic() || b"'-/".contains(byte);
        count += usize::from(inside.len() > 1 && inside.iter().all(is_letter));
    }
    let rest = line.split(u8::is_ascii_whitespace);
    let mut rest = rest.filter(|word| !is_address(word));
    names_licence || count >= 5 || !rest.any(|word| settings::word(word).is_some())
}

/// `-md5`, and not a dash between words.
fn is_option(word: &[u8]) -> bool {
    matches!(word, [b'-', b'-', letter, ..] | [b'-', letter, ..] if letter.is_ascii_alphanumeric())
}

/// Whether a line that begins with this word, in small letters, may be a command.
fn is_command(word: &[u8]) -> bool {
    settings::word(word).is_some()
}
