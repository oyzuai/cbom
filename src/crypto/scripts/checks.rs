//! What a script says of the check of certificates: `CURLOPT_SSL_VERIFYPEER`,
//! `verify_mode = OpenSSL::SSL::VERIFY_NONE`, `verify_SSL => 0`.

use super::{
    code::Kind,
    program::Program,
    Language::{self, Lua, Perl, Php, Ruby},
};
use crate::crypto::checks::Checks;

/// How a setting says it.
#[derive(Clone, Copy)]
enum How {
    /// `false`, `0` or a name like `VERIFY_NONE` turns it off.
    Off,
    /// It only takes the name of the host out of it.
    Hostname,
    /// Other things are called like that too, so that a value which isn't known
    /// says nothing.
    Common,
}

/// Settings by their names.
const SETTINGS: &[(Language, &str, How)] = &[
    (Php, "CURLOPT_SSL_VERIFYPEER", How::Off),
    (Php, "CURLOPT_SSL_VERIFYHOST", How::Hostname),
    (Php, "verify_peer", How::Off),
    (Php, "verify_peer_name", How::Hostname),
    (Php, "sslverify", How::Off),
    (Php, "verify", How::Common),
    (Ruby, "verify_mode", How::Off),
    (Ruby, "openssl_verify_mode", How::Off),
    (Ruby, "ssl_verify_mode", How::Off),
    (Ruby, "ssl_verify_peer", How::Off),
    (Ruby, "verify_ssl", How::Off),
    (Ruby, "verify_hostname", How::Hostname),
    (Ruby, "verify", How::Common),
    (Perl, "SSL_verify_mode", How::Off),
    // LWP still asks for a good certificate then.
    (Perl, "verify_hostname", How::Hostname),
    (Perl, "PERL_LWP_SSL_VERIFY_HOSTNAME", How::Hostname),
    (Perl, "verify_SSL", How::Off),
    (Perl, "CURLOPT_SSL_VERIFYPEER", How::Off),
    (Perl, "CURLOPT_SSL_VERIFYHOST", How::Hostname),
    (Lua, "ssl_verify", How::Off),
    (Lua, "ssl_verifypeer", How::Off),
    (Lua, "ssl_verifyhost", How::Hostname),
    (Lua, "verify", How::Common),
];

/// Whether a file names a library that has the settings with common names.
pub(super) fn has_clients(language: Language, bytes: &[u8]) -> bool {
    let words: &[&[u8]] = match language {
        Php => &[b"Guzzle", b"Facades\\Http"],
        Ruby => &[b"HTTParty", b"Faraday"],
        Lua => &[b"ssl"],
        Perl => &[],
    };
    words.iter().any(|word| crate::contains(bytes, word))
}

impl Program<'_> {
    /// What is said where this name or text is, if it is a setting for it. `None`
    /// inside of that is for what is only known when the script runs.
    pub(super) fn checks(&self, index: u32, has_clients: bool) -> Option<(&str, Option<Checks>)> {
        if !matches!(self.kind(index), Some(Kind::Name | Kind::Text)) {
            return None;
        }
        let name = match self.fixed(index) {
            Some(text) => text,
            None => std::str::from_utf8(self.text(index)).ok()?,
        };
        if self.language == Php && name == "withoutVerifying" && self.is_open(index + 1, b"(") {
            return Some((name, Some(Checks::Off)));
        }
        let plain = name.trim_start_matches([':', '\\']).trim_end_matches(':');
        let plain = plain.rsplit("::").next().unwrap_or(plain);
        let (.., how) = SETTINGS
            .iter()
            .find(|(language, known, _)| *language == self.language && *known == plain)?;
        if matches!(how, How::Common) && !has_clients {
            return None;
        }
        // `verify_mode: a`, `:verify_mode => a`, `["verify_mode"] = a`, and
        // `curl_setopt($c, CURLOPT_SSL_VERIFYPEER, a)`
        let mut at = index + 1;
        let is_option = plain.starts_with("CURLOPT_") && self.text(at) == b",";
        at += u32::from(matches!(self.text(at), b"]" | b"}"));
        let gives = is_option
            || matches!(self.text(at), b"=>" | b"=" | b":")
            || name.ends_with(':') && at == index + 1;
        if !gives {
            return None;
        }
        at += u32::from(is_option || matches!(self.text(at), b"=>" | b"=" | b":"));
        let checks = match (self.is_off(at, self.value_end(at)), how) {
            (Some(false), _) => Checks::Unseen,
            (Some(true), How::Hostname) => Checks::HostnameOff,
            (Some(true), _) => Checks::Off,
            (None, How::Common) => return None,
            (None, _) => return Some((name, None)),
        };
        Some((name, Some(checks)))
    }

    /// `None` where the value isn't written there.
    fn is_off(&self, start: u32, end: u32) -> Option<bool> {
        if end <= start || end - start > 8 {
            return None;
        }
        if let Some(text) = self.fixed(start).filter(|_| self.next(start) == end) {
            return Some(matches!(text, "" | "0" | "none"));
        }
        if end == start + 1 {
            if let Some(number) = self.number(start) {
                return Some(number == 0);
            }
        }
        // `OpenSSL::SSL::VERIFY_NONE` and `SSL_VERIFY_NONE()`
        let mut last = end - 1;
        if self.text(last) == b")" && last > start + 1 && self.text(last - 1) == b"(" {
            last -= 2;
        }
        let is_name = |at: u32| {
            self.kind(at) == Some(Kind::Name) || matches!(self.text(at), b"::" | b"." | b"\\")
        };
        if !(start..=last).all(is_name) {
            return None;
        }
        let word = self.text(last);
        if word.ends_with(b"VERIFY_NONE") {
            return Some(true);
        }
        if word.ends_with(b"VERIFY_PEER") {
            return Some(false);
        }
        let word = word.to_ascii_lowercase();
        match &*word {
            _ if last > start => None,
            b"false" => Some(true),
            b"true" => Some(false),
            // What isn't set is what the library does by itself.
            b"nil" | b"null" | b"undef" => Some(false),
            _ => None,
        }
    }
}
