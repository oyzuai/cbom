//! What a script says of the check of certificates: `rejectUnauthorized: false`,
//! `process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0"`.

use super::{program::Program, tokens::Kind};
use crate::crypto::checks::Checks;

/// Whether a setting with this name says it, and which value turns it off.
fn off(name: &[u8]) -> Option<bool> {
    match name {
        b"rejectUnauthorized" | b"strictSSL" => Some(false),
        b"ignoreHTTPSErrors" | b"acceptInsecureCerts" => Some(true),
        _ => None,
    }
}

/// `None` in place of what is only known when the script runs.
pub(super) type Told = Option<Checks>;

impl Program<'_> {
    /// What is said where this name or text is, if it is a setting for it.
    pub(super) fn checks(&self, index: u32) -> Option<Told> {
        let name = match self.kind(index) {
            Some(Kind::Text) => self.quoted(index),
            _ => self.text(index),
        };
        let is_variable = name == b"NODE_TLS_REJECT_UNAUTHORIZED";
        let is_host = name == b"checkServerIdentity";
        if !is_variable && !is_host && off(name).is_none() {
            return None;
        }
        let start = match self.text(index + 1) {
            b":" if matches!(self.before(index), b"{" | b",") => index + 2,
            b"=" => index + 2,
            // `process.env["NODE_TLS_REJECT_UNAUTHORIZED"] = "0"`
            b"]" if self.text(index + 2) == b"=" => index + 3,
            _ => return None,
        };
        let end = self.value_end(start);
        if is_host {
            return self
                .is_nothing(start, end)
                .then_some(Some(Checks::HostnameOff));
        }
        let Some(value) = self.constant(start, end) else {
            // The type of a setting, and what a function takes it apart into.
            let is_type = end == start + 1
                && matches!(
                    self.text(start),
                    b"boolean" | b"any" | b"unknown" | b"string"
                );
            let is_taken = end == start + 1 && self.text(start) == name;
            return (!is_type && !is_taken).then_some(None);
        };
        let is_off = match off(name) {
            Some(off) => matches!(value, b"false" | b"0" | b"null") != off,
            None => value == b"0",
        };
        let is_unset = value == b"undefined";
        Some(Some(match is_off && !is_unset {
            true => Checks::Off,
            false => Checks::Unseen,
        }))
    }

    /// `false`, `!1` as small scripts have it, `"0"`.
    fn constant(&self, start: u32, end: u32) -> Option<&[u8]> {
        let one = match end.checked_sub(start)? {
            1 => start,
            2 if self.text(start) == b"!" => {
                return match self.text(start + 1) {
                    b"1" => Some(b"false"),
                    b"0" => Some(b"true"),
                    _ => None,
                };
            }
            _ => return None,
        };
        match self.kind(one)? {
            Kind::Text => Some(self.quoted(one)),
            Kind::Number => Some(self.text(one)),
            _ => Some(self.text(one))
                .filter(|text| matches!(*text, b"false" | b"true" | b"null" | b"undefined")),
        }
    }

    /// A function that does nothing and so finds nothing wrong: `() => undefined`,
    /// `function () {}`.
    fn is_nothing(&self, start: u32, end: u32) -> bool {
        let mut at = start;
        if self.text(at) == b"function" {
            at += 1;
            at += u32::from(self.kind(at) == Some(Kind::Name));
        }
        // What it takes: `(a, b)` or `a`.
        at = match self.kind(at) {
            Some(Kind::Open) if self.text(at) == b"(" => self.pair(at) + 1,
            Some(Kind::Name) if self.text(at + 1) == b"=>" => at + 1,
            _ => return false,
        };
        let is_arrow = self.text(at) == b"=>";
        at += u32::from(is_arrow);
        let is_empty = |mut from: u32, to: u32| {
            from += u32::from(self.text(from) == b"return");
            let rest: Vec<_> = (from..to.min(from + 4)).map(|at| self.text(at)).collect();
            matches!(
                rest[..],
                [] | [b";"]
                    | [b"undefined" | b"null"]
                    | [b"undefined" | b"null", b";"]
                    | [b"void", b"0"]
                    | [b"void", b"0", b";"]
            )
        };
        match self.text(at) {
            b"{" => self.pair(at) + 1 == end && is_empty(at + 1, self.pair(at)),
            _ => is_arrow && at < end && is_empty(at, end),
        }
    }
}
