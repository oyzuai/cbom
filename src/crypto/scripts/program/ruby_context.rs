//! Follow a directly constructed Ruby SSLContext until the local escapes,
//! is reassigned or its writer can no longer be identified.

use super::{Kind, Program};
use crate::crypto::{settings, Algorithm, SourceCall};
use std::collections::{BTreeSet, HashMap};

pub(in crate::crypto::scripts) const CONTEXT: &str = "OpenSSL::SSL::SSLContext";
const GROUPS: &str = "sets TLS groups that could not be read";

#[derive(Default)]
pub(in crate::crypto::scripts) struct Contexts<'a> {
    // A block argument must never inherit a local of the same name.
    locals: HashMap<(u32, &'a [u8]), (u32, u32)>,
    replaced: bool,
    shadowed: BTreeSet<&'a str>,
}

impl<'a> Contexts<'a> {
    pub(in crate::crypto::scripts) fn read(
        &mut self,
        p: &'a Program<'a>,
        at: u32,
        is_local: impl FnOnce(u32) -> bool,
    ) -> SourceCall<BTreeSet<Algorithm>> {
        use SourceCall::*;
        if p.kind(at) != Some(Kind::Name) || self.replaced {
            return Unrelated;
        }
        let name = p.text(at);
        // A singleton class or a method on the class object can replace new.
        // Only the receiver being changed matters, not the spelling of the method alone.
        let target = match name {
            b"class" if p.text(at + 1) == b"<<" => Some(at + 2),
            b"def" => Some(at + 1),
            _ => None,
        };
        if let Some(target) = target {
            let mut root = target;
            while p.is_open(root, b"(") {
                p.budget.spend(1);
                root += 1;
            }
            // The shape pass starts the method's scope at `def`. Its
            // receiver is still an expression in the enclosing scope.
            if name == b"def" {
                if let Some(function) = p.shape.functions.get(p.scope_of[at as usize] as usize) {
                    self.locals.remove(&(function.parent, p.text(root)));
                }
            }
            if let Some(last) = p.ssl_context_path(root) {
                let next = if root != target { p.next(target) } else { last };
                if name == b"class"
                    || matches!(p.text(next), b"." | b"::") && p.text(next + 1) == b"new"
                {
                    self.replaced = true;
                }
            }
        }
        if name == b"OpenSSL" && !p.is_member(at) {
            let mut end = at + 1;
            for part in [b"SSL".as_slice(), b"SSLContext"] {
                if p.text(end) != b"::" || p.text(end + 1) != part {
                    break;
                }
                end += 2;
            }
            if p.text(end) == b"=" {
                if let Some(class) = p.class(at).filter(|_| p.before(at) != b"::") {
                    self.shadowed.insert(class);
                } else {
                    self.replaced = true;
                }
            }
        }
        if !name.first().is_some_and(u8::is_ascii_lowercase) && !name.starts_with(b"_")
            || p.is_member(at)
        {
            return Unrelated;
        }
        let scope = p.scope_of[at as usize];
        let key = (scope, name);
        let begins = at == 0 || p.ruby_break(at - 1);
        if begins && p.is_sign(at + 1, b"=") {
            self.locals.remove(&key);
            let from = at + 2;
            let Some(after) = p.ssl_context_path(from) else {
                return Unrelated;
            };
            if p.text(after) != b"." || p.text(after + 1) != b"new" {
                return Unrelated;
            }
            let mut end = after + 2;
            if p.is_open(end, b"(") && p.pair(end) == end + 1 {
                end += 2;
            }
            let root = after - 5;
            if !p.ruby_break(end)
                || is_local(root)
                || p.shape.has_class(p.language, CONTEXT)
                || (root == from
                    && p.class(root)
                        .is_some_and(|class| self.shadowed.contains(class)))
            {
                return Unrelated;
            }
            if self.locals.len() < super::MAX_NAMES {
                let end = p
                    .shape
                    .ruby_assignment_ends
                    .get(&at)
                    .copied()
                    .unwrap_or(u32::MAX);
                self.locals.insert(key, (root, end));
            }
            return Unrelated;
        }
        let Some(&(root, until)) = self.locals.get(&key) else {
            return Unrelated;
        };
        if !begins
            || p.class(root) != p.class(at)
            || p.text(at + 1) != b"."
            || p.text(at + 2) != b"ecdh_curves"
        {
            self.locals.remove(&key);
            return Unrelated;
        }
        if !p.is_sign(at + 3, b"=") {
            return Unrelated;
        }
        if at >= until {
            return Unresolved("sets TLS groups on a context that depends on a branch");
        }
        let Some(value) = p.ruby_group_literal(at + 4) else {
            self.locals.remove(&key);
            return Unresolved(GROUPS);
        };
        match value
            .split(':')
            .map(settings::openssl_agreement)
            .collect::<Option<BTreeSet<_>>>()
        {
            Some(groups) => Resolved(groups),
            None => Unresolved(GROUPS),
        }
    }
}

impl Program<'_> {
    fn ssl_context_path(&self, at: u32) -> Option<u32> {
        let from = at + u32::from(self.text(at) == b"::");
        let path: &[&[u8]] = &[b"OpenSSL", b"::", b"SSL", b"::", b"SSLContext"];
        path.iter()
            .zip(from..)
            .all(|(part, at)| self.text(at) == *part)
            .then_some(from + 5)
    }

    fn ruby_break(&self, at: u32) -> bool {
        matches!(self.kind(at), None | Some(Kind::End)) || self.is_sign(at, b";")
    }

    fn ruby_group_literal(&self, at: u32) -> Option<&str> {
        let value = self.fixed(at)?;
        if !self.ruby_break(self.next(at)) {
            return None;
        }
        let raw = match self.text(at) {
            [b'\'', inner @ .., b'\''] => inner,
            b"\"" if self.is_parts(at) && self.text(self.pair(at)) == b"\"" => self
                .bytes
                .get(self.start(at) + 1..self.start(self.pair(at)))?,
            _ => return None,
        };
        self.budget.spend(raw.len().saturating_mul(16))?;
        (raw == value.as_bytes() && !raw.contains(&b'\\')).then_some(value)
    }
}
