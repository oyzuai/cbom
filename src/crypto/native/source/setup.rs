//! Source-only PSA and Windows CNG operations. A prior mention of a
//! constant or a handle in a different scope is not setup for this call.
use super::{
    bindings::{Names, Selector, Value},
    constant, named, place, windows, Checks, Evidence,
    Kind::*,
    Known, Reader, SourceCall, Token, MAX_HEAD,
};
use SourceCall::{Resolved, Unrelated, Unresolved};

const WINDOW: &str = "has a PSA or CNG call whose setup or arguments extend beyond 256 tokens";
const PSA: &str = "has a PSA derivation call whose operation or algorithm could not be established";
const CNG: &str =
    "has a CNG call whose handle, provider, flags or algorithm could not be established";

fn word<'a>(tokens: &[Token<'a>]) -> Option<&'a str> {
    match tokens {
        [Token {
            kind: Word(name), ..
        }] => Some(name),
        _ => None,
    }
}

fn output<'a>(tokens: &[Token<'a>]) -> Option<&'a str> {
    match tokens {
        [Token {
            kind: Sign(b'&'), ..
        }, rest @ ..] => word(rest),
        _ => None,
    }
}

fn zero(tokens: &[Token]) -> bool {
    matches!(
        tokens,
        [Token {
            kind: Number(0),
            ..
        }]
    )
}

impl<'a> Names<'a> {
    fn null(&self, tokens: &[Token]) -> bool {
        zero(tokens)
            || word(tokens).is_some_and(|s| matches!(s, "NULL" | "nullptr") && !self.hidden(s))
    }

    fn bound(
        &self,
        name: Option<&str>,
        value: Value,
        at: usize,
        reason: &'static str,
    ) -> Result<(), &'static str> {
        let name = name.ok_or(reason)?;
        let binding = self.get(name).ok_or(reason)?;
        if at.saturating_sub(binding.start) > MAX_HEAD {
            return Err(WINDOW);
        }
        if self.replaced(name) || binding.value != value {
            return Err(reason);
        }
        Ok(())
    }

    fn psa(&self, at: usize, args: &[&[Token]]) -> Result<Known, &'static str> {
        let [operation, choice] = args else {
            return Err(PSA);
        };
        self.bound(output(operation), Value::Operation, at, PSA)?;
        if self.hidden("PSA_ALG_HKDF")
            || self.hidden("PSA_ALG_SHA_256")
            || !choice.iter().map(|t| &t.kind).eq([
                &Word("PSA_ALG_HKDF"),
                &Sign(b'('),
                &Word("PSA_ALG_SHA_256"),
                &Sign(b')'),
            ])
        {
            return Err(PSA);
        }
        Ok((named("HKDF-SHA-256").ok_or(PSA)?, None))
    }

    fn cng_context(&self, opens: bool, args: &[&[Token]]) -> bool {
        self.possible_cng
            || if opens { self.bcrypt } else { self.ncrypt }
            || args
                .get(usize::from(!opens))
                .and_then(|arg| output(arg))
                .and_then(|name| self.get(name))
                .is_some_and(|b| matches!(b.value, Value::Algorithm | Value::Key))
            || args
                .get(if opens { 1 } else { 2 })
                .and_then(|arg| word(arg))
                .is_some_and(|name| name.starts_with("BCRYPT_"))
    }

    fn cng(&self, at: usize, opens: bool, args: &[&[Token<'a>]]) -> Result<Known, &'static str> {
        let selector = *args.get(if opens { 1 } else { 2 }).ok_or(CNG)?;
        use Selector::{Constant, Literal};
        let selected = match selector {
            [Token {
                kind: Text(text), ..
            }] => Literal(text),
            _ => {
                let name = word(selector).ok_or(CNG)?;
                if self.replaced(name) {
                    Constant(self.cng_alias(name).ok_or(CNG)?)
                } else {
                    match self.get(name) {
                        Some(binding) if at.saturating_sub(binding.start) > MAX_HEAD => {
                            return Err(WINDOW)
                        }
                        Some(binding) => match binding.value {
                            Value::Selection(value, _) => value,
                            _ => return Err(CNG),
                        },
                        None if name.starts_with("BCRYPT_") => Constant(name),
                        None => return Err(CNG),
                    }
                }
            }
        };
        let algorithm = match selected {
            Constant("BCRYPT_MLDSA_ALGORITHM") | Literal("ML-DSA") => "ML-DSA",
            Constant("BCRYPT_MLKEM_ALGORITHM") | Literal("ML-KEM") => "ML-KEM",
            // Existing constants and strings such as SHA256 do not
            // require the additional setup evidence.
            Constant(name) => return constant(name).into_iter().next().ok_or(CNG),
            Literal(text) => return windows(text).into_iter().next().ok_or(CNG),
        };
        if self.uncertain(at) {
            return Err(CNG);
        }
        match args {
            [handle, _, provider, flags]
                if opens && self.bcrypt && self.null(provider) && zero(flags) =>
            {
                self.bound(output(handle), Value::Algorithm, at, CNG)?;
            }
            [provider, key, _, _, spec, flags]
                if !opens && self.ncrypt && zero(spec) && zero(flags) =>
            {
                self.bound(word(provider), Value::DefaultProvider, at, CNG)?;
                self.bound(output(key), Value::Key, at, CNG)?;
            }
            _ => return Err(CNG),
        }
        Ok((named(algorithm).ok_or(CNG)?, None))
    }
}

impl Reader<'_, '_> {
    pub(super) fn record_call(
        &mut self,
        decision: SourceCall<Known>,
        at: usize,
        symbol: &str,
        caller: Option<&str>,
    ) {
        match decision {
            Resolved((algorithm, action)) => {
                let site = place(
                    self.file,
                    Evidence::Source,
                    self.all[at].line,
                    symbol,
                    caller,
                );
                if algorithm.name == "TLS" {
                    self.into.found_checked(Checks::Unseen, site);
                } else {
                    self.into.found(algorithm, action, site);
                }
            }
            Unrelated => {}
            Unresolved(reason) => {
                self.reasons.insert(reason);
            }
        }
    }

    fn setup_arguments(&self, at: usize, end: usize) -> Vec<&[Token<'_>]> {
        let mut args = Vec::new();
        let mut start = at + 2;
        let mut pos = start;
        while pos <= end {
            if pos == end || self.all[pos].kind == Sign(b',') {
                let mut stop = pos;
                while start < stop
                    && self.all[start].kind == Sign(b'(')
                    && self.names.pair(start) == Some(stop - 1)
                {
                    start += 1;
                    stop -= 1;
                }
                args.push(&self.all[start..stop]);
                start = pos + 1;
            } else if matches!(self.all[pos].kind, Sign(b'(' | b'[' | b'{')) {
                pos = self.names.pair(pos).unwrap_or(end);
            }
            pos += 1;
        }
        args
    }

    pub(super) fn setup(&mut self, at: usize, word: &str, caller: Option<&str>) -> Option<()> {
        let psa = word == "psa_key_derivation_setup";
        let opens = word == "BCryptOpenAlgorithmProvider";
        let reason = if psa { PSA } else { CNG };
        let decision = if self.names.inactive(at)
            || psa && !self.names.psa && !self.names.possible_psa
            || self
                .names
                .get(word)
                .is_some_and(|b| b.value != Value::Unknown)
        {
            Unrelated
        } else if caller.is_none()
            || self.names.limited
            || psa && self.names.uncertain(at)
            || self.names.hidden(word)
            || psa && !self.names.psa
        {
            Unresolved(reason)
        } else if let Some(end) = self.names.pair(at + 1) {
            if end - at > MAX_HEAD {
                Unresolved(WINDOW)
            } else {
                self.file.budget.spend(end - at + 96)?;
                let args = self.setup_arguments(at, end);
                let choice = if psa {
                    self.names.psa(at, &args)
                } else {
                    self.names.cng(at, opens, &args)
                };
                match choice {
                    Ok(known) => Resolved(known),
                    Err(_) if !psa && !self.names.cng_context(opens, &args) => Unrelated,
                    Err(why) => Unresolved(why),
                }
            }
        } else {
            Unresolved(reason)
        };
        // A fixed, established selector is still visible inside a build
        // guard. Whether that branch is compiled remains unknown.
        if !psa && self.names.uncertain(at) && matches!(decision, Resolved(_)) {
            self.reasons
                .insert("has a CNG call in conditionally compiled code");
        }
        if !psa && matches!(decision, Unresolved(_)) {
            self.chooses = true;
        }
        self.record_call(decision, at, word, caller);
        Some(())
    }
}
