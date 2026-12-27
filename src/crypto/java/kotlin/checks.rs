//! Whether code in Kotlin turns the check of certificates off. Its words are
//! handed on in the order of Java's, with an end behind each statement, and all
//! that Java has no such words for is said to be unknown.

use super::{
    Modifiers, Parser, Result, What, ADDS, ARROW, COMPARES, ELSE, HANDLE, INFERRED, INSERT, LOGIC,
    QUOTE, RANGE, SETS, SURE,
};
use crate::{
    crypto::{
        checks::body::{self, Body, Piece, Pieces},
        java::{
            checks::{self, Asked},
            parse::Type,
            program::Name,
        },
    },
    SPENT,
};

/// Part of a file, as it would be in Java.
#[derive(Default)]
struct Written<'a> {
    /// With the end of each bracket.
    pieces: Vec<(Piece<'a>, usize)>,
    /// Where each statement begins that isn't in one of the others.
    starts: Vec<usize>,
}

impl Written<'_> {
    /// Say what the last statement gives, as Kotlin does without a word.
    fn returns_last(&mut self) {
        let Some(start) = self.starts.last().copied() else {
            return;
        };
        let has_word = matches!(self.piece(start), Piece::Word("return" | "throw"));
        if has_word {
            return;
        }
        for (_, close) in &mut self.pieces {
            *close += usize::from(*close >= start);
        }
        self.pieces.insert(start, (Piece::Word("return"), 0));
    }
}

impl Pieces for Written<'_> {
    fn piece(&self, at: usize) -> Piece<'_> {
        self.pieces.get(at).map_or(Piece::Other, |piece| piece.0)
    }

    fn close(&self, at: usize) -> usize {
        self.pieces.get(at).map_or(at, |piece| piece.1)
    }
}

/// Whether a line that ends with this goes on in the next one.
fn goes_on(what: What) -> bool {
    match what {
        What::Name(word) => matches!(word, "else" | "in" | "is" | "as" | "try" | "do" | "finally"),
        What::Sign(sign) => matches!(
            sign,
            b'(' | b'['
                | b'{'
                | b','
                | b'.'
                | b'='
                | b'+'
                | b'-'
                | b'*'
                | b'/'
                | b'%'
                | b'!'
                | b':'
                | b';'
                | b'<'
                | b'@'
                | ARROW
                | HANDLE
                | RANGE
                | LOGIC
                | COMPARES
                | ADDS
                | SETS
                | ELSE
        ),
        _ => false,
    }
}

/// Whether a line that starts with this belongs to the one before.
fn goes_with(what: What) -> bool {
    match what {
        What::Name(word) => matches!(word, "else" | "catch" | "finally" | "as"),
        What::Sign(sign) => matches!(sign, b'.' | b'}' | b':' | LOGIC | ELSE | COMPARES),
        _ => false,
    }
}

impl<'a> Parser<'a, '_> {
    /// `None` if there is something that Java writes in another way: a block that
    /// is a value, `when`, or `?:`.
    fn as_java(&self, from: usize, to: usize) -> Result<Option<Written<'a>>> {
        self.budget.spend(16 * (to - from)).ok_or(SPENT)?;
        let mut out = Written::default();
        let mut open = Vec::new();
        // Where what is asked in the last `if`, `while`, `for` or `catch` ends.
        let mut asked = None;
        let mut at = from;
        while at < to {
            let token = self.tokens[at];
            let before = (at > from).then(|| self.tokens[at - 1].what);
            let is_asked = asked.is_some_and(|end| at == end + 1);
            let is_other = token.is_first
                && !is_asked
                && before.is_some_and(|before| !goes_on(before))
                && !goes_with(token.what);
            if is_other {
                out.pieces.push((Piece::Sign(b';'), 0));
            }
            let is_start = is_other
                || is_asked
                || matches!(
                    before,
                    None | Some(What::Sign(b';' | b'{' | b'}') | What::Name("else"))
                );
            let is_text = matches!(before, Some(What::Sign(INSERT)));
            if open.is_empty() && (is_other || matches!(before, None | Some(What::Sign(b';')))) {
                out.starts.push(out.pieces.len());
            }
            let is_called = self.tokens.get(at + 1).map(|token| token.what)
                == Some(What::Sign(b'('))
                && at + 1 < to;
            let piece = match token.what {
                What::Name("when" | "fun" | "object" | "class" | "break" | "continue") => {
                    return Ok(None)
                }
                What::Name("if" | "try" | "do") if !is_start => return Ok(None),
                What::Name(word) => {
                    if is_called && matches!(word, "if" | "while" | "for" | "catch") {
                        asked = Some(self.closes[at + 1] as usize);
                    }
                    // What makes an object has no word of its own.
                    let is_made = is_called
                        && word.starts_with(char::is_uppercase)
                        && before != Some(What::Sign(b'.'));
                    if is_made {
                        out.pieces.push((Piece::Word("new"), 0));
                    }
                    // `return@verify true`
                    if word == "return" && self.tokens[at + 1].what == What::Sign(b'@') {
                        at += 2;
                    }
                    Piece::Word(word)
                }
                What::Quoted(word) => Piece::Word(word),
                What::Sign(ELSE) => return Ok(None),
                What::Sign(b'{') if !(is_text || is_asked) => {
                    let is_block =
                        matches!(before, Some(What::Name("else" | "try" | "do" | "finally")));
                    if !is_block {
                        return Ok(None);
                    }
                    Piece::Sign(b'{')
                }
                What::Sign(SURE) => {
                    at += 1;
                    continue;
                }
                What::Sign(ARROW) => Piece::Arrow,
                What::Sign(LOGIC) => Piece::Or,
                What::Sign(QUOTE | INSERT | HANDLE | RANGE | COMPARES | ADDS | SETS) => {
                    Piece::Other
                }
                What::Sign(sign) => Piece::Sign(sign),
                _ => Piece::Other,
            };
            match piece {
                Piece::Sign(b'(' | b'[' | b'{') => open.push(out.pieces.len()),
                Piece::Sign(b')' | b']' | b'}') => {
                    if let Some(open) = open.pop() {
                        out.pieces[open].1 = out.pieces.len();
                    }
                }
                _ => {}
            }
            out.pieces.push((piece, 0));
            at += 1;
        }
        out.pieces.push((Piece::Sign(b';'), 0));
        Ok(Some(out))
    }

    /// The name of a type without where it is from, and how many arrays it is in.
    /// The file can have another name for it.
    fn simple(&self, kind: Type) -> (&str, u8) {
        const MOST: usize = 16;
        let Type {
            mut name,
            mut arrays,
        } = kind;
        // They can also stand for each other.
        for _ in 0..MOST {
            if let Some(kind) = self.unit.aliases.get(&name) {
                (name, arrays) = (kind.name, arrays.saturating_add(kind.arrays));
            } else if let Some(own) = self.renamed.get(&name) {
                name = *own;
                break;
            } else {
                break;
            }
        }
        let name = self.program.name(name);
        let last = name.rsplit(['.', '/', '$']).next().unwrap_or(name);
        (last, arrays)
    }

    /// What a function without a name is for behind this word.
    fn asked_by(&self, word: &str) -> Option<Asked> {
        let name = self.program.find(word);
        let known = name.map(|name| self.simple(Type { name, arrays: 0 }).0);
        checks::asked_of(known.unwrap_or(word))
    }

    fn tells(&mut self, asked: Asked, at: usize, body: Option<Body>, is_only: bool) {
        let verdict = match &body {
            Some(body) => asked.verdict(body),
            None => Some(false),
        };
        if let Some(is_certain) = verdict {
            let line = self.tokens.get(at).map_or(0, |token| token.line);
            let what = (self.method, line, asked, is_certain && is_only);
            self.unit.unchecked.push(what);
        }
    }

    /// Look again at the code of a method that says whether to go on with a
    /// connection. It ends here.
    pub(super) fn unchecked(
        &mut self,
        number: u32,
        from: usize,
        modifiers: Modifiers,
    ) -> Result<()> {
        let method = &self.unit.methods[number as usize];
        if !method.has_code || !(2..=4).contains(&method.parameters.len()) {
            return Ok(());
        }
        let kinds = method.parameters.iter();
        let kinds: Vec<_> = kinds.map(|kind| self.simple(*kind)).collect();
        // `fun verify(host: String, session: SSLSession) = true`
        let back = match self.simple(method.returns).0 {
            INFERRED => "boolean",
            back => back,
        };
        let name = self.program.name(method.name);
        let asked = checks::asked_in_source(name, &kinds, back);
        let is_known = asked.is_some();
        // Another file can have a name of its own for the type.
        let is_like_it = name == "checkServerTrusted" && modifiers.is_override;
        let may_verify = name == "verify" && modifiers.is_override && back == "boolean";
        let session = match (kinds.as_slice(), &*method.parameters) {
            ([(_, 0), (_, 0)], [_, session]) if may_verify => Some(session.name),
            _ => None,
        };
        let is_block = self.tokens[from].what == What::Sign(b'{');
        let to = self.at - usize::from(is_block);
        let method = std::mem::replace(&mut self.method, number);
        let read = if let Some(asked) = asked.or(is_like_it.then_some(Asked::Manager)) {
            self.decides(asked, from + 1, to, !is_block)
                .map(|body| self.tells(asked, from + 1, body, is_known))
        } else if let Some(session) = session {
            self.decides(Asked::Verifier, from + 1, to, !is_block)
                .map(|body| self.may_tell(session, from + 1, body))
        } else {
            Ok(())
        };
        self.method = method;
        read
    }

    /// The same for the code between two places.
    fn decides(
        &mut self,
        asked: Asked,
        from: usize,
        to: usize,
        is_value: bool,
    ) -> Result<Option<Body>> {
        let first = self.tokens[from].what;
        let is_throw = first == What::Name("throw");
        // Java's `if` and `try` give nothing.
        let is_choice = is_value && matches!(first, What::Name("if" | "try"));
        Ok(match self.as_java(from, to)?.filter(|_| !is_choice) {
            None => None,
            Some(written) => {
                let within = (0, written.pieces.len() - 1);
                let read = match is_value && !is_throw {
                    true => body::answer(asked.check(), &written, within, self.budget),
                    false => body::read(asked.check(), &written, within, self.budget),
                };
                Some(read.ok_or(SPENT)?)
            }
        })
    }

    /// What the function without a name is for whose bracket is at this place, if
    /// what is before it says so, and whether it is always the one that is used.
    pub(super) fn is_asked(&self, open: usize) -> Result<Option<(Asked, bool)>> {
        const FAR: usize = 128;
        let before = |back: usize| open.checked_sub(back).map(|at| self.tokens[at].what);
        let name = |back: usize| match before(back) {
            Some(What::Name(name)) => Some(name),
            _ => None,
        };
        // `HostnameVerifier { … }`
        if let Some(asked) = name(1).and_then(|name| self.asked_by(name)) {
            return Ok(Some((asked, true)));
        }
        // `loadTrustMaterial(null) { … }`, or among what is in the brackets.
        let is_behind = before(1) == Some(What::Sign(b')'));
        let (mut depth, mut is_only) = (0_usize, true);
        for back in 1..FAR {
            self.budget.spend(1).ok_or(SPENT)?;
            match before(back) {
                Some(What::Sign(b')' | b']' | b'}')) => depth += 1,
                Some(What::Sign(b'(')) if depth <= usize::from(is_behind) => {
                    let asked = name(back + 1).and_then(|name| self.asked_by(name));
                    return Ok(asked.map(|asked| (asked, is_only)));
                }
                Some(What::Sign(b'(' | b'[' | b'{')) if depth > 0 => depth -= 1,
                Some(What::Sign(b'[' | b'{' | b';')) | None => break,
                Some(What::Name("if" | "else" | "when") | What::Sign(ELSE)) if depth == 0 => {
                    is_only = false;
                }
                _ => {}
            }
        }
        Ok(None)
    }

    /// The function that ends here, with its code from the first of these on.
    pub(super) fn lets_through(&mut self, asked: Option<(Asked, bool)>, from: usize) -> Result<()> {
        let Some((asked, is_only)) = asked else {
            return Ok(());
        };
        let body = self.answer(asked, from)?;
        self.tells(asked, from, body, is_only);
        Ok(())
    }

    /// The same for `Name { a, b -> true }`, if the name is one that another file
    /// can say to be a type that is asked. All that take two are read alike.
    pub(super) fn may_let_through(&mut self, open: usize, from: usize) -> Result<()> {
        let before = |back: usize| open.checked_sub(back).map(|at| self.tokens[at].what);
        // `Name({ a, b -> true })`
        let is_inside = before(1) == Some(What::Sign(b'('));
        let Some(What::Name(name)) = before(1 + usize::from(is_inside)) else {
            return Ok(());
        };
        let body = self.answer(Asked::Verifier, from)?;
        let name = self.number_of(name);
        self.may_tell(name, from, body);
        Ok(())
    }

    /// Tell it if this name is found to be that of a type which says so.
    fn may_tell(&mut self, name: Name, at: usize, body: Option<Body>) {
        let verdict = body.map_or(Some(false), |body| Asked::Verifier.verdict(&body));
        if let Some(is_certain) = verdict {
            let line = self.tokens.get(at).map_or(0, |token| token.line);
            let what = (self.method, line, name, is_certain);
            self.unit.unnamed.push(what);
        }
    }

    /// What the function answers that ends here.
    fn answer(&mut self, asked: Asked, from: usize) -> Result<Option<Body>> {
        let to = self.at - 1;
        Ok(match self.as_java(from, to)? {
            None => None,
            Some(mut written) => {
                // Whether the last one is a value isn't told for these.
                let last = written.starts.last().map(|start| written.piece(*start));
                match last {
                    Some(Piece::Word("if" | "try" | "do" | "for" | "while")) => None,
                    _ => {
                        written.returns_last();
                        let within = (0, written.pieces.len() - 1);
                        let read = body::read(asked.check(), &written, within, self.budget);
                        Some(read.ok_or(SPENT)?)
                    }
                }
            }
        })
    }
}
