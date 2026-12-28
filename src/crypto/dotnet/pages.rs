//! The code in ASP.NET pages. Markup is kept out of the .NET name resolver.

use std::borrow::Cow;

use super::{
    basic,
    declare::{self, Unit},
    tokens::{self, Token, What, Words, CLASS, USING, VOID},
};
use crate::{
    crypto::{linux_kernel::source_code as kernel, Cryptography, File},
    Budget, SPENT,
};

const WEB: &str = "has an ASP.NET block or attribute that is not read";
const RAZOR: &str = "has a Razor block, directive or attribute that is not read";
const LANGUAGE: &str = "has ASP.NET code whose language is missing, unknown or conflicting";
const PAGE_LIMIT: &str = "has more ASP.NET code than is read of one page";
const MAX_PIECES: usize = 1 << 14;
const MAX_TOKENS: usize = 1 << 19;

type Result<T> = std::result::Result<T, &'static str>;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Language {
    Csharp,
    Basic,
}

impl Language {
    fn of(text: &str) -> Option<Self> {
        if ["c#", "csharp", "cs"]
            .iter()
            .any(|name| text.eq_ignore_ascii_case(name))
        {
            Some(Self::Csharp)
        } else if text.eq_ignore_ascii_case("vb") || text.eq_ignore_ascii_case("visualbasic") {
            Some(Self::Basic)
        } else {
            None
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Form {
    Import,
    Members,
    Statements,
    Expression,
    Whole,
}

struct Piece<'a> {
    text: &'a str,
    line: u32,
    form: Form,
}

#[derive(Default)]
struct Web<'a> {
    pieces: Vec<Piece<'a>>,
    language: Option<Language>,
    gap: Option<&'static str>,
}

impl<'a> Web<'a> {
    fn push(&mut self, text: &'a str, line: u32, form: Form, budget: &Budget) -> Result<()> {
        budget.spend(text.len() + 32).ok_or(SPENT)?;
        if self.pieces.len() >= MAX_PIECES {
            return Err(PAGE_LIMIT);
        }
        if !text.trim().is_empty() {
            self.pieces.push(Piece { text, line, form });
        }
        Ok(())
    }

    fn language(&mut self, text: &str) {
        let value = Language::of(text);
        if value.is_none() || self.language.is_some_and(|old| Some(old) != value) {
            self.gap = Some(LANGUAGE);
        } else {
            self.language = value;
        }
    }
}

struct Text<'a> {
    rest: &'a str,
    line: u32,
    for_kernel: bool,
}

impl<'a> Text<'a> {
    fn new(text: &'a str) -> Self {
        Self {
            rest: text.trim_start_matches('\u{feff}'),
            line: 1,
            for_kernel: false,
        }
    }

    fn take(&mut self, bytes: usize) -> &'a str {
        let (text, rest) = self.rest.split_at(bytes);
        self.rest = rest;
        self.line += text.bytes().filter(|&c| c == b'\n').count() as u32;
        text
    }

    fn until(&mut self, end: &str) -> Option<&'a str> {
        let bytes = self.rest.find(end)?;
        let text = self.take(bytes);
        self.take(end.len());
        Some(text)
    }
}

fn is_name(c: char) -> bool {
    c.is_alphanumeric() || c == '_'
}

fn name_len(text: &str) -> usize {
    text.find(|c| !is_name(c)).unwrap_or(text.len())
}

/// The tag and its quoted values. ASP.NET directives use the same spelling
/// for attributes, without the angle brackets.
fn attributes(mut text: &str) -> impl Iterator<Item = Result<(&str, &str)>> {
    std::iter::from_fn(move || {
        text = text.trim_start();
        if text.is_empty() || text == "/" {
            return None;
        }
        let broken = || Some(Err(WEB));
        let bytes = text
            .find(|c: char| c.is_whitespace() || c == '=')
            .unwrap_or(text.len());
        let (name, rest) = text.split_at(bytes);
        let Some(rest) = rest.trim_start().strip_prefix('=') else {
            text = rest;
            return Some(Ok((name, "")));
        };
        let rest = rest.trim_start();
        let value = match rest.chars().next() {
            Some(quote @ ('\'' | '"')) => rest[1..].split_once(quote),
            Some(_) => {
                let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
                Some(rest.split_at(end))
            }
            None => None,
        };
        match value {
            Some((value, rest)) => {
                text = rest;
                Some(Ok((name, value)))
            }
            None => {
                text = "";
                broken()
            }
        }
    })
}

fn has_prefix(text: &str, prefix: &str) -> bool {
    text.get(..prefix.len())
        .is_some_and(|part| part.eq_ignore_ascii_case(prefix))
}

fn script_open(text: &str) -> bool {
    has_prefix(text, "<script") && text[7..].starts_with(|c: char| c.is_whitespace() || c == '>')
}

fn tag_end(text: &str, budget: &Budget) -> Result<Option<usize>> {
    let mut quote = None;
    for (at, c) in text.char_indices() {
        budget.spend(1).ok_or(SPENT)?;
        match (quote, c) {
            (None, '>') => return Ok(Some(at)),
            (None, '\'' | '"') => quote = Some(c),
            (Some(wanted), actual) if wanted == actual => quote = None,
            _ => {}
        }
    }
    Ok(None)
}

fn web<'a>(text: &'a str, handler: bool, budget: &Budget, code: &mut Web<'a>) -> Result<()> {
    let mut stream = Text::new(text);
    while !stream.rest.is_empty() {
        budget.spend(1).ok_or(SPENT)?;
        let line = stream.line;
        if stream.rest.starts_with("<%--") {
            stream.take(4);
            stream.until("--%>").ok_or(WEB)?;
        } else if stream.rest.starts_with("<%@") {
            stream.take(3);
            let directive = stream.until("%>").ok_or(WEB)?.trim();
            budget.spend(directive.len()).ok_or(SPENT)?;
            let (name, attrs) = directive.split_at(name_len(directive));
            for attribute in attributes(attrs) {
                let (key, value) = attribute?;
                if key.eq_ignore_ascii_case("language") {
                    code.language(value);
                }
                if name.eq_ignore_ascii_case("import") && key.eq_ignore_ascii_case("namespace") {
                    code.push(value, line, Form::Import, budget)?;
                }
                if value.contains("<%") {
                    code.gap.get_or_insert(WEB);
                }
            }
            if handler
                && (name.eq_ignore_ascii_case("webhandler")
                    || name.eq_ignore_ascii_case("webservice"))
            {
                let tail = stream.rest.trim_start();
                stream.take(stream.rest.len() - tail.len());
                if !tail.starts_with("<%@") {
                    code.push(tail, stream.line, Form::Whole, budget)?;
                    break;
                }
            }
        } else if stream.rest.starts_with("<%") {
            stream.take(2);
            let form = match stream.rest.as_bytes().first() {
                Some(b'=' | b':' | b'#') => {
                    stream.take(1);
                    if stream.rest.starts_with(':') {
                        stream.take(1);
                    }
                    Form::Expression
                }
                Some(b'$') => {
                    stream.until("%>").ok_or(WEB)?;
                    code.gap.get_or_insert(WEB);
                    continue;
                }
                _ => Form::Statements,
            };
            let part = stream.until("%>").ok_or(WEB)?;
            code.push(part, line, form, budget)?;
        } else if has_prefix(stream.rest, "<object")
            && stream.rest[7..].starts_with(|c: char| c.is_whitespace() || c == '>')
        {
            let end = tag_end(stream.rest, budget)?.ok_or(WEB)?;
            let tag = &stream.rest[7..end];
            if attributes(tag).any(|attr| {
                attr.is_ok_and(|(key, value)| {
                    key.eq_ignore_ascii_case("runat") && value.eq_ignore_ascii_case("server")
                })
            }) {
                code.gap
                    .get_or_insert("has a declarative ASP.NET server object");
            }
            stream.take(7);
        } else if script_open(stream.rest) {
            let end = tag_end(stream.rest, budget)?.ok_or(WEB)?;
            budget.spend(end + 1).ok_or(SPENT)?;
            let (tag, _) = stream.rest.split_at(end);
            let mut server = false;
            let mut external = false;
            let mut language = None;
            for attribute in attributes(&tag[7..]) {
                let (key, value) = attribute?;
                if key.eq_ignore_ascii_case("runat") {
                    server = value.eq_ignore_ascii_case("server");
                }
                if key.eq_ignore_ascii_case("language") {
                    language = Some(value);
                }
                if key.eq_ignore_ascii_case("src") {
                    external = true;
                }
            }
            if !server || tag.contains("<%") {
                // Keep looking for ASP.NET expressions in a client script tag.
                stream.take(7);
                if server {
                    code.gap.get_or_insert(WEB);
                }
                continue;
            }
            if let Some(language) = language {
                code.language(language);
            }
            stream.take(end + 1);
            let line = stream.line;
            if external {
                code.gap.get_or_insert(WEB);
                if tag.ends_with('/') {
                    continue;
                }
            }
            let end = stream
                .rest
                .match_indices('<')
                .find_map(|(at, _)| {
                    let rest = &stream.rest[at..];
                    if !has_prefix(rest, "</script") {
                        return None;
                    }
                    rest[8..].trim_start().starts_with('>').then_some(at)
                })
                .ok_or(WEB)?;
            let part = stream.take(end);
            stream.until(">").ok_or(WEB)?;
            code.push(part, line, Form::Members, budget)?;
        } else {
            // A file that is put in here can have any code, and a control can
            // make what it has the name of.
            let is_included = stream
                .rest
                .strip_prefix("<!--")
                .is_some_and(|rest| has_prefix(rest.trim_start(), "#include"));
            if is_included || has_prefix(stream.rest, "System.Security.Cryptography") {
                code.gap.get_or_insert(WEB);
            }
            // A malformed handler without a directive is still source we didn't read.
            if handler && !stream.rest.starts_with(char::is_whitespace) {
                code.gap.get_or_insert(LANGUAGE);
            }
            let next = stream.rest.chars().next().ok_or(WEB)?.len_utf8();
            stream.take(next);
        }
    }
    Ok(())
}

fn token(what: What) -> Token {
    Token { what, line: 1 }
}

fn sign(value: u8) -> Token {
    token(What::Sign(value))
}

fn word(value: u32) -> Token {
    token(What::Name(value))
}

#[derive(Default)]
struct Code {
    imports: Vec<Token>,
    members: Vec<Token>,
    render: Vec<Token>,
    gap: Option<&'static str>,
}

impl Code {
    fn check_size(&self) -> Result<()> {
        (self.imports.len() + self.members.len() + self.render.len() <= MAX_TOKENS)
            .then_some(())
            .ok_or(PAGE_LIMIT)
    }

    fn push(&mut self, form: Form, tokens: Vec<Token>, gap: Option<&'static str>) -> Result<()> {
        self.gap = self.gap.or(gap);
        match form {
            Form::Import => self.imports.extend(tokens),
            Form::Members => self.members.extend(tokens),
            Form::Statements | Form::Expression => {
                self.render.extend(tokens);
                if form == Form::Expression {
                    self.render.push(sign(b';'));
                }
            }
            Form::Whole => self.imports.extend(tokens),
        }
        self.check_size()
    }

    fn finish(
        mut self,
        page: u32,
        words: &mut Words,
        budget: &Budget,
        basic: bool,
    ) -> Result<Unit> {
        if !self.members.is_empty() || !self.render.is_empty() {
            let render = words.number("<Render>");
            self.imports.extend([word(CLASS), word(page), sign(b'{')]);
            self.imports.append(&mut self.members);
            self.imports
                .extend([word(VOID), word(render), sign(b'('), sign(b')'), sign(b'{')]);
            self.imports.append(&mut self.render);
            self.imports.extend([sign(b'}'), sign(b'}')]);
        }
        declare::from_tokens(self.imports, self.gap, words, budget, basic)
    }
}

fn csharp(
    text: &str,
    line: u32,
    words: &mut Words,
    budget: &Budget,
    for_kernel: bool,
) -> Result<(Vec<Token>, Option<&'static str>)> {
    budget.spend(text.len() + 1).ok_or(SPENT)?;
    let (mut out, gap) = if for_kernel {
        let (out, whole) = tokens::for_kernel(text, words);
        (out, (!whole).then_some(tokens::NOT_WHOLE))
    } else {
        tokens::tokens(text, words, budget)?
    };
    for token in &mut out {
        token.line += line - 1;
    }
    Ok((out, gap))
}

pub(in crate::crypto) fn kernel(
    into: &mut Cryptography,
    file: &File,
    text: &str,
    source: super::DotnetSource,
) -> Result<bool> {
    use super::DotnetSource;

    if matches!(source, DotnetSource::Razor) {
        let text = super::source::lines(Cow::Borrowed(text));
        let mut stream = Text::new(&text);
        stream.for_kernel = true;
        let mut words = Words::default();
        let mut code = Code::default();
        let read = razor_code(stream, &mut words, file.budget, &mut code);
        if read == Err(SPENT) {
            return Err(SPENT);
        }
        let words = &words;
        let tokens = [code.imports, code.members, code.render]
            .into_iter()
            .flat_map(|part| {
                part.into_iter()
                    .map(move |token| kernel_token(token.what, words))
                    .chain(std::iter::once(kernel::Token::End))
            });
        kernel::look(into, file, tokens, 0)?;
        return Ok(read.is_ok() && code.gap.is_none());
    }

    let mut page = Web::default();
    let read = web(
        text,
        matches!(source, DotnetSource::Handler),
        file.budget,
        &mut page,
    );
    if read == Err(SPENT) {
        return Err(SPENT);
    }
    let Web {
        pieces,
        language,
        gap,
    } = page;
    let mut pieces = pieces
        .into_iter()
        .filter(|piece| piece.form != Form::Import)
        .peekable();
    let whole = read.is_ok() && gap.is_none() && (language.is_some() || pieces.peek().is_none());
    let pieces = pieces.map(|piece| piece.text);
    let read = if language == Some(Language::Basic) {
        kernel::look_text(into, file, pieces, Some("vb"))?
    } else {
        kernel_csharp(into, file, pieces)?
    };
    Ok(whole && read)
}

pub(in crate::crypto) fn kernel_csharp<'a>(
    into: &mut Cryptography,
    file: &File,
    pieces: impl IntoIterator<Item = &'a str>,
) -> Result<bool> {
    let mut words = Words::default();
    let mut code = Vec::new();
    let mut whole = true;
    for piece in pieces {
        let piece = super::source::lines(Cow::Borrowed(piece));
        let (tokens, read) = tokens::for_kernel(&piece, &mut words);
        code.extend(tokens);
        code.push(token(What::End));
        whole &= read;
        if code.len() > tokens::MAX_TOKENS {
            whole = false;
            break;
        }
    }
    kernel::look(
        into,
        file,
        code.into_iter()
            .map(|token| kernel_token(token.what, &words)),
        0,
    )?;
    Ok(whole)
}

fn kernel_token(what: What, words: &Words) -> kernel::Token<'_> {
    use kernel::Token;

    match what {
        What::Name(word) => Token::Word(words.text(word)),
        What::Text(word) => Token::Text(words.text(word)),
        What::Number(number) => Token::Number(number.cast_unsigned()),
        What::Sign(b';') | What::End => Token::End,
        What::Sign(sign) => match sign {
            b'=' => Token::Sign("="),
            b'.' => Token::Sign("."),
            tokens::ARROW => Token::Sign("=>"),
            tokens::SCOPE => Token::Sign("::"),
            b'(' => Token::Sign("("),
            b')' => Token::Sign(")"),
            b'[' => Token::Sign("["),
            b']' => Token::Sign("]"),
            b'{' => Token::Sign("{"),
            b'}' => Token::Sign("}"),
            b',' => Token::Sign(","),
            b':' => Token::Sign(":"),
            _ => Token::Other,
        },
        _ => Token::Other,
    }
}

pub(super) fn read(
    text: &str,
    path: &str,
    razor: bool,
    handler: bool,
    words: &mut Words,
    names: &mut basic::Names,
    budget: &Budget,
) -> Result<(Unit, bool)> {
    let page = words.number(&super::short(&format!("<Page:{path}>")));
    if razor {
        let mut code = Code::default();
        razor_code(Text::new(text), words, budget, &mut code).map_err(as_razor)?;
        return Ok((
            code.finish(page, words, budget, false).map_err(as_razor)?,
            false,
        ));
    }
    let mut web_code = Web::default();
    web(text, handler, budget, &mut web_code).map_err(|reason| {
        if reason == PAGE_LIMIT {
            SPENT
        } else {
            reason
        }
    })?;
    let Web {
        pieces,
        language,
        gap,
    } = web_code;
    let basic = language == Some(Language::Basic);
    let mut code = Code {
        gap,
        ..Code::default()
    };
    if gap == Some(LANGUAGE) {
        return Err(LANGUAGE);
    }
    if pieces.iter().any(|piece| piece.form != Form::Import) && language.is_none() {
        return Err(LANGUAGE);
    }
    if basic {
        let mut lower = basic::Lower::new(words, names, budget);
        if let Some(import) = basic::import("System", lower.words, lower.names, budget)? {
            lower.imports.push(import);
        }
        for piece in pieces.iter().filter(|piece| piece.form == Form::Import) {
            if let Some(import) = basic::import(piece.text, lower.words, lower.names, budget)? {
                lower.imports.push(import);
            }
        }
        for form in [Form::Whole, Form::Members] {
            for piece in pieces.iter().filter(|piece| piece.form == form) {
                lower.fragment(piece.text, piece.line, false)?;
            }
            lower.whole()?;
            code.push(form, std::mem::take(&mut lower.out), lower.gap)?;
        }
        for piece in &pieces {
            if matches!(piece.form, Form::Statements | Form::Expression) {
                // This body is already inside the synthetic Render method.
                lower.render(piece.text, piece.line, piece.form == Form::Expression)?;
            }
        }
        lower.whole()?;
        code.push(Form::Statements, lower.out, lower.gap)?;
        let imports = lower.imports;
        let mut unit = code.finish(page, words, budget, true).map_err(as_web)?;
        unit.usings.extend(imports);
        return Ok((unit, true));
    }
    for piece in pieces {
        let (mut tokens, gap) =
            csharp(piece.text, piece.line, words, budget, false).map_err(as_web)?;
        if piece.form == Form::Import {
            let mut import = vec![word(USING)];
            import.append(&mut tokens);
            import.push(sign(b';'));
            tokens = import;
        }
        code.push(piece.form, tokens, gap)?;
    }
    Ok((
        code.finish(page, words, budget, false).map_err(as_web)?,
        false,
    ))
}

fn as_web(reason: &'static str) -> &'static str {
    if matches!(reason, SPENT | PAGE_LIMIT) {
        SPENT
    } else {
        WEB
    }
}

fn as_razor(reason: &'static str) -> &'static str {
    if matches!(reason, SPENT | PAGE_LIMIT) {
        SPENT
    } else {
        RAZOR
    }
}

fn fence(
    text: &mut Text<'_>,
    end: u8,
    words: &mut Words,
    budget: &Budget,
) -> Result<(Vec<Token>, Option<&'static str>)> {
    let (at, tokens, gap) =
        tokens::fenced(text.rest, text.line, end, words, budget, text.for_kernel)
            .map_err(as_razor)?;
    text.take(at);
    Ok((tokens, gap))
}

fn razor_code(
    mut stream: Text<'_>,
    words: &mut Words,
    budget: &Budget,
    code: &mut Code,
) -> Result<()> {
    let mut before = None;
    let mut tags = Vec::new();
    let mut flows = Vec::<Flow>::new();
    let mut tag_until = usize::MAX;
    let mut text_until = usize::MAX;
    while !stream.rest.is_empty() {
        budget.spend(1).ok_or(SPENT)?;
        let line = stream.line;
        let in_tag = stream.rest.len() > tag_until;
        let in_code = !in_tag
            && stream.rest.len() <= text_until
            && flows.last().is_some_and(|flow| flow.tags == tags.len());
        let in_section = in_code && flows.last().is_some_and(|flow| flow.is_section);
        let is_end = in_code && stream.rest.starts_with('}');
        let in_code = in_code && !in_section;
        if is_end {
            stream.take(1);
            flows.pop();
            code.render.push(sign(b'}'));
            let rest = match in_section {
                true => "",
                false => after_comments(stream.rest, budget)?,
            };
            if rest
                .strip_prefix("else")
                .is_some_and(|rest| rest.starts_with(|c: char| c.is_whitespace() || c == '{'))
            {
                stream.take(stream.rest.len() - rest.len() + 4);
                razor_flow(&mut stream, "else", line, words, budget, code)?;
                flows.push(Flow::code(tags.len()));
            }
        } else if stream.rest.starts_with("@*") {
            stream.take(2);
            stream.until("*@").ok_or(RAZOR)?;
        } else if stream.rest.starts_with("@@") {
            stream.take(2);
        } else if stream.rest.starts_with("@:") {
            stream.take(2);
            let end = stream.rest.find('\n').unwrap_or(stream.rest.len());
            budget.spend(end).ok_or(SPENT)?;
            text_until = stream.rest.len() - end;
        } else if stream.rest.starts_with("@{") {
            if flows.len() >= 64 {
                return Err(PAGE_LIMIT);
            }
            stream.take(2);
            code.render.push(sign(b'{'));
            flows.push(Flow::code(tags.len()));
        } else if stream.rest.starts_with("@(") {
            stream.take(2);
            let (tokens, gap) = fence(&mut stream, b')', words, budget)?;
            code.push(Form::Expression, tokens, gap)?;
        } else if in_code && stream.rest.starts_with("//") {
            let end = stream.rest.find('\n').unwrap_or(stream.rest.len());
            stream.take(end);
        } else if in_code && stream.rest.starts_with("/*") {
            stream.take(2);
            stream.until("*/").ok_or(RAZOR)?;
        } else if stream.rest.starts_with('@') {
            stream.take(1);
            let name = &stream.rest[..name_len(stream.rest)];
            let is_address = before.is_some_and(char::is_alphanumeric)
                && !name.is_empty()
                && stream.rest[name.len()..].starts_with('.');
            if is_address {
                // Razor leaves email addresses in markup. It knows other letters
                // and digits than Rust does.
                if !before.is_some_and(|c| c.is_ascii()) {
                    code.gap.get_or_insert(RAZOR);
                }
                stream.take(name.len());
                before = None;
                continue;
            }
            let remainder = &stream.rest[name.len()..];
            match name {
                "using"
                    if remainder
                        .trim_start()
                        .starts_with(|c: char| c.is_alphabetic() || c == '_') =>
                {
                    let line_end = remainder.find('\n').unwrap_or(remainder.len());
                    let directive = remainder[..line_end].trim();
                    let (mut tokens, gap) = csharp(
                        directive.trim_end_matches(';'),
                        line,
                        words,
                        budget,
                        stream.for_kernel,
                    )
                    .map_err(as_razor)?;
                    // Attributes that are code can then have it under any name.
                    if is_renamed(&tokens, words) {
                        code.gap.get_or_insert(RAZOR);
                    }
                    let mut import = vec![word(USING)];
                    import.append(&mut tokens);
                    import.push(sign(b';'));
                    code.push(Form::Import, import, gap)?;
                    stream.take(name.len() + line_end);
                }
                "code" | "functions" => {
                    stream.take(name.len());
                    let rest = stream.rest.trim_start();
                    stream.take(stream.rest.len() - rest.len());
                    if !stream.rest.starts_with('{') {
                        return Err(RAZOR);
                    }
                    stream.take(1);
                    let (tokens, gap) = fence(&mut stream, b'}', words, budget)?;
                    if markup(&tokens) {
                        code.gap.get_or_insert(RAZOR);
                    }
                    code.push(Form::Members, tokens, gap)?;
                }
                "inject" => {
                    let line_end = remainder.find('\n').unwrap_or(remainder.len());
                    let (mut tokens, gap) = csharp(
                        remainder[..line_end].trim(),
                        line,
                        words,
                        budget,
                        stream.for_kernel,
                    )
                    .map_err(as_razor)?;
                    if tokens.len() < 2
                        || !matches!(tokens.last().map(|token| token.what), Some(What::Name(_)))
                    {
                        code.gap.get_or_insert(RAZOR);
                    } else {
                        tokens.push(sign(b';'));
                        code.push(Form::Members, tokens, gap)?;
                    }
                    stream.take(name.len() + line_end);
                }
                "page" | "model" | "inherits" | "namespace" | "layout" | "typeparam"
                | "implements" | "addTagHelper" | "removeTagHelper" | "tagHelperPrefix"
                | "preservewhitespace" => {
                    let line_end = remainder.find('\n').unwrap_or(remainder.len());
                    let directive = &remainder[..line_end];
                    budget.spend(directive.len()).ok_or(SPENT)?;
                    if directive.contains('@') || directive.contains('(') {
                        code.gap.get_or_insert(RAZOR);
                    }
                    stream.take(name.len() + line_end);
                }
                "if" | "for" | "foreach" | "while" | "lock" | "using" | "section" => {
                    if flows.len() >= 64 {
                        return Err(PAGE_LIMIT);
                    }
                    stream.take(name.len());
                    razor_flow(&mut stream, name, line, words, budget, code)?;
                    flows.push(Flow {
                        tags: tags.len(),
                        is_section: name == "section",
                    });
                }
                "else" | "do" | "switch" | "try" | "helper" | "attribute" | "language" => {
                    code.gap.get_or_insert(RAZOR);
                    let line_end = remainder.find('\n').unwrap_or(remainder.len());
                    budget.spend(line_end).ok_or(SPENT)?;
                    stream.take(name.len() + line_end);
                }
                "" if stream.rest.starts_with(':') || stream.rest.starts_with('<') => {
                    code.gap.get_or_insert(RAZOR);
                }
                "" => {}
                _ => {
                    let after = remainder
                        .trim_start_matches(is_directive_modifier)
                        .trim_start();
                    if let Some(after) = after.strip_prefix('=') {
                        // Blazor directive attributes, including event handlers.
                        let rest = after.trim_start();
                        stream.take(stream.rest.len() - rest.len());
                        let quote = rest
                            .chars()
                            .next()
                            .filter(|c| matches!(c, '\'' | '"'))
                            .ok_or(RAZOR)?;
                        stream.take(1);
                        let line = stream.line;
                        let end = if quote == '"' { "\"" } else { "'" };
                        if !stream.rest.starts_with('@') {
                            let expr = stream.until(end).ok_or(RAZOR)?;
                            let (tokens, gap) =
                                csharp(expr, line, words, budget, stream.for_kernel)
                                    .map_err(as_razor)?;
                            code.push(Form::Expression, tokens, gap)?;
                        }
                    } else {
                        let (tokens, gap) = implicit(&mut stream, words, budget)?;
                        code.push(Form::Expression, tokens, gap)?;
                    }
                }
            }
        } else {
            let c = stream.rest.chars().next().ok_or(RAZOR)?;
            // An attribute without an explicit transition on a component can
            // be a string or C# depending on the component's parameter type.
            if !in_tag && stream.rest.starts_with("<!--") {
                let end = stream.rest.find("-->").ok_or(RAZOR)? + 3;
                budget.spend(end).ok_or(SPENT)?;
                tag_until = stream.rest.len() - end;
            } else if !in_tag && c == '<' {
                let rest = &stream.rest[1..];
                let closing = rest.starts_with('/');
                let start = if closing { 2 } else { 1 };
                let name = &stream.rest[start..];
                let name = &name[..name
                    .find(|c: char| !is_name(c) && !matches!(c, '-' | ':' | '.'))
                    .unwrap_or(name.len())];
                if name.starts_with(char::is_alphabetic) {
                    let end = tag_end(stream.rest, budget)?.ok_or(RAZOR)?;
                    tag_until = stream.rest.len() - end - 1;
                    let tail = &stream.rest[start + name.len()..end];
                    if closing {
                        if tags
                            .last()
                            .is_some_and(|top: &&str| top.eq_ignore_ascii_case(name))
                        {
                            tags.pop();
                        }
                    } else if !tail.ends_with('/') && !void_tag(name) {
                        if tags.len() >= 256 {
                            return Err(PAGE_LIMIT);
                        }
                        tags.push(name);
                    }
                    if !closing && name.starts_with(char::is_uppercase) {
                        for attribute in attributes(tail) {
                            match attribute {
                                Ok((_, value))
                                    if !value.starts_with('@')
                                        && !value.chars().all(is_name)
                                        && value.parse::<f64>().is_err() =>
                                {
                                    code.gap.get_or_insert(RAZOR);
                                }
                                Err(_) => {
                                    code.gap.get_or_insert(RAZOR);
                                }
                                _ => {}
                            }
                        }
                    }
                }
            } else if in_code && !c.is_whitespace() {
                let head = &stream.rest[..name_len(stream.rest)];
                if matches!(head, "if" | "for" | "foreach" | "while" | "lock")
                    && stream.rest[head.len()..].trim_start().starts_with('(')
                {
                    if flows.len() >= 64 {
                        return Err(PAGE_LIMIT);
                    }
                    stream.take(head.len());
                    razor_flow(&mut stream, head, line, words, budget, code)?;
                    flows.push(Flow::code(tags.len()));
                    before = None;
                    continue;
                }
                let (mut tokens, gap) = fence(&mut stream, b';', words, budget)?;
                if markup(&tokens) {
                    return Err(RAZOR);
                }
                tokens.push(sign(b';'));
                code.push(Form::Statements, tokens, gap)?;
                before = None;
                continue;
            } else if is_name(c) && !before.is_some_and(is_name) {
                // An attribute of a tag helper can be code without saying so.
                let (name, rest) = stream.rest.split_at(name_len(stream.rest));
                if Words::tells(name) {
                    let member = match in_tag {
                        true => match after_comments(rest, budget)?.strip_prefix('.') {
                            Some(rest) => Some(after_comments(rest, budget)?),
                            None => None,
                        },
                        // `MD5. The next sentence`
                        false => rest.strip_prefix('.'),
                    };
                    if member.is_some_and(|rest| rest.starts_with(is_name)) {
                        code.gap.get_or_insert(RAZOR);
                    }
                }
            }
            stream.take(c.len_utf8());
            before = Some(c);
            continue;
        }
        before = None;
        code.check_size()?;
    }
    if !flows.is_empty() {
        code.gap.get_or_insert(RAZOR);
    }
    Ok(())
}

/// Code that markup can stand in, or a section, which is markup up to its bracket.
struct Flow {
    /// How many tags are open around it.
    tags: usize,
    is_section: bool,
}

impl Flow {
    fn code(tags: usize) -> Self {
        Self {
            tags,
            is_section: false,
        }
    }
}

/// What comes behind the space and the comments that can stand before `else`.
fn after_comments<'a>(text: &'a str, budget: &Budget) -> Result<&'a str> {
    let mut rest = text.trim_start();
    loop {
        let end = match rest.get(..2) {
            Some("@*") => "*@",
            Some("/*") => "*/",
            Some("//") => "\n",
            _ => break,
        };
        let Some((_, after)) = rest[2..].split_once(end) else {
            budget.spend(rest.len()).ok_or(SPENT)?;
            break;
        };
        rest = after.trim_start();
    }
    budget.spend(text.len() - rest.len()).ok_or(SPENT)?;
    Ok(rest)
}

/// `using static System.Security.Cryptography.MD5`, or with a name of one's own
fn is_renamed(tokens: &[Token], words: &Words) -> bool {
    let has = |what| tokens.iter().any(|token| token.what == what);
    (has(What::Name(tokens::STATIC)) || has(What::Sign(b'=')))
        && tokens.iter().any(|token| match token.what {
            What::Name(word) => words.is_telling(word) || words.text(word) == "Cryptography",
            _ => false,
        })
}

fn void_tag(name: &str) -> bool {
    [
        "area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source",
        "track", "wbr",
    ]
    .iter()
    .any(|tag| name.eq_ignore_ascii_case(tag))
}

fn razor_flow(
    stream: &mut Text<'_>,
    keyword: &str,
    line: u32,
    words: &mut Words,
    budget: &Budget,
    code: &mut Code,
) -> Result<()> {
    let rest = stream.rest.trim_start();
    stream.take(stream.rest.len() - rest.len());
    let mut gap = None;
    let mut out = Vec::new();
    if keyword == "section" {
        let length = name_len(stream.rest);
        if length == 0 {
            return Err(RAZOR);
        }
        stream.take(length);
    } else {
        out.push(Token {
            what: What::Name(words.number(keyword)),
            line,
        });
        if keyword == "else"
            && stream
                .rest
                .strip_prefix("if")
                .is_some_and(|rest| rest.starts_with(|c: char| c.is_whitespace() || c == '('))
        {
            stream.take(2);
            out.push(word(tokens::IF));
        }
        let rest = stream.rest.trim_start();
        stream.take(stream.rest.len() - rest.len());
        if out
            .last()
            .is_some_and(|token| token.what != What::Name(tokens::ELSE))
        {
            if !stream.rest.starts_with('(') {
                return Err(RAZOR);
            }
            stream.take(1);
            out.push(sign(b'('));
            let (mut condition, left_out) = fence(stream, b')', words, budget)?;
            out.append(&mut condition);
            out.push(sign(b')'));
            gap = left_out;
        }
    }
    let rest = stream.rest.trim_start();
    stream.take(stream.rest.len() - rest.len());
    if !stream.rest.starts_with('{') {
        return Err(RAZOR);
    }
    stream.take(1);
    out.push(sign(b'{'));
    code.push(Form::Statements, out, gap)
}

fn is_directive_modifier(c: char) -> bool {
    c == ':' || c == '-' || is_name(c)
}

fn markup(tokens: &[Token]) -> bool {
    // At a statement boundary, '<' followed by a name, '/' or '!' is a tag.
    tokens.windows(2).enumerate().any(|(at, pair)| {
        pair[0].what == What::Sign(b'<')
            && matches!(pair[1].what, What::Name(_) | What::Sign(b'/' | b'!'))
            && (at == 0 || matches!(tokens[at - 1].what, What::Sign(b'{' | b'}' | b';' | b':')))
    })
}

fn implicit(
    stream: &mut Text<'_>,
    words: &mut Words,
    budget: &Budget,
) -> Result<(Vec<Token>, Option<&'static str>)> {
    let mut out = Vec::new();
    let mut gap = None;
    let is_space = |c: char| c.is_whitespace() && c != '\n';
    let after = stream.rest.strip_prefix("await");
    if after.is_some_and(|rest| rest.starts_with(is_space)) {
        out.push(Token {
            what: What::Name(tokens::AWAIT),
            line: stream.line,
        });
        stream.take(5);
        let rest = stream.rest.trim_start_matches(is_space);
        stream.take(stream.rest.len() - rest.len());
    }
    loop {
        let end = name_len(stream.rest);
        if end == 0 {
            return Err(RAZOR);
        }
        let line = stream.line;
        let (tokens, _) =
            csharp(stream.take(end), line, words, budget, stream.for_kernel).map_err(as_razor)?;
        out.extend(tokens);
        // `Model!.Name`, `Model?[0]`
        while let Some((signs, open, close)) = match stream.rest.as_bytes() {
            [b'(', ..] => Some((1, b'(', b')')),
            [b'!', b'(', ..] => Some((2, b'(', b')')),
            [b'[', ..] => Some((1, b'[', b']')),
            [b'!' | b'?', b'[', ..] => Some((2, b'[', b']')),
            [b'!', b'?', b'[', ..] => Some((3, b'[', b']')),
            _ => None,
        } {
            stream.take(signs);
            out.push(Token {
                what: What::Sign(open),
                line: stream.line,
            });
            let (tokens, left_out) = fence(stream, close, words, budget)?;
            gap = gap.or(left_out);
            out.extend(tokens);
            out.push(Token {
                what: What::Sign(close),
                line: stream.line,
            });
            if out.len() > MAX_TOKENS {
                return Err(PAGE_LIMIT);
            }
        }
        if stream.rest.starts_with("!.") || stream.rest.starts_with("!?.") {
            stream.take(1);
        }
        let dot = if stream.rest.starts_with("?.") {
            "?."
        } else {
            "."
        };
        if !stream
            .rest
            .strip_prefix(dot)
            .is_some_and(|rest| rest.starts_with(is_name))
        {
            break;
        }
        let (tokens, _) = csharp(
            stream.take(dot.len()),
            stream.line,
            words,
            budget,
            stream.for_kernel,
        )
        .map_err(as_razor)?;
        out.extend(tokens);
        if out.len() > MAX_TOKENS {
            return Err(PAGE_LIMIT);
        }
    }
    Ok((out, gap))
}
