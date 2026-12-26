//! Chef's recipes and attributes, which are Ruby. What they do as a program is
//! read as any other Ruby. This is about the settings and commands in them.

use super::{
    meaning::Reader,
    recipe::{is_whole, tokens, Language, Parser, Read, Resource, Token},
};

/// Folders of a cookbook with code that says what a machine is to have.
const FOLDERS: &[&str] = &[
    "attributes",
    "definitions",
    "providers",
    "recipes",
    "resources",
];
/// How other files of Chef begin a line.
const BEGINS: &[&str] = &[
    "cookbook_file ",
    "default[",
    "default_attributes",
    "include_recipe ",
    "node.default[",
    "node.normal[",
    "node.override[",
    "override[",
    "override_attributes",
];

/// `default['nginx']['port'] = 80`
const LEVELS: &[&str] = &[
    "automatic",
    "default",
    "force_default",
    "force_override",
    "normal",
    "override",
    "set",
];

/// What begins a statement in Ruby and is no setting.
const WORDS: &[&str] = &[
    "BEGIN",
    "END",
    "alias",
    "and",
    "attr_accessor",
    "attr_reader",
    "break",
    "else",
    "elsif",
    "ensure",
    "extend",
    "in",
    "include",
    "next",
    "not",
    "notifies",
    "or",
    "property",
    "raise",
    "redo",
    "require",
    "require_relative",
    "rescue",
    "retry",
    "return",
    "subscribes",
    "super",
    "then",
    "undef",
    "when",
    "yield",
];

/// Blocks with a name that are no resources.
const BLOCKS: &[&str] = &[
    "action",
    "action_class",
    "after",
    "before",
    "class_eval",
    "context",
    "converge_by",
    "converge_if_changed",
    "define",
    "describe",
    "it",
    "lazy",
    "let",
    "load_current_value",
    "loop",
    "with_run_context",
];

pub(super) fn is_chef(path: &str, bytes: &[u8]) -> bool {
    let path = path.to_ascii_lowercase();
    if !path.ends_with(".rb") {
        return false;
    }
    let mut folders = path.rsplit('/').skip(1).take(3);
    if folders.any(|folder| FOLDERS.contains(&folder)) {
        return true;
    }
    let begin = String::from_utf8_lossy(&bytes[..bytes.len().min(1 << 16)]);
    let mut rows = begin.lines().map(str::trim_start);
    rows.any(|row| BEGINS.iter().any(|start| row.starts_with(start)))
}

pub(super) fn read(reader: &mut Reader, text: &str) {
    let Some(tokens) = tokens(reader, text, Language::Ruby) else {
        return;
    };
    let mut parser = Parser::new(&tokens);
    let read = all(&mut parser);
    parser.tell(reader, read);
}

/// What an `end` closes.
struct Block {
    /// It is one of these.
    is_resource: bool,
    /// The resource that a setting in it is of.
    of: Option<usize>,
}

fn all(parser: &mut Parser) -> Read<()> {
    let stop = parser.tokens.len();
    let mut blocks: Vec<Block> = Vec::new();
    let mut resources: Vec<Resource> = Vec::new();
    let mut at = 0;
    while at < stop {
        let end = statement(parser, at, stop);
        let of = blocks.last().and_then(|block| block.of);
        let first = parser.name(at);
        let opens = parser.name(end) == "do";
        let is_block = opens && parser.is(end + 1, '|');
        if opens && !is_block && is_resource(parser, at, end) {
            resources.push(Resource {
                kind: first.to_owned(),
                title: parser.plain(at + 1, end),
                line: parser.line(at),
                given: Vec::new(),
            });
            blocks.push(Block {
                is_resource: true,
                of: Some(resources.len() - 1),
            });
            at = end + 1;
            continue;
        }
        attribute(parser, at, end)?;
        // A block isn't needed: `execute 'openssl version'`.
        if !opens && is_whole(first) {
            if let Some(title) = parser.plain(at + 1, end) {
                parser.resource(&Resource {
                    kind: first.to_owned(),
                    title: Some(title),
                    line: parser.line(at),
                    given: Vec::new(),
                })?;
            }
        }
        if let Some(of) = of.filter(|_| !opens) {
            if let Some((from, to)) = setting(parser, at, end)? {
                resources[of].given.push((first.to_owned(), from, to));
            }
        }
        // `while a do` has one end.
        let mut is_loop = matches!(first, "while" | "until" | "for");
        while at <= end.min(stop - 1) {
            commands(parser, at)?;
            let before = at.checked_sub(1).map(|before| &parser.tokens[before].0);
            let is_part = matches!(before, Some(Token::Mark('.') | Token::Sign("&.")));
            let word = match is_part || parser.is(at + 1, ':') {
                true => "",
                false => parser.name(at),
            };
            // An `end` before it in the same line can have closed a resource.
            let of = blocks.last().and_then(|block| block.of);
            match word {
                "do" if std::mem::take(&mut is_loop) => {}
                "do" => blocks.push(Block {
                    is_resource: false,
                    of: None,
                }),
                "begin" | "case" => blocks.push(Block {
                    is_resource: false,
                    of,
                }),
                "class" | "def" | "module" => blocks.push(Block {
                    is_resource: false,
                    of: None,
                }),
                // Behind something they only say when it is done.
                "if" | "unless" | "while" | "until" | "for" if begins(before) => {
                    blocks.push(Block {
                        is_resource: false,
                        of,
                    });
                }
                "end" => {
                    if let Some(Block {
                        is_resource: true,
                        of: Some(_),
                    }) = blocks.pop()
                    {
                        // Those in it are done before.
                        if let Some(resource) = resources.pop() {
                            parser.resource(&resource)?;
                        }
                    }
                }
                _ => {}
            }
            at += 1;
        }
    }
    // Code that isn't closed is read as far as it goes.
    while let Some(resource) = resources.pop() {
        parser.resource(&resource)?;
    }
    Ok(())
}

/// Where the statement ends that begins here: at the end of its line, or where a
/// block begins.
fn statement(parser: &Parser, at: usize, stop: usize) -> usize {
    let tokens = &parser.tokens[at..stop];
    let is_end = |(token, _): &(Token, u32)| match token {
        Token::Line | Token::Mark(';') => true,
        Token::Name(name) => name == "do",
        _ => false,
    };
    at + tokens.iter().position(is_end).unwrap_or(tokens.len())
}

/// Whether a word here begins a statement or a value.
fn begins(before: Option<&Token>) -> bool {
    match before {
        None | Some(Token::Line | Token::Sign(_)) => true,
        Some(Token::Mark(mark)) => !matches!(mark, ')' | ']' | '}' | '`' | '/'),
        Some(Token::Name(name)) => matches!(&**name, "do" | "else" | "then" | "return"),
        _ => false,
    }
}

/// `type 'name' do`
fn is_resource(parser: &Parser, at: usize, end: usize) -> bool {
    let kind = parser.name(at);
    let is_kind = kind.starts_with(|c: char| c.is_ascii_lowercase())
        && !kind.ends_with(['?', '!'])
        && !BLOCKS.contains(&kind)
        && !WORDS.contains(&kind)
        && !matches!(
            kind,
            "begin" | "case" | "def" | "end" | "for" | "if" | "unless" | "until" | "while"
        );
    // `list.each do`, `a = b do`
    let is_other = matches!(
        parser.tokens.get(at + 1),
        Some((Token::Mark('.' | '=' | '['), _)) | Some((Token::Sign(_), _))
    );
    is_kind && at < end && !is_other
}

/// The value in `name value`, `name(value)`, `name lazy { value }`.
fn setting(parser: &Parser, at: usize, end: usize) -> Read<Option<(usize, usize)>> {
    let name = parser.name(at);
    let is_name = name.starts_with(|c: char| c.is_ascii_lowercase() || c == '_');
    let is_block = matches!(
        name,
        "begin" | "case" | "def" | "end" | "for" | "if" | "unless" | "until" | "while"
    );
    if !is_name || is_block || WORDS.contains(&name) || at + 1 >= end {
        return Ok(None);
    }
    let (mut from, mut to) = (at + 1, end);
    match &parser.tokens[from].0 {
        Token::Mark('.' | '=' | '+' | '?' | '{') | Token::Sign(_) => return Ok(None),
        Token::Mark('(') => {
            to = parser.close(from)?;
            from += 1;
        }
        // `name[0] = 1`, and not `name [0]`, but these two look the same here.
        Token::Mark('[') if parser.is(parser.close(from)? + 1, '=') => return Ok(None),
        _ => {
            // `mode '0600' if a`
            let mut each = from;
            while each < end {
                if matches!(parser.name(each), "if" | "unless") && each > from {
                    to = each;
                    break;
                }
                each = match parser.is_open(each) {
                    true => parser.close(each)? + 1,
                    false => each + 1,
                };
            }
        }
    }
    if parser.name(from) == "lazy" && parser.is(from + 1, '{') {
        to = parser.close(from + 1)?;
        from += 2;
    }
    Ok((from < to && to <= end).then_some((from, to)))
}

/// `node.default['nginx']['port'] = 80`
fn attribute(parser: &mut Parser, mut at: usize, end: usize) -> Read<()> {
    if parser.name(at) == "node" && parser.is(at + 1, '.') {
        at += 2;
    }
    if !LEVELS.contains(&parser.name(at)) || !parser.is(at + 1, '[') {
        return Ok(());
    }
    at += 1;
    let mut names = Vec::new();
    while parser.is(at, '[') {
        let close = parser.close(at)?;
        names.push(parser.plain(at + 1, close).unwrap_or("?"));
        at = close + 1;
    }
    let is_set = parser.is(at, '=') || parser.is_sign(at, "||=");
    let Some(last) = names.pop().filter(|_| is_set) else {
        return Ok(());
    };
    let mut level = 0;
    for name in names {
        level = parser.inside(level, Some(name), parser.line(at))?;
    }
    let mut stop = at + 1;
    while stop < end && !(stop > at + 1 && matches!(parser.name(stop), "if" | "unless")) {
        stop = match parser.is_open(stop) {
            true => parser.close(stop)? + 1,
            false => stop + 1,
        };
    }
    parser.value(level, Some(last), at + 1, stop.min(end))
}

/// `shell_out!('openssl', 'version')`
fn commands(parser: &mut Parser, at: usize) -> Read<()> {
    if !matches!(parser.name(at), "shell_out" | "shell_out!") || !parser.is(at + 1, '(') {
        return Ok(());
    }
    let stop = parser.close(at + 1)?;
    let mut end = parser.find(at + 2, stop, &[','])?;
    if parser
        .plain(at + 2, end)
        .is_some_and(|word| !word.contains(' '))
    {
        // Its settings come after its words: `timeout: 5`.
        let mut from = at + 2;
        while from < stop && parser.pair(from, stop).is_none() {
            end = parser.find(from, stop, &[','])?;
            from = end + 1;
        }
        return parser.words(at + 2, end);
    }
    parser.command(at + 2, end, super::Format::Shell)
}
