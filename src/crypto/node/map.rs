//! Source maps: which line of which file each place of a bundle was made from,
//! and what a name there was called before it was made short. Only the places that
//! are asked for are looked up, so most of a map is passed over.

use crate::Budget;

/// One place in a script: its line and column, both from 0. Columns count in
/// UTF-16, as JavaScript does.
pub(super) type Place = (u32, u32);

#[derive(Clone, Debug, PartialEq)]
pub(super) struct Origin {
    /// As far as it can be told from the root of the source.
    pub file: String,
    /// From 1.
    pub line: u32,
    /// What the name that begins exactly there was called.
    pub name: Option<String>,
}

/// How many files and names a map can have. Real ones have some thousands.
const MAX_LISTED: usize = 1 << 20;
const MAX_TEXT: usize = 4 << 10;
const MAX_SECTIONS: usize = 1 << 14;

/// Where each of these places comes from. They have to be sorted. `None` if it
/// isn't a map that can be read.
pub(super) fn origins(
    map: &[u8],
    places: &[Place],
    budget: &Budget,
) -> Option<Vec<Option<Origin>>> {
    let mut found = vec![None; places.len()];
    let maps = maps(map, budget)?;
    for (index, (from, map)) in maps.iter().enumerate() {
        let start = places.partition_point(|place| place < from);
        let end = maps.get(index + 1).map_or(places.len(), |(next, _)| {
            places.partition_point(|place| place < next)
        });
        if start >= end {
            continue;
        }
        let inside = places[start..end].iter().map(|(line, column)| {
            let same = *line == from.0;
            (line - from.0, column - if same { from.1 } else { 0 })
        });
        single(
            map,
            &inside.collect::<Vec<_>>(),
            &mut found[start..end],
            budget,
        )?;
    }
    Some(found)
}

/// The files that something was made from.
pub(super) fn files(map: &[u8], budget: &Budget) -> Option<Vec<String>> {
    let mut files = Vec::new();
    for (_, map) in maps(map, budget)? {
        if let Some(sources) = member(map, b"sources", budget)? {
            let listed = items(sources, MAX_LISTED, budget)?;
            files.extend(listed.into_iter().filter_map(text));
        }
    }
    Some(files)
}

/// What is needed of a map, without the source that many have in them.
pub(super) fn shortened(map: &[u8], budget: &Budget) -> Option<Vec<u8>> {
    if member(map, b"sections", budget)?.is_some() {
        return Some(map.to_vec());
    }
    let mut out = b"{\"version\":3".to_vec();
    for key in ["mappings", "sources", "names", "sourceRoot"] {
        if let Some(value) = member(map, key.as_bytes(), budget)? {
            out.extend_from_slice(format!(",\"{key}\":").as_bytes());
            out.extend_from_slice(value);
        }
    }
    out.push(b'}');
    Some(out)
}

/// A map can be a list of others, each with the place where it begins.
fn maps<'a>(map: &'a [u8], budget: &Budget) -> Option<Vec<(Place, &'a [u8])>> {
    let Some(sections) = member(map, b"sections", budget)? else {
        return Some(vec![((0, 0), map)]);
    };
    let mut maps = Vec::new();
    for section in items(sections, MAX_SECTIONS, budget)? {
        let offset = member(section, b"offset", budget)??;
        let number = |key: &[u8]| {
            let number = member(offset, key, budget)??;
            std::str::from_utf8(number).ok()?.parse().ok()
        };
        let from = (number(b"line")?, number(b"column")?);
        if maps.last().is_some_and(|(before, _)| *before > from) {
            return None;
        }
        if let Some(map) = member(section, b"map", budget)? {
            maps.push((from, map));
        }
    }
    Some(maps)
}

fn single(
    map: &[u8],
    places: &[Place],
    found: &mut [Option<Origin>],
    budget: &Budget,
) -> Option<()> {
    let mappings = member(map, b"mappings", budget)??;
    let mappings = mappings.strip_prefix(b"\"")?.strip_suffix(b"\"")?;
    budget.spend(mappings.len())?;
    let list = |key| match member(map, key, budget)? {
        Some(value) => items(value, MAX_LISTED, budget),
        None => Some(Vec::new()),
    };
    let (sources, names) = (list(b"sources")?, list(b"names")?);
    let root = member(map, b"sourceRoot", budget)?.and_then(text);
    let root = root.unwrap_or_default();

    let mut take = |index: usize, at: Place, segment: Option<&Segment>| {
        let segment = segment.filter(|segment| segment.at.0 == at.0)?;
        let of = segment.of?;
        let file = text(sources.get(usize::try_from(of.file).ok()?)?)?;
        let name = of.name.filter(|_| segment.at == at);
        let name = name.and_then(|name| names.get(usize::try_from(name).ok()?));
        budget.spend(file.len() + root.len())?;
        found[index] = Some(Origin {
            file: path(&root, &file),
            line: u32::try_from(of.line).ok()?.checked_add(1)?,
            name: name.and_then(|name| text(name)),
        });
        Some(())
    };
    let mut next = 0;
    let mut before: Option<Segment> = None;
    let mut state = [0_i64; 4];
    for (line, segments) in mappings.split(|byte| *byte == b';').enumerate() {
        let line = u32::try_from(line).ok()?;
        let mut column = 0_i64;
        for segment in segments.split(|byte| *byte == b',') {
            if segment.is_empty() {
                continue;
            }
            let (fields, count) = numbers(segment)?;
            column = column.checked_add(fields[0])?;
            for (state, field) in state.iter_mut().zip(&fields[1..count]) {
                *state = state.checked_add(*field)?;
            }
            let [file, line_of, _, name] = state;
            let at = (line, u32::try_from(column).ok()?);
            while let Some(place) = places.get(next).filter(|place| **place < at) {
                take(next, *place, before.as_ref());
                next += 1;
            }
            before = Some(Segment {
                at,
                of: (count >= 4).then_some(Of {
                    file,
                    line: line_of,
                    name: (count == 5).then_some(name),
                }),
            });
        }
        if next == places.len() {
            break;
        }
    }
    for (index, place) in places.iter().enumerate().skip(next) {
        take(index, *place, before.as_ref());
    }
    Some(())
}

struct Segment {
    at: Place,
    of: Option<Of>,
}

#[derive(Clone, Copy)]
struct Of {
    file: i64,
    line: i64,
    name: Option<i64>,
}

/// One, four or five numbers, in base 64 with the lowest digits first.
fn numbers(segment: &[u8]) -> Option<([i64; 5], usize)> {
    let (mut fields, mut count) = ([0; 5], 0);
    let (mut value, mut shift) = (0_i64, 0);
    for byte in segment {
        let digit = i64::from(match byte {
            b'A'..=b'Z' => byte - b'A',
            b'a'..=b'z' => byte - b'a' + 26,
            b'0'..=b'9' => byte - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        });
        if shift > 30 {
            return None;
        }
        value |= (digit & 31) << shift;
        shift += 5;
        if digit & 32 == 0 {
            let number = value >> 1;
            *fields.get_mut(count)? = if value & 1 == 1 { -number } else { number };
            count += 1;
            (value, shift) = (0, 0);
        }
    }
    (shift == 0 && matches!(count, 1 | 4 | 5)).then_some((fields, count))
}

/// `webpack://app/./src/a.ts?1f2e`, `../src/a.ts` and `/src/a.ts` are `src/a.ts`.
fn path(root: &str, file: &str) -> String {
    let whole = match file.contains("://") || file.starts_with('/') || root.is_empty() {
        true => file.to_owned(),
        false => format!("{}/{file}", root.trim_end_matches('/')),
    };
    let whole = match whole.split_once("://") {
        // What comes first is a name for the bundle or a host.
        Some((_, rest)) => {
            let rest = rest.split_once('/').map_or(rest, |(_, rest)| rest);
            rest.split_once('?').map_or(rest, |(rest, _)| rest)
        }
        None => &whole,
    };
    let mut parts = Vec::new();
    for part in whole.split('/') {
        match part {
            "" | "." | "[project]" => {}
            ".." => {
                parts.pop();
            }
            _ => parts.push(part),
        }
    }
    parts.join("/")
}

/// A path or name. It is read again for each place, so none may be very long.
fn text(value: &[u8]) -> Option<String> {
    if value.len() > MAX_TEXT {
        return None;
    }
    serde_json::from_slice(value).ok()
}

/// The value of a key in an object, as it is written. The inner `None` is for an
/// object without it.
#[allow(clippy::option_option)]
fn member<'a>(object: &'a [u8], key: &[u8], budget: &Budget) -> Option<Option<&'a [u8]>> {
    budget.spend(object.len() / 8)?;
    // Some servers want this before it, so that no page can run it as a script.
    let begins = object.starts_with(b")]}");
    let line = object.iter().position(|byte| *byte == b'\n');
    let mut at = line.filter(|_| begins).unwrap_or(0);
    at = spaces(object, at);
    if object.get(at) != Some(&b'{') {
        return None;
    }
    loop {
        at = spaces(object, at + 1);
        if object.get(at) == Some(&b'}') {
            return Some(None);
        }
        let end = value(object, at)?;
        let name = object.get(at..end)?;
        at = spaces(object, end);
        if object.get(at) != Some(&b':') {
            return None;
        }
        at = spaces(object, at + 1);
        let end = value(object, at)?;
        if name
            .strip_prefix(b"\"")
            .and_then(|name| name.strip_suffix(b"\""))
            == Some(key)
        {
            return Some(object.get(at..end));
        }
        at = spaces(object, end);
        match object.get(at)? {
            b',' => {}
            b'}' => return Some(None),
            _ => return None,
        }
    }
}

fn items<'a>(array: &'a [u8], most: usize, budget: &Budget) -> Option<Vec<&'a [u8]>> {
    budget.spend(array.len() / 8)?;
    if array.first() != Some(&b'[') {
        return None;
    }
    let mut items = Vec::new();
    let mut at = spaces(array, 1);
    if array.get(at) == Some(&b']') {
        return Some(items);
    }
    loop {
        let end = value(array, at)?;
        if items.len() >= most {
            return None;
        }
        items.push(array.get(at..end)?);
        at = spaces(array, end);
        match array.get(at)? {
            b',' => at = spaces(array, at + 1),
            b']' => return Some(items),
            _ => return None,
        }
    }
}

fn spaces(json: &[u8], at: usize) -> usize {
    let rest = json.get(at..).unwrap_or_default();
    at + rest
        .iter()
        .take_while(|byte| byte.is_ascii_whitespace())
        .count()
}

/// Where the value that starts here ends.
fn value(json: &[u8], start: usize) -> Option<usize> {
    let (mut at, mut depth) = (start, 0_usize);
    loop {
        match json.get(at)? {
            b'"' => {
                at += 1;
                loop {
                    match json.get(at)? {
                        b'"' => break,
                        b'\\' => at += 2,
                        _ => at += 1,
                    }
                }
                at += 1;
            }
            b'{' | b'[' => {
                depth += 1;
                at += 1;
            }
            b'}' | b']' => {
                depth = depth.checked_sub(1)?;
                at += 1;
            }
            b',' | b':' | b' ' | b'\n' | b'\r' | b'\t' if depth > 0 => at += 1,
            byte if byte.is_ascii_alphanumeric() || b"+-.".contains(byte) => {
                let rest = json[at..].iter();
                at += rest
                    .take_while(|byte| byte.is_ascii_alphanumeric() || b"+-.".contains(byte))
                    .count();
            }
            _ => return None,
        }
        if depth == 0 {
            return Some(at);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn budget() -> Budget {
        let budget = Budget::new(1 << 40);
        budget.begin(1 << 20);
        budget
    }

    type Plain = (String, u32, Option<String>);

    fn look(map: &str, places: &[Place]) -> Option<Vec<Option<Plain>>> {
        let found = origins(map.as_bytes(), places, &budget())?;
        let plain = |origin: Origin| (origin.file, origin.line, origin.name);
        Some(found.into_iter().map(|origin| origin.map(plain)).collect())
    }

    #[test]
    fn a_place_leads_to_the_source() {
        // Column 0 is line 1 of a.ts, column 9 is line 2 of it and named `first`,
        // column 12 has no source, and the next line is line 1 of b.ts.
        let map = r#"{"version":3,"sourceRoot":"","sources":["../src/a.ts","webpack://app/./b.ts?1f"],
            "names":["first"],"sourcesContent":["}{\"mappings\":\""],"mappings":"AAAA,SACIA,G;ACDJ"}"#;
        let places = [
            (0, 0),
            (0, 5),
            (0, 9),
            (0, 10),
            (0, 12),
            (1, 0),
            (1, 7),
            (2, 0),
        ];
        let at = |file: &str, line| Some((file.to_owned(), line, None));
        let named = Some(("src/a.ts".to_owned(), 2, Some("first".to_owned())));
        let expected = [
            at("src/a.ts", 1),
            at("src/a.ts", 1),
            named,
            at("src/a.ts", 2),
            None,
            at("b.ts", 1),
            at("b.ts", 1),
            None,
        ];
        assert_eq!(look(map, &places).unwrap(), expected);
        let whole = format!(
            r#")]}}'
            {{"version": 3, "sections": [{{"offset": {{"line": 2, "column": 3}}, "map": {map}}}]}}"#
        );
        let moved = [(1, 0), (2, 1), (2, 3), (3, 0)];
        let expected = [None, None, at("src/a.ts", 1), at("b.ts", 1)];
        assert_eq!(look(&whole, &moved).unwrap(), expected);
        let short = shortened(map.as_bytes(), &budget()).unwrap();
        assert!(!short.windows(7).any(|part| part == b"Content"));
        let short = std::str::from_utf8(&short).unwrap();
        assert_eq!(look(short, &places), look(map, &places));
    }

    #[test]
    fn a_damaged_map_leads_nowhere() {
        for map in [
            "",
            "[]",
            "{",
            r#"{"mappings":"AAAA"#,
            r#"{"mappings":"!"}"#,
            r#"{"mappings":"AA"}"#,
            r#"{"mappings":"gggggggggggggggggggA"}"#,
            r#"{"mappings":"D"}"#,
            r#"{"mappings":[]}"#,
            r#"{"sections":[{"offset":{"line":-1,"column":0},"map":{}}]}"#,
            r#"{"sections":{}}"#,
        ] {
            assert_eq!(look(map, &[(0, 0)]), None, "{map}");
        }
        for map in [
            r#"{"mappings":"AAAA"}"#,
            r#"{"mappings":"ADAA","sources":["a"]}"#,
            r#"{"mappings":"AACA","sources":[null, 1]}"#,
            r#"{"mappings":"AAAA","sources":[null]}"#,
        ] {
            assert_eq!(look(map, &[(0, 0)]), Some(vec![None]), "{map}");
        }
    }
}
