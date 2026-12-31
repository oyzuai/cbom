//! dotnet/runtime v10.0.0 docs/design/specs/{PE-COFF,PortablePdb-Metadata}.md.
//! Only supplied bytes. Never open CodeView paths, Source Link or embedded source.
use super::{compressed, u16_at, u32_at, Budget, Image, METHOD};
use flate2::{Decompress, FlushDecompress, Status};

const MAX: usize = 8 << 20;
const POINTS: usize = 131072;

struct Point {
    offset: usize,
    doc: usize,
    line: i32,
}

#[derive(Default)]
pub(crate) struct Lines {
    names: Vec<Option<String>>,
    methods: Vec<Vec<Point>>,
}

impl Lines {
    pub(crate) fn retained_bytes(&self) -> usize {
        size_of::<Self>()
            + self.names.capacity() * size_of::<Option<String>>()
            + self
                .names
                .iter()
                .flatten()
                .map(String::capacity)
                .sum::<usize>()
            + self.methods.capacity() * size_of::<Vec<Point>>()
            + self
                .methods
                .iter()
                .map(|v| v.capacity() * size_of::<Point>())
                .sum::<usize>()
    }

    pub(crate) fn at(&self, token: u32, offset: usize, budget: &Budget) -> Option<String> {
        let row = token.checked_sub(METHOD + 1)? as usize;
        let points = self.methods.get(row)?;
        let at = points.partition_point(|p| p.offset <= offset);
        let p = points.get(at.checked_sub(1)?)?;
        if p.line == 0 {
            return None;
        }
        let name = self.names.get(p.doc.checked_sub(1)?)?.as_ref()?;
        budget.spend(name.len() + 16)?;
        Some(format!("{name}:{}", p.line))
    }
}

struct Directory<'a> {
    id: [u8; 20],
    // Keep the declaration even when its pointer or size is invalid.
    embedded: Option<&'a [u8]>,
}

fn directory<'a>(image: &Image<'a>) -> Option<Directory<'a>> {
    let bytes = image.bytes;
    let optional = u32_at(bytes, 0x3c)? + 24;
    let at = optional
        + if u16_at(bytes, optional)? == 0x10b {
            96
        } else {
            112
        }
        + 6 * 8;
    let size = u32_at(bytes, at + 4)?;
    if size == 0 || size > 64 * 28 || !size.is_multiple_of(28) {
        return None;
    }
    let directory = image.at(u32_at(bytes, at)?)?.get(..size)?;
    let mut id = None;
    let mut embedded = None;
    for row in directory.as_chunks::<28>().0 {
        let kind = u32_at(row, 12)?;
        if !matches!(kind, 2 | 17) {
            continue;
        }
        if kind == 2 {
            let data = bytes.get(u32_at(row, 24)?..)?.get(..u32_at(row, 16)?)?;
            if id.is_some()
                || u16_at(row, 10)? != 0x504d
                || !data.starts_with(b"RSDS")
                || u32_at(data, 20)? != 1
            {
                return None;
            }
            let mut ident = [0; 20];
            ident[..16].copy_from_slice(data.get(4..20)?);
            ident[16..].copy_from_slice(row.get(4..8)?);
            if ident[..16] == [0; 16] {
                return None;
            }
            id = Some(ident);
        } else if embedded.replace(row.as_slice()).is_some() {
            return None;
        }
    }
    Some(Directory { id: id?, embedded })
}

/// A separate symbol file can only supplement an assembly with no embedded PDB.
pub(super) fn identifier(image: &Image<'_>) -> Option<[u8; 20]> {
    let directory = directory(image)?;
    directory.embedded.is_none().then_some(directory.id)
}

pub(super) fn embedded(image: &Image, budget: &Budget) -> Result<Lines, &'static str> {
    const BAD: &str = "has an unreadable or oversized embedded Portable PDB";
    let Some(Directory {
        id,
        embedded: Some(row),
    }) = directory(image)
    else {
        return Ok(Lines::default());
    };
    let offset = u32_at(row, 24).ok_or(BAD)?;
    let length = u32_at(row, 16).ok_or(BAD)?;
    let payload = image
        .bytes
        .get(offset..)
        .and_then(|rest| rest.get(..length))
        .and_then(|data| data.strip_prefix(b"MPDB"))
        .ok_or(BAD)?;
    let size = u32_at(payload, 0).ok_or(BAD)?;
    if size > MAX || payload.len() > MAX {
        return Err(BAD);
    }
    budget.spend(size * 2 + payload.len()).ok_or(BAD)?;
    // One spare byte distinguishes an exact fit from truncated output.
    let mut pdb = vec![0; size + 1];
    let mut decoder = Decompress::new(false);
    let status = decoder
        .decompress(&payload[4..], &mut pdb, FlushDecompress::Finish)
        .map_err(|_| BAD)?;
    if status != Status::StreamEnd || decoder.total_out() != size as u64 {
        return Err(BAD);
    }
    let streams = streams(&pdb[..size]).ok_or(BAD)?;
    if streams.id != id {
        return Ok(Lines::default());
    }
    tables(streams, budget).ok_or(BAD)
}

struct Streams<'a> {
    id: [u8; 20],
    tables: &'a [u8],
    blobs: &'a [u8],
}

/// At most 32 directory entries with bounded names. Never decode points during lookup.
fn streams(pdb: &[u8]) -> Option<Streams<'_>> {
    if pdb.len() > MAX {
        return None;
    }
    pdb.strip_prefix(b"BSJB")?;
    let mut pos = 20 + u32_at(pdb, 12).filter(|n| *n <= MAX)?;
    let count = u16_at(pdb, pos - 2)?;
    if count > 32 {
        return None;
    }
    let (mut identity, mut tables, mut blobs) = (None, None, None);
    for _ in 0..count {
        let data = pdb.get(u32_at(pdb, pos)?..)?.get(..u32_at(pdb, pos + 4)?)?;
        let name = pdb.get(pos + 8..)?;
        let n = name.iter().take(32).position(|b| *b == 0)?;
        pos += 8 + (n + 1).next_multiple_of(4);
        let slot = match &name[..n] {
            b"#Pdb" => &mut identity,
            b"#~" => &mut tables,
            b"#Blob" => &mut blobs,
            _ => continue,
        };
        if slot.replace(data).is_some() {
            return None;
        }
    }
    let id = *identity?.first_chunk::<20>()?;
    if id[..16] == [0; 16] {
        return None;
    }
    Some(Streams {
        id,
        tables: tables?,
        blobs: blobs?,
    })
}

pub(crate) fn external_id(pdb: &[u8]) -> Option<[u8; 20]> {
    Some(streams(pdb)?.id)
}

pub(crate) fn external(pdb: &[u8], id: &[u8; 20], budget: &Budget) -> Option<Lines> {
    if pdb.len() > MAX {
        return None;
    }
    budget.spend(pdb.len() * 2)?;
    let streams = streams(pdb)?;
    if &streams.id != id {
        return None;
    }
    tables(streams, budget)
}

fn tables(streams: Streams<'_>, budget: &Budget) -> Option<Lines> {
    let t = streams.tables;
    let blobs = streams.blobs;
    let flags = *t.get(6)?;
    let valid = u64::from_le_bytes(t.get(8..16)?.try_into().ok()?);
    if valid & ((1 << 50) - 1) != 3 << 48 {
        return None;
    }
    let docs = u32_at(t, 24)?;
    let methods = u32_at(t, 28)?;
    if docs > 65536 || methods > POINTS {
        return None;
    }
    let blob = if flags & 4 != 0 { 4 } else { 2 };
    let guid = if flags & 2 != 0 { 4 } else { 2 };
    let doc = if docs >= 65536 { 4 } else { 2 };
    let mut pos = 24 + 4 * valid.count_ones() as usize;
    let index = |at, width| {
        if width == 2 {
            u16_at(t, at)
        } else {
            u32_at(t, at)
        }
    };
    let read = |at| {
        let handle = index(at, blob)?;
        let mut bytes = blobs.get(handle..)?;
        let len = number(&mut bytes)?;
        budget.spend(len + 32)?;
        bytes.get(..len)
    };
    let mut out = Lines::default();
    for _ in 0..docs {
        let packed = read(pos)?;
        pos += 2 * (blob + guid);
        let name = filename(packed, blobs);
        budget.spend(name.as_ref().map_or(0, String::len))?;
        out.names.push(name);
    }
    let mut remaining = POINTS;
    for _ in 0..methods {
        let first = index(pos, doc)?;
        let data = read(pos + doc)?;
        pos += doc + blob;
        let points = if data.is_empty() {
            Vec::new()
        } else {
            sequence(data, first, docs, &mut remaining)?
        };
        out.methods.push(points);
    }
    Some(out)
}

fn filename(bytes: &[u8], blobs: &[u8]) -> Option<String> {
    if bytes.len() > 4096 {
        return None;
    }
    let mut parts = bytes.get(1..)?;
    let mut last = 0;
    while !parts.is_empty() {
        last = number(&mut parts)?;
    }
    let mut name = blobs.get(last..)?;
    let len = number(&mut name)?;
    if !(1..=255).contains(&len) {
        return None;
    }
    let name = std::str::from_utf8(name.get(..len)?)
        .ok()?
        .rsplit(['/', '\\'])
        .next()?;
    if matches!(name, "" | "." | "..") || name.contains(':') || name.chars().any(char::is_control) {
        return None;
    }
    Some(name.to_owned())
}

fn number(data: &mut &[u8]) -> Option<usize> {
    if *data.first()? >= 0xe0 {
        return None;
    }
    let (n, value) = compressed(data)?;
    *data = data.get(n..)?;
    Some(value)
}

fn signed(data: &mut &[u8]) -> Option<i32> {
    let before = data.len();
    let n = number(data)? as i32;
    let sign = match before - data.len() {
        1 => 6,
        2 => 13,
        _ => 28,
    };
    Some((n >> 1) - ((n & 1) << sign))
}

fn sequence(
    mut bytes: &[u8],
    mut doc: usize,
    docs: usize,
    remaining: &mut usize,
) -> Option<Vec<Point>> {
    number(&mut bytes)?; // local signature
    if doc == 0 {
        doc = number(&mut bytes)?;
    }
    let mut points = Vec::new();
    let mut offset = 0usize;
    let mut line = 0i32;
    while !bytes.is_empty() {
        *remaining = remaining.checked_sub(1)?;
        let delta = number(&mut bytes)?;
        if delta == 0 && !points.is_empty() {
            doc = number(&mut bytes)?;
            continue;
        }
        if !(1..=docs).contains(&doc) {
            return None;
        }
        offset = offset.checked_add(delta)?;
        let lines = number(&mut bytes)?;
        let columns = number(&mut bytes)?;
        let hidden = lines == 0 && columns == 0;
        if !hidden {
            line = if line == 0 {
                number(&mut bytes)? as i32
            } else {
                line.checked_add(signed(&mut bytes)?)?
            };
            if !(1..0xfee_fee).contains(&line) {
                return None;
            }
            number(&mut bytes)?; // start column
        }
        points.push(Point {
            offset,
            doc,
            line: if hidden { 0 } else { line },
        });
    }
    Some(points)
}
