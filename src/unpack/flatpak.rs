//! Flatpak apps in one file. That is a commit of an OSTree repository: folders that
//! name their files by digest, and the files, packed into parts that say how to put
//! each together. All is written as GVariants, where the ends of values stand
//! behind them.

use super::{
    compress::{self, Kind},
    damaged,
    disk::{array, bytes, has, Disk, Pieces, Runs},
    Meter, Out,
};
use std::{
    collections::{BTreeMap, HashMap},
    io::{self, Read},
};

/// What it takes to list one file.
const LISTED: usize = 512;
const MAX_DEPTH: usize = 256;
const MAX_PATH: usize = 4096;

/// The first entry, which says that this is one.
pub fn is_flatpak(disk: &dyn Disk) -> bool {
    has(disk, 0, b"flatpak\0")
}

/// How a member of a tuple is stored.
#[derive(Clone, Copy)]
enum Member {
    /// Of this many bytes, which is also what it is aligned to.
    Fixed(u64),
    /// Of any length, aligned to this.
    Open(u64),
}
use Member::{Fixed, Open};

#[derive(Clone, Copy)]
struct Value<'a> {
    disk: &'a dyn Disk,
    at: u64,
    size: u64,
}

impl<'a> Value<'a> {
    fn new(disk: &'a dyn Disk) -> Self {
        let size = disk.size();
        Self { disk, at: 0, size }
    }

    fn part(&self, from: u64, to: u64) -> io::Result<Self> {
        if from > to || to > self.size {
            return Err(damaged());
        }
        Ok(Self {
            disk: self.disk,
            at: self.at + from,
            size: to - from,
        })
    }

    /// The number that ends at this place, as long as this value needs them.
    fn offset(&self, end: u64) -> io::Result<u64> {
        let length = self.offsets();
        let at = end.checked_sub(length).ok_or_else(damaged)?;
        let mut number = [0; 8];
        self.disk
            .read_at(self.at + at, &mut number[..length as usize])?;
        Ok(u64::from_le_bytes(number))
    }

    fn offsets(&self) -> u64 {
        match self.size {
            0..=0xff => 1,
            0x100..=0xffff => 2,
            0x1_0000..=0xffff_ffff => 4,
            _ => 8,
        }
    }

    fn tuple<const N: usize>(&self, members: [Member; N]) -> io::Result<[Self; N]> {
        let (mut at, mut end) = (0, self.size);
        let mut values = [*self; N];
        for (index, member) in members.into_iter().enumerate() {
            let (Fixed(align) | Open(align)) = member;
            let from = u64::next_multiple_of(at, align);
            at = match member {
                Fixed(size) => from + size,
                // The last one goes up to the first of the numbers.
                Open(_) if index + 1 == N => end,
                Open(_) => {
                    let to = self.offset(end)?;
                    end -= self.offsets();
                    to
                }
            };
            values[index] = self.part(from, at)?;
        }
        Ok(values)
    }

    /// The members of an array, if they can have any length.
    fn list(&self, align: u64, meter: &Meter) -> io::Result<Vec<Self>> {
        if self.size == 0 {
            return Ok(Vec::new());
        }
        let first = self.offset(self.size)?;
        let ends = self.size.checked_sub(first).ok_or_else(damaged)?;
        let mut values = Vec::new();
        let mut at = 0;
        for index in 1..=ends / self.offsets() {
            meter.pay(LISTED / 4)?;
            let end = self.offset(first + index * self.offsets())?;
            values.push(self.part(u64::next_multiple_of(at, align), end)?);
            at = end;
        }
        Ok(values)
    }

    fn bytes(&self, meter: &Meter) -> io::Result<Vec<u8>> {
        bytes(self.disk, self.at, self.size, meter)
    }

    fn digest(&self) -> io::Result<Digest> {
        match self.size {
            32 => array(self.disk, self.at),
            _ => Err(damaged()),
        }
    }
}

type Digest = [u8; 32];

pub fn read(disk: &dyn Disk, out: &mut dyn Out) -> io::Result<()> {
    let meter = out.meter();
    let [about, _, _, _, commit, _, parts, elsewhere] = Value::new(disk).tuple([
        Open(8),
        Fixed(8),
        Open(1),
        Open(1),
        Open(8),
        Open(1),
        Open(8),
        Open(8),
    ])?;
    let commit = commit.tuple([
        Open(8),
        Open(1),
        Open(1),
        Open(1),
        Open(1),
        Fixed(8),
        Open(1),
        Open(1),
    ])?;
    let root = commit[6].digest()?;
    if elsewhere.size != 0 {
        out.missed("(files)", "are not all in this file");
    }

    let mut packed = HashMap::new();
    for entry in about.list(8, &meter)? {
        let [key, value] = entry.tuple([Open(1), Open(8)])?;
        let key = String::from_utf8_lossy(&key.bytes(&meter)?).into_owned();
        let key = key.trim_end_matches('\0');
        if let Some(number) = key
            .strip_prefix("deltas/")
            .and_then(|k| k.rsplit('/').next())
        {
            const TYPE: u64 = b"\0(yay)".len() as u64;
            let end = value.size.checked_sub(TYPE).ok_or_else(damaged)?;
            let number: usize = number.parse().map_err(|_| damaged())?;
            packed.insert(number, value.part(0, end)?);
        } else if key.contains("gpg") || key.contains("sign") {
            let mut keys = Pieces::new(disk, Runs::one(value.at, value.size), value.size);
            out.file(&format!("({key})"), &mut keys);
        }
    }

    // A folder can come after the files in it, so all of them are read first.
    out.hold(Runs::MEMORY)?;
    let mut held = 0;
    let mut parts = parts.list(8, &meter)?.into_iter().enumerate();
    let parts: Vec<_> = parts.try_fold(Vec::new(), |mut parts, (index, about)| {
        let about = about.tuple([Fixed(4), Open(1), Fixed(8), Fixed(8), Open(1)])?;
        let packed = *packed.get(&index).ok_or_else(damaged)?;
        parts.push((packed, about[4].bytes(&meter)?));
        io::Result::Ok(parts)
    })?;
    let mut folders = HashMap::new();
    let mut has_attributes = false;
    for (packed, objects) in &parts {
        let part = unpacked(packed, &mut held, out)?;
        each(&part, objects, &meter, &mut |object| {
            match object {
                Object::Folder(digest, content) => {
                    out.hold(content.len() as u64 + 64)?;
                    folders.insert(digest, content.to_vec());
                }
                Object::Attributes => has_attributes = true,
                _ => {}
            }
            Ok(())
        })?;
    }
    if has_attributes {
        out.missed("(attributes)", super::ATTRIBUTES);
    }
    let mut names = names(root, &folders, out)?;
    for (packed, objects) in &parts {
        let part = unpacked(packed, &mut held, out)?;
        each(&part, objects, &meter, &mut |object| {
            match object {
                Object::Folder(..) | Object::Attributes => {}
                Object::Link(digest, content, pieces) => {
                    let size = pieces.size();
                    for name in names.remove(&digest).unwrap_or_default() {
                        let mut to = Pieces::new(&content, pieces.clone(), size);
                        super::link(&name, &mut to, out)?;
                    }
                }
                Object::File(digest, content, pieces) => {
                    let size = pieces.size();
                    let unnamed = || vec![String::from("(file without a name)")];
                    for name in names.remove(&digest).unwrap_or_else(unnamed) {
                        let mut file = Pieces::new(&content, pieces.clone(), size);
                        out.file(&name, &mut file);
                    }
                }
            }
            Ok(())
        })?;
    }
    for name in names.into_values().flatten() {
        out.missed(&name, "is not in this file");
    }
    Ok(())
}

/// What is in a part. `held` is how much memory is taken for one already.
fn unpacked(packed: &Value, held: &mut u64, out: &mut dyn Out) -> io::Result<Vec<u8>> {
    let meter = out.meter();
    let [how, content] = packed.tuple([Fixed(1), Open(1)])?;
    let content = match array(how.disk, how.at)? {
        [0] => return content.bytes(&meter),
        [b'x'] => content,
        _ => return Err(damaged()),
    };
    let mut head = vec![0; content.size.min(64) as usize];
    content.disk.read_at(content.at, &mut head)?;
    if compress::kind(&head) != Some(Kind::Xz) {
        return Err(damaged());
    }
    let input = Pieces::new(
        content.disk,
        Runs::one(content.at, content.size),
        content.size,
    );
    let room = out.memory() + *held;
    let needs = compress::needs(Kind::Xz, &head);
    let input = compress::open(Kind::Xz, &head, input, room, &meter);
    let input = input.ok_or_else(|| io::Error::other(compress::TOO_MUCH))?;
    let most = room.saturating_sub(needs);
    let mut input = input.take(most);
    let mut part = Vec::new();
    let mut buffer = vec![0; 64 << 10];
    loop {
        let count = input.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        meter.pay(count)?;
        part.extend_from_slice(&buffer[..count]);
        if part.len() as u64 >= most {
            return Err(io::Error::other(compress::TOO_MUCH));
        }
    }
    let takes = part.capacity() as u64 + needs;
    if takes > *held {
        out.hold(takes - *held)?;
        *held = takes;
    }
    Ok(part)
}

enum Object<'a> {
    Folder(Digest, &'a [u8]),
    Link(Digest, &'a [u8], Runs),
    File(Digest, &'a [u8], Runs),
    /// Something has extended attributes.
    Attributes,
}

/// The next number of an operation, seven bits in each byte.
fn number(steps: &mut &[u8]) -> io::Result<u64> {
    let mut value = 0;
    for shift in (0..63).step_by(7) {
        let (byte, rest) = steps.split_first().ok_or_else(damaged)?;
        *steps = rest;
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
    }
    Err(damaged())
}

/// Do what a part says, which puts together the objects that are listed for it.
fn each(
    part: &[u8],
    objects: &[u8],
    meter: &Meter,
    done: &mut dyn FnMut(Object) -> io::Result<()>,
) -> io::Result<()> {
    let slice = |value: Value| &part[value.at as usize..(value.at + value.size) as usize];
    let whole: &dyn Disk = &part;
    let [modes, attributes, content, steps] =
        Value::new(whole).tuple([Open(4), Open(1), Open(1), Open(1)])?;
    if attributes.list(1, meter)?.iter().any(|set| set.size != 0) {
        done(Object::Attributes)?;
    }
    let (modes, content, mut steps) = (slice(modes), slice(content), slice(steps));
    let mut objects = objects.as_chunks::<33>().0.iter();
    let mut open: Option<(bool, Runs)> = None;
    // A link has its target for content, and is no file.
    let is_file = |mode: u64| -> io::Result<bool> {
        let mode = usize::try_from(mode).map_err(|_| damaged())?;
        let mode = modes.as_chunks::<12>().0.get(mode).ok_or_else(damaged)?;
        Ok(mode[10] & 0xf0 != 0xa0)
    };
    while let Some((step, rest)) = steps.split_first() {
        steps = rest;
        meter.pay(64)?;
        let mut next = || {
            let [kind, digest @ ..] = objects.next().ok_or_else(damaged)?;
            io::Result::Ok((*kind, *digest))
        };
        match step {
            b'S' => {
                let (kind, digest) = next()?;
                if kind != 1 {
                    let (size, at) = (number(&mut steps)?, number(&mut steps)?);
                    let end = at.checked_add(size).ok_or_else(damaged)?;
                    let object = content.get(at as usize..end as usize);
                    let object = object.ok_or_else(damaged)?;
                    match kind {
                        2 => done(Object::Folder(digest, object))?,
                        // Whose a folder is, and who may use it, and then those.
                        3 if object.len() > 12 => done(Object::Attributes)?,
                        _ => {}
                    }
                    continue;
                }
                let (mode, _) = (number(&mut steps)?, number(&mut steps)?);
                let (size, at) = (number(&mut steps)?, number(&mut steps)?);
                let runs = Runs::one(at, size);
                done(match is_file(mode)? {
                    true => Object::File(digest, content, runs),
                    false => Object::Link(digest, content, runs),
                })?;
            }
            b'o' => {
                let (mode, _, _) = (
                    number(&mut steps)?,
                    number(&mut steps)?,
                    number(&mut steps)?,
                );
                open = Some((is_file(mode)?, Runs::default()));
            }
            b'w' => {
                let (size, at) = (number(&mut steps)?, number(&mut steps)?);
                let (_, runs) = open.as_mut().ok_or_else(damaged)?;
                runs.add(Some(at), size)?;
            }
            b'c' => {
                let (_, digest) = next()?;
                done(match open.take().ok_or_else(damaged)? {
                    (true, runs) => Object::File(digest, content, runs),
                    (false, runs) => Object::Link(digest, content, runs),
                })?;
            }
            // The others take from a version that is there already.
            _ => return Err(damaged()),
        }
    }
    match objects.next() {
        None => Ok(()),
        Some(_) => Err(damaged()),
    }
}

/// By what names each file goes, from the folders.
fn names(
    root: Digest,
    folders: &HashMap<Digest, Vec<u8>>,
    out: &mut dyn Out,
) -> io::Result<BTreeMap<Digest, Vec<String>>> {
    let meter = out.meter();
    let mut names: BTreeMap<_, Vec<String>> = BTreeMap::new();
    let mut waiting = vec![(root, String::new(), 0)];
    while let Some((folder, path, depth)) = waiting.pop() {
        let Some(folder) = folders.get(&folder) else {
            let path = if path.is_empty() { "(files)" } else { &path };
            out.missed(path, "is a folder that is not in this file");
            continue;
        };
        if depth > MAX_DEPTH {
            return Err(damaged());
        }
        let folder = &folder[..];
        let [files, inner] = Value::new(&folder).tuple([Open(1), Open(1)])?;
        let mut within = |name: Value| {
            let name = name.bytes(&meter)?;
            let name = String::from_utf8_lossy(&name);
            let name = name.trim_end_matches('\0');
            let path = match path.is_empty() {
                true => name.to_owned(),
                false => format!("{path}/{name}"),
            };
            if path.len() > MAX_PATH {
                return Err(damaged());
            }
            meter.pay(LISTED)?;
            out.hold(path.len() as u64 + 64)?;
            Ok(path)
        };
        for file in files.list(1, &meter)? {
            let [name, digest] = file.tuple([Open(1), Open(1)])?;
            names
                .entry(digest.digest()?)
                .or_default()
                .push(within(name)?);
        }
        let mut inside = Vec::new();
        for folder in inner.list(1, &meter)? {
            let [name, digest, _] = folder.tuple([Open(1), Open(1), Open(1)])?;
            let path = within(name)?;
            inside.push((digest.digest()?, path, depth + 1));
        }
        for folder in inside {
            out.empty(&folder.1);
            waiting.push(folder);
        }
    }
    Ok(names)
}
