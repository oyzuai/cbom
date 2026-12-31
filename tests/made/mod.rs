//! Artifacts that no compiler or archiver makes, written here byte by byte.

#[allow(dead_code)]
pub mod signed_data;
use flate2::{write::GzEncoder, Compression};
use std::io::{Cursor, Write};
use zip::{write::SimpleFileOptions, ZipWriter};

pub fn zip(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = ZipWriter::new(Cursor::new(Vec::new()));
    for (name, bytes) in files {
        out.start_file(*name, SimpleFileOptions::default()).unwrap();
        out.write_all(bytes).unwrap();
    }
    out.finish().unwrap().into_inner()
}

/// An apk with these parts in the block of its signature.
pub fn signed(files: &[(&str, &[u8])], parts: &[(u32, &[u8])]) -> Vec<u8> {
    let mut zip = zip(files);
    let end = zip.len() - 22;
    let list = u32::from_le_bytes(zip[end + 16..end + 20].try_into().unwrap());
    let mut block = Vec::new();
    for (id, value) in parts {
        block.extend((value.len() as u64 + 4).to_le_bytes());
        block.extend(id.to_le_bytes());
        block.extend(*value);
    }
    let size = (block.len() as u64 + 24).to_le_bytes();
    let block = [&size, &*block, &size, b"APK Sig Block 42"].concat();
    let moved = list + block.len() as u32;
    zip[end + 16..end + 20].copy_from_slice(&moved.to_le_bytes());
    let list = list as usize;
    zip.splice(list..list, block);
    zip
}

/// The same with other bytes of the same length everywhere, to write what a
/// proper archiver refuses to.
pub fn renamed(mut bytes: Vec<u8>, from: &str, to: &str) -> Vec<u8> {
    assert_eq!(from.len(), to.len());
    let places: Vec<_> = (0..bytes.len() - from.len())
        .filter(|at| bytes[*at..].starts_with(from.as_bytes()))
        .collect();
    assert!(!places.is_empty());
    for at in places {
        bytes[at..at + to.len()].copy_from_slice(to.as_bytes());
    }
    bytes
}

/// The same without this file in the list at the end. The file itself stays.
pub fn unlisted(mut bytes: Vec<u8>, name: &str) -> Vec<u8> {
    let end = bytes.len() - 22;
    let whole = 46 + name.len();
    let at = (0..end)
        .find(|at| {
            bytes[*at..].starts_with(b"PK\x01\x02") && bytes[at + 46..].starts_with(name.as_bytes())
        })
        .unwrap();
    for (place, less) in [(8, 1), (10, 1), (12, whole)] {
        let field = &mut bytes[end + place..end + place + 2];
        let value = u16::from_le_bytes([field[0], field[1]]) - less as u16;
        field.copy_from_slice(&value.to_le_bytes());
    }
    bytes.drain(at..at + whole);
    bytes
}

pub fn gzip(bytes: &[u8]) -> Vec<u8> {
    let mut out = GzEncoder::new(Vec::new(), Compression::fast());
    out.write_all(bytes).unwrap();
    out.finish().unwrap()
}

/// One frame of Zstandard that says its contents as they are.
pub fn frame(bytes: &[u8]) -> Vec<u8> {
    let mut out = vec![0x28, 0xb5, 0x2f, 0xfd, 0xa0];
    out.extend((bytes.len() as u32).to_le_bytes());
    let last = bytes.len().saturating_sub(1) / 100_000;
    for (index, block) in bytes.chunks(100_000).enumerate() {
        let head = (block.len() as u32) << 3 | u32::from(index == last);
        out.extend(&head.to_le_bytes()[..3]);
        out.extend(block);
    }
    out
}

/// A tar entry with the size that its header states.
pub fn entry(name: &str, kind: u8, contents: &[u8]) -> Vec<u8> {
    let mut out = vec![0; 512];
    out[..name.len()].copy_from_slice(name.as_bytes());
    out[124..136].copy_from_slice(format!("{:011o}\0", contents.len()).as_bytes());
    out[156] = kind;
    out[257..265].copy_from_slice(b"ustar\x0000");
    out[148..156].copy_from_slice(b"        ");
    let sum: u32 = out.iter().map(|byte| u32::from(*byte)).sum();
    out[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    out.extend(contents);
    out.resize(out.len().next_multiple_of(512), 0);
    out
}

/// A line of a tar's longer headers, with its own length before it.
pub fn line(key: &str, value: &str) -> Vec<u8> {
    let rest = format!(" {key}={value}\n");
    let mut length = rest.len();
    while length != rest.len() + length.to_string().len() {
        length = rest.len() + length.to_string().len();
    }
    format!("{length}{rest}").into_bytes()
}

pub const END: [u8; 1024] = [0; 1024];

/// A Java class with one method.
#[derive(Default)]
pub struct Class {
    constants: Vec<u8>,
    count: u16,
}

impl Class {
    fn add(&mut self, tag: u8, content: &[u8]) -> u16 {
        self.constants.push(tag);
        self.constants.extend(content);
        self.count += 1;
        self.count
    }

    fn text(&mut self, text: &str) -> u16 {
        let length = u16::try_from(text.len()).unwrap().to_be_bytes();
        self.add(1, &[&length, text.as_bytes()].concat())
    }

    fn class(&mut self, name: &str) -> u16 {
        let name = self.text(name);
        self.add(7, &name.to_be_bytes())
    }

    /// The instruction that takes this text.
    pub fn load(&mut self, text: &str) -> Vec<u8> {
        let text = self.text(text);
        let [high, low] = self.add(8, &text.to_be_bytes()).to_be_bytes();
        vec![0x13, high, low]
    }

    /// The instruction that takes this class as a value.
    pub fn load_class(&mut self, name: &str) -> Vec<u8> {
        let [high, low] = self.class(name).to_be_bytes();
        vec![0x13, high, low]
    }

    /// The instruction that calls this method.
    pub fn call(&mut self, class: &str, name: &str, kind: &str) -> Vec<u8> {
        let class = self.class(class);
        let (name, kind) = (self.text(name), self.text(kind));
        let member = self.add(12, &[name.to_be_bytes(), kind.to_be_bytes()].concat());
        let method = self.add(10, &[class.to_be_bytes(), member.to_be_bytes()].concat());
        let [high, low] = method.to_be_bytes();
        vec![0xb8, high, low]
    }

    /// The same for a method that an object has.
    pub fn call_on(&mut self, class: &str, name: &str, kind: &str) -> Vec<u8> {
        let mut call = self.call(class, name, kind);
        call[0] = 0xb6;
        call
    }

    /// The instructions that take the text in a field, and put one there.
    pub fn field(&mut self, class: &str, name: &str) -> [Vec<u8>; 2] {
        let class = self.class(class);
        let (name, kind) = (self.text(name), self.text("Ljava/lang/String;"));
        let member = self.add(12, &[name.to_be_bytes(), kind.to_be_bytes()].concat());
        let field = self.add(9, &[class.to_be_bytes(), member.to_be_bytes()].concat());
        let [high, low] = field.to_be_bytes();
        [vec![0xb2, high, low], vec![0xb3, high, low]]
    }

    /// The instruction that makes an array of texts.
    pub fn array(&mut self) -> Vec<u8> {
        let [high, low] = self.class("java/lang/String").to_be_bytes();
        vec![0xbd, high, low]
    }

    pub fn build(self, name: &str, methods: &[Vec<u8>]) -> Vec<u8> {
        self.build_with(name, "()V", 4, &[], methods)
    }

    /// With methods of this type, and with these interfaces.
    pub fn build_with(
        mut self,
        name: &str,
        kind: &str,
        locals: u16,
        interfaces: &[&str],
        methods: &[Vec<u8>],
    ) -> Vec<u8> {
        let this = self.class(name);
        let (code, method, kind) = (self.text("Code"), self.text("m"), self.text(kind));
        let mut known: Vec<(&str, u16)> = Vec::new();
        let mut above = Vec::new();
        for interface in interfaces {
            let index = match known.iter().find(|(name, _)| name == interface) {
                Some((_, index)) => *index,
                None => self.class(interface),
            };
            known.truncate(8);
            known.insert(0, (interface, index));
            above.extend(index.to_be_bytes());
        }
        let mut out = vec![0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 65];
        out.extend((self.count + 1).to_be_bytes());
        out.extend(&self.constants);
        for value in [1, this, this, interfaces.len() as u16] {
            out.extend(value.to_be_bytes());
        }
        out.extend(above);
        for value in [0, methods.len() as u16] {
            out.extend(value.to_be_bytes());
        }
        for instructions in methods {
            for value in [1, method, kind, 1, code] {
                out.extend(value.to_be_bytes());
            }
            out.extend((instructions.len() as u32 + 12).to_be_bytes());
            out.extend([0, 4]);
            out.extend(locals.to_be_bytes());
            out.extend((instructions.len() as u32).to_be_bytes());
            out.extend(instructions);
            out.extend([0; 4]);
        }
        out.extend([0, 0]);
        out
    }
}

const ASKS: &str = "(Ljava/lang/String;)V";

/// A class that asks for this algorithm.
pub fn asks(name: &str, class: &str, algorithm: &str) -> Vec<u8> {
    let mut made = Class::default();
    let mut code = made.load(algorithm);
    code.extend(made.call(class, "getInstance", ASKS));
    code.push(0xb1);
    made.build(name, &[code])
}

/// What asks for MD5, for places where it could be overlooked.
pub fn md5() -> Vec<u8> {
    asks("a/A", "java/security/MessageDigest", "MD5")
}

/// A .NET assembly in which each of the methods calls `Create` of this type.
pub struct Assembly<'a> {
    pub methods: usize,
    pub code: &'a [u8],
    pub space: &'a str,
    pub kind: &'a str,
    pub method: &'a str,
    /// By its namespace and name.
    pub uses: (&'a str, &'a str),
    /// What the code calls of it, and with what signature.
    pub member: &'a str,
    pub signature: &'a [u8],
    /// A user string at token 0x70000001, when the method loads one.
    pub literal: Option<&'a str>,
    /// Where all methods say their code is, if not where it is.
    pub address: Option<u32>,
    /// The .NET it was compiled for.
    pub made_for: Option<u32>,
}

/// Call `Create`, and return.
pub const CREATE: [u8; 6] = [0x28, 1, 0, 0, 0x0a, 0x2a];

impl Default for Assembly<'_> {
    fn default() -> Self {
        Self {
            methods: 1,
            code: &CREATE,
            space: "Made",
            kind: "Kind",
            method: "m",
            uses: ("System.Security.Cryptography", "MD5"),
            member: "Create",
            signature: &[],
            literal: None,
            address: None,
            made_for: None,
        }
    }
}

impl Assembly<'_> {
    pub fn build(&self) -> Vec<u8> {
        self.with_method_types(&[])
    }

    /// A MethodSpec for the first member, with its counted type arguments.
    pub fn with_method_types(&self, types: &[u8]) -> Vec<u8> {
        const SECTION: u32 = 0x1000;
        let mut texts = vec![0];
        let mut text = |text: &str| {
            let at = texts.len() as u32;
            texts.extend(text.as_bytes());
            texts.push(0);
            at
        };
        let (space, kind) = (text(self.space), text(self.kind));
        let (used_space, used, create) = (text(self.uses.0), text(self.uses.1), text(self.member));
        let method = text(self.method);
        let runtime = text("System.Runtime");
        let user = self.literal.map(|word| {
            let units = word.encode_utf16();
            let length = u8::try_from(1 + 2 * units.clone().count()).unwrap();
            assert!(length < 0x80);
            let mut bytes = vec![0, length];
            bytes.extend(units.flat_map(u16::to_le_bytes));
            bytes.push(0);
            bytes
        });
        // The size of every number follows from how many rows there are.
        let to = |tag: u32| if self.methods < 1 << (16 - tag) { 2 } else { 4 };
        let put = |out: &mut Vec<u8>, value: u32, width: usize| {
            out.extend(&value.to_le_bytes()[..width]);
        };
        let metadata = |code: u32| {
            let mut out = vec![0, 0, 0, 0, 2, 0, 1, 1];
            // Blob, and the size of what is in it.
            let mut blob = vec![0];
            blob.extend((0xc000_0000 | self.signature.len() as u32).to_be_bytes());
            blob.extend(self.signature);
            let arguments = blob.len() as u32;
            if !types.is_empty() {
                assert!(types.len() < 127);
                blob.extend([types.len() as u8 + 1, 0x0a]);
                blob.extend(types);
            }
            let assemblies = u32::from(self.made_for.is_some());
            let tables = 1_u64 << 1
                | 1 << 2
                | 1 << 6
                | 1 << 10
                | u64::from(assemblies) << 35
                | u64::from(!types.is_empty()) << 43;
            out.extend(tables.to_le_bytes());
            out.extend([0; 8]);
            for count in [1, 1, self.methods as u32, 1] {
                put(&mut out, count, 4);
            }
            if self.made_for.is_some() {
                put(&mut out, assemblies, 4);
            }
            if !types.is_empty() {
                put(&mut out, 1, 4);
            }
            // TypeRef, TypeDef
            for (value, width) in [
                (0, 2),
                (used, 4),
                (used_space, 4),
                (0, 4),
                (kind, 4),
                (space, 4),
                (0, 2),
                (1, 2),
                (1, to(0)),
            ] {
                put(&mut out, value, width);
            }
            for _ in 0..self.methods {
                for (value, width) in [(code, 4), (0, 4), (method, 4), (0, 2), (1, 2)] {
                    put(&mut out, value, width);
                }
            }
            // MemberRef
            for (value, width) in [(1 << 3 | 1, to(3)), (create, 4), (1, 2)] {
                put(&mut out, value, width);
            }
            if let Some(version) = self.made_for {
                // AssemblyRef
                for (value, width) in [
                    (version, 4),
                    (0, 4),
                    (0, 4),
                    (0, 2),
                    (runtime, 4),
                    (0, 4),
                    (0, 2),
                ] {
                    put(&mut out, value, width);
                }
            }
            if !types.is_empty() {
                put(&mut out, 3, to(1)); // MemberRef 1
                put(&mut out, arguments, 2);
            }
            out.resize(out.len().next_multiple_of(4), 0);
            let mut all = b"BSJB\x01\0\x01\0\0\0\0\0\x04\0\0\0v4\0\0\0\0\x03\0".to_vec();
            all[22] += u8::from(user.is_some());
            let start = all.len() as u32 + 8 + 4 + 8 + 12 + 8 + 8 + 12 * u32::from(user.is_some());
            put(&mut all, start, 4);
            put(&mut all, out.len() as u32, 4);
            all.extend(b"#~\0\0");
            put(&mut all, start + out.len() as u32, 4);
            put(&mut all, texts.len() as u32, 4);
            all.extend(b"#Strings\0\0\0\0");
            put(&mut all, start + (out.len() + texts.len()) as u32, 4);
            put(&mut all, blob.len() as u32, 4);
            all.extend(b"#Blob\0\0\0");
            if let Some(user) = &user {
                put(
                    &mut all,
                    start + (out.len() + texts.len() + blob.len()) as u32,
                    4,
                );
                put(&mut all, user.len() as u32, 4);
                all.extend(b"#US\0");
            }
            all.extend(out);
            all.extend(&texts);
            all.extend(&blob);
            all.extend(user.as_deref().unwrap_or_default());
            all.resize(all.len().next_multiple_of(4), 0);
            all
        };
        let body = SECTION + 72 + metadata(0).len() as u32;
        let metadata = metadata(self.address.unwrap_or(body));
        let mut section = vec![0; 72];
        section[8..12].copy_from_slice(&(SECTION + 72).to_le_bytes());
        section.extend(metadata);
        section.extend([0x03, 0x30, 8, 0]);
        section.extend((self.code.len() as u32).to_le_bytes());
        section.extend([0; 4]);
        section.extend(self.code);
        let mut out = b"MZ".to_vec();
        out.resize(60, 0);
        out.extend(64_u32.to_le_bytes());
        out.extend(b"PE\0\0\x4c\x01\x01\0");
        out.extend([0; 12]);
        out.extend([224, 0, 2, 0]);
        let optional = out.len();
        out.extend([0x0b, 0x01]);
        out.resize(optional + 96 + 14 * 8, 0);
        out.extend(SECTION.to_le_bytes());
        out.extend(72_u32.to_le_bytes());
        out.resize(optional + 224, 0);
        out.extend(b".text\0\0\0");
        for value in [section.len() as u32, SECTION, section.len() as u32, 0x400] {
            out.extend(value.to_le_bytes());
        }
        out.resize(0x400, 0);
        out.extend(section);
        out
    }
}

/// A program for Linux on x86-64 whose segments are the same bytes at these
/// addresses.
pub fn elf(addresses: &[u64], bytes: &[u8]) -> Vec<u8> {
    let mut out = b"\x7fELF\x02\x01\x01".to_vec();
    out.resize(16, 0);
    out.extend([2, 0, 62, 0, 1, 0, 0, 0]);
    for value in [0_u64, 64, 0] {
        out.extend(value.to_le_bytes());
    }
    out.extend([0; 4]);
    for value in [64, 56, addresses.len() as u16, 64, 0, 0] {
        out.extend(value.to_le_bytes());
    }
    let (start, length) = (64 + 56 * addresses.len() as u64, bytes.len() as u64);
    for address in addresses {
        out.extend([1, 0, 0, 0, 5, 0, 0, 0]);
        for value in [start, *address, *address, length, length, 1] {
            out.extend(value.to_le_bytes());
        }
    }
    out.extend(bytes);
    out
}

/// A library for Linux with these parts, each with its kind, flags, contents, the
/// part it belongs to, and the size of its rows.
pub fn library(machine: u16, parts: &[(u32, u64, &[u8], u32, u64)]) -> Vec<u8> {
    let mut out = b"\x7fELF\x02\x01\x01".to_vec();
    out.resize(16, 0);
    out.extend(3_u16.to_le_bytes());
    out.extend(machine.to_le_bytes());
    out.extend(1_u32.to_le_bytes());
    for value in [0_u64, 0, 64] {
        out.extend(value.to_le_bytes());
    }
    out.extend([0; 4]);
    // Behind them is one with their names, which are empty.
    let mut parts = parts.to_vec();
    parts.push((3, 0, &[0], 0, 0));
    for value in [64, 56, 0, 64, parts.len() as u16 + 1, parts.len() as u16] {
        out.extend(value.to_le_bytes());
    }
    out.resize(128, 0);
    let mut at = 128 + 64 * parts.len();
    let mut last: (&[u8], usize) = (&[], at);
    let mut all = Vec::new();
    for (kind, flags, contents, link, row) in &parts {
        // Several can be the same bytes.
        if last.0.as_ptr() != contents.as_ptr() {
            last = (contents, at);
            all.extend_from_slice(contents);
            at += contents.len();
        }
        out.extend([0; 4]);
        out.extend(kind.to_le_bytes());
        for value in [*flags, last.1 as u64, last.1 as u64, contents.len() as u64] {
            out.extend(value.to_le_bytes());
        }
        out.extend(link.to_le_bytes());
        out.extend([0; 4]);
        for value in [1, *row] {
            out.extend(value.to_le_bytes());
        }
    }
    out.extend(all);
    out
}

/// Enough for a program to look like one of Go's.
pub const GO: &[u8] = b"\0runtime.main\0\xff Go buildinf:\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0";

/// The start of Go's table of functions. The numbers are those behind its mark.
pub fn functions(numbers: [u64; 8], rows: &[u32]) -> Vec<u8> {
    let mut out = vec![0xf1, 0xff, 0xff, 0xff, 0, 0, 1, 8];
    out.extend(numbers.iter().flat_map(|number| number.to_le_bytes()));
    out.extend(rows.iter().flat_map(|row| row.to_le_bytes()));
    out.resize(out.len() + 64, 0);
    out
}

/// Marks a program that starts .NET programs, behind the place of its files.
pub const MARK: [u8; 32] = [
    0x8b, 0x12, 0x02, 0xb9, 0x6a, 0x61, 0x20, 0x38, 0x72, 0x7b, 0x93, 0x02, 0x14, 0xd7, 0xa0, 0x32,
    0x13, 0xf5, 0xb9, 0xe6, 0xef, 0xae, 0x33, 0x18, 0xee, 0x3b, 0x2d, 0xce, 0x24, 0xb3, 0x6a, 0xae,
];

/// A Rust program for Linux on x86-64: its code, and for each of its symbols
/// the address in that and the name.
pub fn rust(code: &[u8], symbols: &[(u64, &str)]) -> Vec<u8> {
    rust_with(code, symbols, &[])
}

/// The same with the list that `cargo auditable` writes, packed with zlib.
pub fn rust_with(code: &[u8], symbols: &[(u64, &str)], list: &[u8]) -> Vec<u8> {
    rust_section(code, symbols, b".dep-v0", list)
}

pub fn rust_section(code: &[u8], symbols: &[(u64, &str)], section: &[u8], data: &[u8]) -> Vec<u8> {
    const SIGN: &[u8] = b"/library/core/src/\0";
    const BASE: u64 = 0x1000;
    let mut names = vec![0];
    let mut places = std::collections::BTreeMap::new();
    let mut table = vec![0; 24];
    for (address, name) in symbols {
        let place = *places.entry(*name).or_insert_with(|| {
            let place = names.len() as u32;
            names.extend(name.as_bytes());
            names.push(0);
            place
        });
        table.extend(place.to_le_bytes());
        // A function that others can see, in the first section.
        table.extend([0x12, 0, 1, 0]);
        table.extend((BASE + address).to_le_bytes());
        table.extend([0; 8]);
    }
    let titles = [b"\0.text\0.symtab\0.strtab\0".as_slice(), section, b"\0"].concat();
    // What each section is called, is and allows, and which one it goes with.
    let parts: [(u32, u32, u64, u32, &[u8]); 4] = [
        (1, 1, 6, 0, code),
        (7, 2, 0, 3, &table),
        (15, 3, 0, 0, &names),
        (23, 1, 0, 0, data),
    ];
    let mut out = elf(&[], &[]);
    out.extend(SIGN);
    let mut headers = vec![0; 64];
    let mut header = |numbers: (u32, u32, u64, u32), address: u64, start: usize, size: usize| {
        headers.extend([numbers.0, numbers.1].map(u32::to_le_bytes).as_flattened());
        for value in [numbers.2, address, start as u64, size as u64] {
            headers.extend(value.to_le_bytes());
        }
        headers.extend([numbers.3, 1].map(u32::to_le_bytes).as_flattened());
        let entry = if numbers.1 == 2 { 24_u64 } else { 0 };
        headers.extend([1, entry].map(u64::to_le_bytes).as_flattened());
    };
    for (name, kind, flags, link, bytes) in parts {
        let address = if name == 1 { BASE } else { 0 };
        header((name, kind, flags, link), address, out.len(), bytes.len());
        out.extend(bytes);
    }
    header((0, 3, 0, 0), 0, out.len(), titles.len());
    out.extend(titles);
    let start = out.len() as u64;
    out.extend(headers);
    out[40..48].copy_from_slice(&start.to_le_bytes());
    out[58..64].copy_from_slice(&[64, 0, 6, 0, 5, 0]);
    out
}

/// An Android file whose classes are all the same one, and whose methods
/// all have the same name and code.
pub struct Dex<'a> {
    pub name: &'a [u8],
    /// Further texts, which are types too: the first is number 3 and type 2.
    pub texts: Vec<&'a [u8]>,
    /// The parameters of each type of a method, by the number of their type.
    pub kinds: Vec<&'a [u16]>,
    /// The type that all of them give back.
    pub back: usize,
    pub classes: usize,
    pub methods: usize,
    pub registers: u16,
    pub code: Vec<u16>,
    /// The first and last place of each stretch with handlers, and these.
    pub handled: Vec<(u32, u16)>,
    pub handlers: Vec<u8>,
    /// The program that tells the lines.
    pub lines: Vec<u8>,
}

impl Default for Dex<'_> {
    fn default() -> Self {
        Self {
            name: b"LMain;",
            texts: Vec::new(),
            kinds: vec![&[]],
            back: 1,
            classes: 1,
            methods: 1,
            registers: 4,
            // Gives nothing back.
            code: vec![0x0e],
            handled: Vec::new(),
            handlers: Vec::new(),
            lines: vec![1, 0, 0],
        }
    }
}

/// A number in the form that takes as few bytes as it needs.
pub fn leb(mut number: usize) -> Vec<u8> {
    let mut out = Vec::new();
    while number > 0x7f {
        out.push(number as u8 | 0x80);
        number >>= 7;
    }
    out.push(number as u8);
    out
}

impl Dex<'_> {
    pub fn build(&self) -> Vec<u8> {
        let mut texts: Vec<&[u8]> = vec![self.name, b"V", b"a"];
        texts.extend(&self.texts);
        let types: Vec<usize> = [0, 1].into_iter().chain(3..texts.len()).collect();
        let sizes = [
            texts.len() * 4,
            types.len() * 4,
            self.kinds.len() * 12,
            0,
            8,
            self.classes * 32,
        ];
        let counts = [
            texts.len(),
            types.len(),
            self.kinds.len(),
            0,
            1,
            self.classes,
        ];
        let data = 0x70 + sizes.iter().sum::<usize>();
        let mut lists: [Vec<u8>; 6] = Default::default();
        let mut rest = Vec::new();
        let put = |list: &mut Vec<u8>, number: usize| {
            list.extend((number as u32).to_le_bytes());
        };
        for text in &texts {
            put(&mut lists[0], data + rest.len());
            rest.extend(leb(text.len()));
            rest.extend(*text);
            rest.push(0);
        }
        for text in types {
            put(&mut lists[1], text);
        }
        let mut before: Option<(&[u16], usize)> = None;
        for &kind in &self.kinds {
            rest.resize(rest.len().next_multiple_of(4), 0);
            put(&mut lists[2], 1);
            put(&mut lists[2], self.back);
            // Those that are the same are there once.
            let at = match before {
                Some((known, at)) if std::ptr::eq(known, kind) || known == kind => at,
                _ => {
                    let at = data + rest.len();
                    put(&mut rest, kind.len());
                    rest.extend(kind.iter().flat_map(|of| of.to_le_bytes()));
                    at
                }
            };
            before = Some((kind, at));
            put(&mut lists[2], at);
        }
        put(&mut lists[4], 0);
        put(&mut lists[4], 2);
        let lines = data + rest.len();
        rest.extend(&self.lines);
        rest.resize(rest.len().next_multiple_of(4), 0);
        let code = data + rest.len();
        for number in [self.registers, 0, 0, self.handled.len() as u16] {
            rest.extend(number.to_le_bytes());
        }
        put(&mut rest, lines);
        put(&mut rest, self.code.len());
        rest.extend(self.code.iter().flat_map(|unit| unit.to_le_bytes()));
        if !self.handled.is_empty() {
            rest.resize(rest.len().next_multiple_of(4), 0);
            for (start, count) in &self.handled {
                put(&mut rest, *start as usize);
                rest.extend(count.to_le_bytes());
                // All of them have the same, behind the count of lists.
                rest.extend([1, 0]);
            }
            rest.push(1);
            rest.extend(&self.handlers);
        }
        let methods = data + rest.len();
        rest.extend([0, 0]);
        rest.extend(leb(self.methods));
        rest.push(0);
        for _ in 0..self.methods {
            // Static, and at the same number as the one before.
            rest.extend([0, 8]);
            rest.extend(leb(code));
        }
        for _ in 0..self.classes {
            for number in [0, 1, u32::MAX as usize, 0, u32::MAX as usize, 0, methods, 0] {
                put(&mut lists[5], number);
            }
        }
        rest.resize(rest.len().next_multiple_of(4), 0);
        let map = data + rest.len();
        put(&mut rest, 0);

        let mut out = b"dex\n039\0".to_vec();
        out.resize(0x20, 0);
        for number in [data + rest.len(), 0x70, 0x1234_5678, 0, 0, map] {
            put(&mut out, number);
        }
        let mut at = 0x70;
        for (count, size) in counts.into_iter().zip(sizes) {
            put(&mut out, count);
            put(&mut out, at);
            at += size;
        }
        put(&mut out, rest.len());
        put(&mut out, data);
        [&*out, &lists.concat(), &rest].concat()
    }
}
