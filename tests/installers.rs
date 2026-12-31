//! Installers for Windows: each in all of its forms, and ones that are broken or made
//! to fool or exhaust what reads them.

#[allow(dead_code)]
mod made;
#[allow(dead_code)]
mod packs;

use packs::{built, image, is_cheap, is_found, is_reported, scan, survives, unread};
use std::io::Write;

/// Each has the same three files. Those with a dot in front are in `tests/images`.
const FORMS: [&str; 13] = [
    "planted.msi",
    "planted-nsis.exe",
    "planted-7z.exe",
    "planted-cab.exe",
    "zlib.exe",
    "zlib-solid.exe",
    "lzma.exe",
    "bcj2.7z",
    "bzip2.7z",
    "deflate.7z",
    "lzma.7z",
    "zip.cab",
    "lzx.cab",
];

fn form(name: &str) -> Vec<u8> {
    match name.starts_with("planted") {
        true => built(name),
        false => image(name),
    }
}

#[test]
fn every_form_of_an_installer_is_read() {
    let findings =
        |answer: &serde_json::Value| answer["findings"]["cryptography"].as_array().unwrap().len();
    let expected = findings(&scan("a", &built("planted.snap")));
    assert!(expected > 30);
    for name in FORMS {
        let answer = scan(name, &form(name));
        assert_eq!(findings(&answer), expected, "{name}: {answer}");
        let text = answer["findings"].to_string();
        for file in ["app.jar", "Planted.dll", "cert.pem"] {
            assert!(text.contains(file), "{name} {file}");
        }
        for wrong in ["damaged", "(unused", "(behind", "without a name"] {
            assert!(!unread(&answer).contains(wrong), "{name}: {answer}");
        }
        packs::knows_what_is_inside(&answer);
    }
}

/// Java opens a jar from its end, whatever is in front of it.
#[test]
fn a_jar_behind_an_installer_is_read() {
    let jar = made::zip(&[("A.class", &made::md5())]);
    let count = |bytes: &[u8]| {
        let answer = scan("a", bytes)["findings"].to_string();
        answer.matches("A.class").count()
    };
    for name in FORMS {
        let bytes = [form(name), jar.clone()].concat();
        assert!(count(&form(name)) == 0 && count(&bytes) > 0, "{name}");
    }
}

#[test]
fn damaged_installers() {
    for name in ["planted.msi", "planted-nsis.exe", "zlib.exe", "lzma.exe"] {
        survives(name, &form(name), 200);
    }
}

#[test]
fn damaged_archives() {
    for name in ["planted-7z.exe", "planted-cab.exe", "bcj2.7z", "bzip2.7z"] {
        survives(name, &form(name), 200);
    }
    for name in ["deflate.7z", "zip.cab", "lzx.cab"] {
        survives(name, &form(name), 200);
    }
}

fn changed(mut bytes: Vec<u8>, at: usize, to: &[u8]) -> Vec<u8> {
    bytes[at..at + to.len()].copy_from_slice(to);
    bytes
}

fn program() -> Vec<u8> {
    let whole = built("planted-7z.exe");
    let end = whole.windows(3).position(|w| w == b";!@").unwrap();
    whole[..end].to_vec()
}

fn at_depth(bytes: &[u8], depth: usize) -> serde_json::Value {
    use oyzu_cbom::{
        crypto::Cryptography,
        walk::{self, Limits},
    };
    let limits = Limits {
        depth,
        ..Limits::default()
    };
    walk::bytes(bytes, "a.exe", &mut [&mut Cryptography::new([])], limits)
}

fn reads_at_boundary(bytes: &[u8], depth: usize, path: &str) {
    let all = at_depth(bytes, depth);
    assert!(all["findings"].to_string().contains("rsa.example"), "{all}");
    assert!(!unread(&all).contains("is past the limit"), "{all}");
    let limited = at_depth(bytes, depth - 1);
    assert!(
        !limited["findings"].to_string().contains("rsa.example"),
        "{limited}"
    );
    assert!(
        unread(&limited).contains(&format!("{path}: is past the limit")),
        "{limited}"
    );
}

#[test]
fn a_program_and_its_archive_count_as_one_level() {
    let mut nested = CERTIFICATE.to_vec();
    for _ in 0..4 {
        // A stored copy would let the certificate reader see the PEM in the
        // executable itself before the archive is opened.
        let archive = one(&[3, 4, 1, 8], &deflated(&nested), nested.len() as u64);
        nested = [program(), archive].concat();
    }
    reads_at_boundary(
        &nested,
        4,
        &format!("a.exe{}", "!/(file without a name)".repeat(4)),
    );
}

#[test]
fn only_the_attached_archive_shares_the_programs_level() {
    let payload = made::gzip(CERTIFICATE);
    let installer = [program(), payload].concat();
    reads_at_boundary(&installer, 1, "a.exe!/(behind the end)");
    // A second program in the overlay still consumes a level.
    let chain = [program(), installer.clone()].concat();
    reads_at_boundary(&chain, 2, "a.exe!/(behind the end)!/(behind the end)");
    // So does each additional compressed member.
    reads_at_boundary(&made::gzip(&installer), 2, "a.exe!/(behind the end)");
}

#[test]
fn nested_archives_stop_at_the_hard_depth_limit() {
    let mut nested = CERTIFICATE.to_vec();
    for level in 1..=16 {
        nested = made::gzip(&nested);
        if matches!(level, 8 | 9) {
            let answer = scan("a.gz", &nested);
            assert_eq!(
                answer["findings"].to_string().contains("rsa.example"),
                level == 8,
                "{answer}"
            );
            assert_eq!(
                unread(&answer).contains("a.gz: is past the limit"),
                level == 9,
                "{answer}"
            );
        }
    }
    reads_at_boundary(&nested, 16, "a.exe");
    let limited = at_depth(&made::gzip(&nested), usize::MAX);
    assert!(
        !limited["findings"].to_string().contains("rsa.example"),
        "{limited}"
    );
    assert!(
        unread(&limited).contains("a.exe: is past the limit"),
        "{limited}"
    );
}

#[test]
fn what_cannot_be_read_is_named() {
    const PACKED: &str = "is compressed in a way that is not read yet";
    is_reported("ppmd.7z", &image("ppmd.7z"), PACKED);
    is_reported("bzip2.exe", &image("bzip2.exe"), PACKED);
    let link = "links.7z: has a link to something that is not in the artifact";
    is_reported("links.7z", &image("links.7z"), link);
    is_reported("locked.7z", &image("locked.7z"), "password");
    let cab = image("zip.cab");
    is_reported("quantum.cab", &changed(cab.clone(), 42, &[2]), PACKED);
    // Files that go on in the next cabinet.
    is_reported(
        "split.cab",
        &changed(cab, 52, &[0xfe, 0xff]),
        "another cabinet",
    );
    let inno = [&program()[..], b"Inno Setup Setup Data (6.4.0)", &[0; 99]].concat();
    is_reported("inno.exe", &inno, "Inno Setup");
    is_reported("a.wim", &[&b"MSWIM\0\0\0"[..], &[0; 999]].concat(), "(wim)");
    // An installer that says it has files, which it doesn't have.
    let mut msi = built("planted.msi");
    let at = msi.windows(4).position(|w| w == b"MSCF").unwrap();
    msi[at] = b'X';
    is_reported("a.msi", &msi, "beside it");
}

/// All that is attached to a program is read, however much there is.
#[test]
fn everything_behind_a_program_is_read() {
    let jar = made::zip(&[("A.class", &made::md5())]);
    let hollow = seven(&[], &[1, 0]);
    let many = [program(), hollow.repeat(5000), image("lzma.7z")].concat();
    let answer = scan("a.exe", &many);
    assert!(answer["findings"].to_string().contains("app.jar"));
    is_found("a.exe", &[program(), hollow, jar].concat());
}

/// A 7z archive with this list as it is.
fn seven(content: &[u8], list: &[u8]) -> Vec<u8> {
    let mut all = b"7z\xbc\xaf\x27\x1c\0\x04\0\0\0\0".to_vec();
    all.extend((content.len() as u64).to_le_bytes());
    all.extend((list.len() as u64).to_le_bytes());
    all.extend([&[0; 4][..], content, list].concat());
    all
}

/// Numbers with a byte in front that says that eight follow.
fn long(number: u64) -> Vec<u8> {
    [&[0xff][..], &number.to_le_bytes()].concat()
}

/// This many folders with one packed byte and one file each.
fn folders(count: u64, step: &[u8]) -> Vec<u8> {
    let sizes = vec![1; count as usize];
    let list = [
        &[1, 4, 6, 0][..],
        &long(count),
        &[9],
        &sizes,
        &[0, 7, 11],
        &long(count),
        &[0],
        &[&[1][..], step].concat().repeat(count as usize),
        &[12],
        &sizes,
        &[0, 0, 0],
    ];
    seven(&sizes, &list.concat())
}

#[test]
fn small_archives_cannot_ask_for_much() {
    // Each folder has its own place in the list of what is packed.
    is_cheap("folders.7z", &folders(300_000, &[1, 0]));
    // Each asks for a dictionary of 32 MiB.
    is_cheap("dictionaries.7z", &folders(100_000, &[0x21, 0x21, 1, 26]));
    // Files that have no name, no size and no byte in the list.
    let files = seven(&[], &[&[1, 5][..], &long(15 << 20), &[0, 0]].concat());
    is_cheap("files.7z", &files);
    let hollow = seven(&[], &[1, 0]);
    is_cheap("hollow.exe", &[program(), hollow.repeat(500_000)].concat());

    // Each folder of a cabinet asks for a window of 2 MiB.
    let count = 65_535_u16;
    let mut cab = b"MSCF\0\0\0\0".to_vec();
    cab.extend((36 + 8 * u32::from(count)).to_le_bytes());
    cab.extend([0; 12]);
    cab.extend([3, 1]);
    cab.extend(count.to_le_bytes());
    cab.resize(36, 0);
    cab.extend([0, 0, 0, 0, 0, 0, 3, 21].repeat(count.into()));
    is_cheap("windows.cab", &cab);
}

/// Steps that each take from the next one more than once would unpack the last one tens
/// of thousands of times, with a dictionary for each.
#[test]
fn the_steps_of_an_archive_are_a_tree() {
    const BCJ2: &[u8] = &[0x14, 3, 3, 1, 0x1b, 4, 1];
    let levels = 10_u8;
    let mut list = vec![1, 4, 6, 0];
    let mut joined = Vec::new();
    for level in 0..levels {
        joined.extend((0..3).flat_map(|input| [4 * level + input, level + 1]));
    }
    // One that leads nowhere, since there are always as many pairs as steps but one.
    let steps = 2 + 3 * levels - levels;
    let first = 4 * levels + 1;
    let others = steps - levels - 1;
    joined.extend((0..others - 1).flat_map(|at| [first + at, levels + 2 + at]));
    joined.truncate(2 * usize::from(steps - 1));
    let inputs = 4 * levels + 1 + others;
    let is_free = |input: &u8| joined.chunks(2).all(|pair| pair[0] != *input);
    let packed: Vec<u8> = (0..inputs).filter(is_free).collect();
    list.extend([packed.len() as u8, 9]);
    list.extend(packed.iter().map(|_| 16));
    list.extend([0, 7, 11, 1, 0, steps]);
    list.extend(BCJ2.repeat(levels.into()));
    list.extend([0x23, 3, 1, 1, 5, 93, 0, 0, 16, 0]);
    list.extend([1, 0].repeat(others.into()));
    list.extend(joined);
    list.extend(&packed);
    list.push(12);
    list.extend(vec![1; steps.into()]);
    list.extend([0, 0, 0]);
    let bytes = seven(&vec![0; 16 * packed.len()], &list);
    assert!(bytes.len() < 1000);
    assert!(is_cheap("tree.7z", &bytes).contains("damaged"));
    // Two that only take from each other.
    let round = [1, 4, 6, 0, 1, 9, 1, 0, 7, 11, 1, 0, 3, 1, 0, 1, 0, 1, 0];
    let round = [&round[..], &[1, 2, 2, 1, 12, 1, 1, 1, 0, 0, 0]].concat();
    assert!(is_cheap("round.7z", &seven(b"a", &round)).contains("damaged"));
}

/// An installer of NSIS that isn't packed, with these steps and texts.
fn nsis(steps: &[[u32; 7]], texts: &[u8]) -> Vec<u8> {
    let script = script(steps, texts);
    let size = script.len() as u32;
    installer(size, &[&size.to_le_bytes(), &script[..]].concat())
}

/// An installer of NSIS whose script has this size, with all that follows the header.
fn installer(size: u32, content: &[u8]) -> Vec<u8> {
    let mut all = [0; 4].to_vec();
    all.extend(b"\xef\xbe\xad\xdeNullsoftInst");
    let end = content.len() as u32 + 32;
    all.extend([size.to_le_bytes(), end.to_le_bytes()].concat());
    all.extend(content);
    all.extend([0; 4]);
    all
}

fn script(steps: &[[u32; 7]], texts: &[u8]) -> Vec<u8> {
    let start = 4 + 8 * 8;
    let end = start + 28 * steps.len() as u32;
    // With a count of zero in the first one, places would have eight bytes.
    let blocks = [(300, 1), (300, 0), (start, steps.len() as u32), (end, 0)];
    let mut script = vec![0; 4];
    for (at, count) in blocks {
        script.extend([at.to_le_bytes(), count.to_le_bytes()].concat());
    }
    script.resize(start as usize, 0);
    script.extend(steps.iter().flatten().flat_map(|value| value.to_le_bytes()));
    script.extend(texts);
    script
}

#[test]
fn small_scripts_cannot_ask_for_much() {
    // Each folder is a hundred times the one before it.
    let twice = [&b"\0"[..], &b"\xfd\x9f\x80".repeat(100), b"\0"].concat();
    let grows = nsis(&[[25, 31, 1, 0, 0, 0, 0]; 50], &twice);
    is_cheap("grows.exe", &grows);
    let twice = [&b"\0"[..], &b"\xfd\x96\x80".repeat(100), b"\0"].concat();
    is_cheap("grows.exe", &nsis(&[[11, 1, 1, 0, 0, 0, 0]; 50], &twice));
    // Every file has the same name, which is as long as all the rest.
    let long = [&b"\0"[..], &vec![b'a'; 4 << 20]].concat();
    is_cheap("long.exe", &nsis(&[[20, 0, 1, 7, 0, 0, 0]; 150_000], &long));
}

/// A compound file with these streams, each of which is in one piece.
fn ole(streams: &[(&str, &[u8])]) -> Vec<u8> {
    const SECTOR: usize = 512;
    let mut next: Vec<u32> = Vec::new();
    let mut content = Vec::new();
    let mut add = |bytes: &[u8]| {
        let start = next.len() as u32;
        for sector in bytes.chunks(SECTOR) {
            content.extend(sector);
            content.resize(content.len().next_multiple_of(SECTOR), 0);
            next.push(next.len() as u32 + 1);
        }
        *next.last_mut().unwrap() = 0xffff_fffe;
        start
    };
    let mut entries = Vec::new();
    let mut entry = |name: &str, kind: u8, links: [u32; 3], start: u32, size: usize| {
        let units: Vec<u16> = name.encode_utf16().collect();
        let mut entry: Vec<u8> = units.iter().flat_map(|unit| unit.to_le_bytes()).collect();
        entry.resize(64, 0);
        entry.extend([2 * units.len() as u8 + 2, 0, kind, 1]);
        entry.extend(links.iter().flat_map(|link| link.to_le_bytes()));
        entry.resize(116, 0);
        entry.extend(start.to_le_bytes());
        entry.extend((size as u64).to_le_bytes());
        entries.extend(entry);
    };
    entry("Root Entry", 5, [u32::MAX, u32::MAX, 1], 0xffff_fffe, 0);
    for (index, (name, bytes)) in streams.iter().enumerate() {
        let after = match index + 1 == streams.len() {
            true => u32::MAX,
            false => index as u32 + 2,
        };
        let start = add(bytes);
        entry(name, 2, [u32::MAX, after, u32::MAX], start, bytes.len());
    }
    let folder = add(&entries);
    // The table of what comes next is behind all the rest, and names itself.
    let tables = next.len().div_ceil(SECTOR / 4 - 1);
    let first = next.len() as u32;
    next.resize(next.len() + tables, 0xffff_fffd);
    let mut head = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1".to_vec();
    head.resize(26, 0);
    head.extend([3, 0, 0xfe, 0xff, 9, 0, 6, 0]);
    head.resize(48, 0);
    head.extend(folder.to_le_bytes());
    head.resize(60, 0);
    for value in [0xffff_fffe, 0, 0xffff_fffe_u32, 0] {
        head.extend(value.to_le_bytes());
    }
    assert!(tables <= 109);
    head.extend((first..first + tables as u32).flat_map(|number| number.to_le_bytes()));
    head.resize(SECTOR, 0xff);
    let next = next.iter().flat_map(|number| number.to_le_bytes());
    let mut all = [head, content, next.collect()].concat();
    all.resize(all.len().next_multiple_of(SECTOR), 0xff);
    all
}

/// A table of an installer whose rows are all the same: columns with a name, what
/// they hold, and the value, which is the number of a text if they hold one.
type Table<'a> = (&'a str, usize, &'a [(&'a str, u16, u16)]);

fn msi(texts: &[&[u8]], tables: &[Table]) -> Vec<u8> {
    let mut texts: Vec<Vec<u8>> = texts.iter().map(|text| text.to_vec()).collect();
    let mut number = |text: &str| {
        texts.push(text.as_bytes().to_vec());
        texts.len() as u16
    };
    let mut columns: [Vec<u8>; 4] = Default::default();
    let mut all = Vec::new();
    for (table, rows, cells) in tables {
        let name = number(table);
        let mut content = Vec::new();
        for (index, (column, kind, value)) in cells.iter().enumerate() {
            let row = [
                name,
                (index as u16 + 1) | 0x8000,
                number(column),
                kind | 0x8000,
            ];
            for (to, value) in columns.iter_mut().zip(row) {
                to.extend(value.to_le_bytes());
            }
            content.extend(value.to_le_bytes().repeat(*rows));
        }
        all.push((format!("\u{4840}{table}"), content));
    }
    let mut pool = vec![0; 4];
    for text in &texts {
        if text.len() > 0xffff {
            pool.extend([0, 0, 1, 0]);
            pool.extend((text.len() as u32).to_le_bytes());
        } else {
            pool.extend([text.len() as u8, (text.len() >> 8) as u8, 1, 0]);
        }
    }
    all.push(("\u{4840}_Columns".into(), columns.concat()));
    all.push(("\u{4840}_StringPool".into(), pool));
    all.push(("\u{4840}_StringData".into(), texts.concat()));
    let all: Vec<_> = all
        .iter()
        .map(|(name, bytes)| (&name[..], &bytes[..]))
        .collect();
    ole(&all)
}

const TEXT: u16 = 0xd00;
const NUMBER: u16 = 0x502;

#[test]
fn installer_tables_show_unexpected_numbers() {
    let table = |value| msi(&[], &[("Media", 8, &[("DiskId", NUMBER, value)])]);
    let normal = scan("a.msi", &table(0x8001));
    assert!(!unread(&normal).contains("(tables)/"), "{normal}");
    // Disk numbers start at one. This value represents minus one.
    is_reported("a.msi", &table(0x7fff), "(tables)/Media");
    let installer = scan("a.msi", &built("planted.msi"));
    assert!(!unread(&installer).contains("(tables)/"), "{installer}");

    // An unused table can still have a row in _Columns. Its column number
    // must be between 1 and 32 even if the table has no data stream.
    let definitions = [1_u16, 0x8021, 2, 0x8502].map(u16::to_le_bytes);
    let pool = [0_u8, 0, 0, 0, 5, 0, 1, 0, 6, 0, 1, 0];
    let bad = ole(&[
        ("\u{4840}_Columns", definitions.as_flattened()),
        ("\u{4840}_StringPool", &pool),
        ("\u{4840}_StringData", b"MediaDiskId"),
    ]);
    is_reported("a.msi", &bad, "(tables)/_Columns");
}

#[test]
fn installer_tables_respect_numeric_nullability() {
    // All-zero bytes are null. Numeric zero has the high bit set.
    let media = [
        ("DiskId", NUMBER | 0x2000, 0),
        ("LastSequence", NUMBER, 0x8001),
    ];
    is_reported(
        "a.msi",
        &msi(&[], &[("Media", 8, &media)]),
        "(tables)/Media",
    );
    // The fixture writer emits 16-bit cells. Two zero cells form one null
    // 32-bit FileSize, so these are eight rows on disk.
    let file = msi(&[], &[("File", 16, &[("FileSize", 0x104, 0)])]);
    is_reported("a.msi", &file, "(tables)/File");
    for value in [0, 0x8000] {
        let file = msi(
            &[],
            &[("File", 8, &[("Attributes", NUMBER | 0x1000, value)])],
        );
        let answer = scan("a.msi", &file);
        assert!(!unread(&answer).contains("(tables)/"), "{answer}");
    }
}

#[test]
fn small_tables_cannot_ask_for_much() {
    let script = [
        ("Action", TEXT, 1),
        ("Type", NUMBER, 0x8000 + 38),
        ("Target", TEXT, 2),
    ];
    let one = msi(
        &[b"Run", b"openssl rand 16"],
        &[("CustomAction", 1, &script)],
    );
    let answer = scan("a.msi", &one).to_string();
    assert!(answer.contains("(scripts)/Run.vbs"), "{answer}");

    let long = vec![b'a'; 3 << 20];
    let folder = [
        ("Directory", TEXT, 1),
        ("Directory_Parent", TEXT, 2),
        ("DefaultDir", TEXT, 1),
    ];
    let part = [("Component", TEXT, 1), ("Directory_", TEXT, 1)];
    let file = [
        ("File", TEXT, 1),
        ("Component_", TEXT, 1),
        ("FileName", TEXT, 1),
    ];
    let set = [("Property", TEXT, 1), ("Value", TEXT, 1)];
    let script = [
        ("Action", TEXT, 1),
        ("Type", NUMBER, 0x8000 + 38),
        ("Target", TEXT, 1),
    ];
    for table in [
        ("Directory", 200_000, &folder[..]),
        ("Component", 200_000, &part),
        ("File", 200_000, &file),
        ("Property", 200_000, &set),
        ("CustomAction", 200_000, &script),
    ] {
        is_cheap(&format!("{}.msi", table.0), &msi(&[&long, b"b"], &[table]));
    }
}

/// Many streams, each of which is a file of its own.
#[test]
fn small_compound_files_cannot_ask_for_much() {
    let names: Vec<String> = (0..50_000).map(|number| number.to_string()).collect();
    let streams: Vec<_> = names.iter().map(|name| (&name[..], &b"abc"[..])).collect();
    is_cheap("streams.doc", &ole(&streams[..10_000]));
}

const CERTIFICATE: &[u8] = include_bytes!("corpus/cert.pem");

fn is_shown(name: &str, bytes: &[u8], place: &str) {
    let answer = scan(name, bytes);
    let found = answer["findings"].to_string();
    assert!(found.contains("rsa.example"), "{name}: {answer}");
    assert!(found.contains(place), "{name} {place}: {answer}");
}

/// What no list in it names is shown all the same.
#[test]
fn an_installer_cannot_hide_a_file() {
    let certificate = CERTIFICATE;
    is_shown("a.7z", &seven(certificate, &[1, 0]), "!/(unused 1)");

    // The first stream doesn't lead to the second one any more.
    let mut lost = ole(&[("one", b"hello"), ("two", certificate)]);
    is_shown("a.msi", &lost, "a.msi!/two");
    let entry = |bytes: &[u8], name: &str| {
        let name: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        bytes.windows(name.len()).position(|w| w == name).unwrap()
    };
    let one = entry(&lost, "one");
    lost[one + 72..one + 76].fill(0xff);
    is_shown("a.msi", &lost, "a.msi!/(unused)");
    // One that is together with others, and says that it is empty.
    let mut small = built("planted.msi");
    let about = entry(&small, "\u{5}SummaryInformation");
    small[about + 120..about + 124].fill(0);
    is_reported("a.msi", &small, "a.msi!/(unused)");

    // A file that says it has no contents. They are still in the folder.
    let mut cab = image("zip.cab");
    let name = cab.windows(8).position(|w| w == b"cert.pem").unwrap();
    let start = cab[..name].iter().rposition(|byte| *byte == 0x20).unwrap();
    let start = (start.saturating_sub(16)..name).find(|at| {
        let size = &cab[*at..*at + 4];
        size == (certificate.len() as u32).to_le_bytes()
    });
    cab[start.unwrap()..][..4].fill(0);
    is_shown("a.cab", &cab, "a.cab!/(unused at ");
}

/// An archive with one folder that is made by one step, and has one file of this size.
fn one(step: &[u8], packed: &[u8], size: u64) -> Vec<u8> {
    let list = [
        &[1, 4, 6, 0, 1, 9][..],
        &long(packed.len() as u64),
        &[0, 7, 11, 1, 0, 1],
        step,
        &[12],
        &long(size),
        &[0, 0, 0],
    ];
    seven(packed, &list.concat())
}

fn deflated(bytes: &[u8]) -> Vec<u8> {
    let mut encoder = flate2::write::DeflateEncoder::new(Vec::new(), Default::default());
    encoder.write_all(bytes).unwrap();
    encoder.finish().unwrap()
}

/// Streams in an archive end before the place that is given as their end.
#[test]
fn an_archive_cannot_hide_a_file_behind_a_stream() {
    let hides = |step: &[u8], packed: &[u8], size: u64| {
        let bytes = one(step, packed, size);
        is_shown("a.7z", &bytes, "!/(behind the end of folder 1)");
    };
    let behind = |packed: &[u8]| [packed, CERTIFICATE].concat();
    hides(&[1, 0], &behind(b"hello"), 5);
    hides(&[3, 4, 1, 8], &behind(&deflated(b"hello")), 5);
    // "Hello, world!", once with what says that it ends there.
    let lzma = b"\0\x24\x19\x49\x98\x6f\x16\x02\x8c\xe8\xe6\x5b\xb1\x47\xc6\xce\xb7\x63\xff\xff\x3c\xac\0\0";
    hides(&[0x23, 3, 1, 1, 5, 93, 0, 0, 128, 0], &behind(lzma), 13);
    // LZMA2 that isn't packed: it goes on, or something else does.
    let all = [b"hello", CERTIFICATE].concat();
    let size = (all.len() as u16 - 1).to_be_bytes();
    let goes_on = [&[1][..], &size, &all, &[0]].concat();
    hides(&[0x21, 0x21, 1, 8], &goes_on, 5);
    hides(&[0x21, 0x21, 1, 8], &behind(b"\x01\0\x04hello\0"), 5);
    // Two steps, of which the first one gives more than the second one needs.
    let inner = behind(&deflated(b"hello"));
    let list = [
        &[1, 4, 6, 0, 1, 9][..],
        &long(inner.len() as u64),
        &[0, 7, 11, 1, 0, 2, 3, 4, 1, 8, 1, 0, 0, 1, 12, 5],
        &long(inner.len() as u64),
        &[0, 0, 0],
    ];
    let steps = seven(&inner, &list.concat());
    is_shown("a.7z", &steps, "!/(behind the end of folder 1)");
    // Zeros only fill it up.
    let filled = one(&[1, 0], b"hello\0\0\0", 5);
    assert!(!unread(&scan("a.7z", &filled)).contains("(behind"));
}

#[test]
fn a_nested_seven_larger_than_memory_is_replayed() {
    use oyzu_cbom::{
        crypto::Cryptography,
        walk::{self, Limits},
    };
    // A solid folder, with the directory in a separate stream near the end.
    let chunk = 64 << 10;
    let mut body = vec![0; 64 * chunk];
    body.extend(CERTIFICATE);
    let size = long(body.len() as u64);
    let list = [
        &[1, 4, 6, 0, 1, 9][..],
        &size,
        &[0, 7, 11, 1, 0, 1, 1, 0, 12],
        &size,
        &[0, 8, 13, 65, 9],
        &long(chunk as u64).repeat(64),
        &[0, 0, 5, 65, 0, 0],
    ]
    .concat();
    let length = long(list.len() as u64);
    let directory = [
        &[23, 6][..],
        &size,
        &[1, 9],
        &length,
        &[0, 7, 11, 1, 0, 1, 1, 0, 12],
        &length,
        &[0, 0],
    ]
    .concat();
    body.extend(list);
    let inner = seven(&body, &directory);
    let outer = one(&[3, 4, 1, 8], &deflated(&inner), inner.len() as u64);
    let scan_with = |outer: &[u8], total| {
        let limits = Limits {
            file: chunk as u64,
            held: 4 << 20,
            total,
            ..Limits::default()
        };
        walk::bytes(outer, "outer.7z", &mut [&mut Cryptography::new([])], limits)
    };
    let all = scan_with(&outer, 32 << 20);
    assert!(all["findings"].to_string().contains("rsa.example"), "{all}");
    assert!(!unread(&all).contains("too large"), "{all}");
    let limited = scan_with(&outer, 8 << 20);
    assert!(unread(&limited).contains("is past the limit"), "{limited}");
    assert!(
        !limited["findings"].to_string().contains("rsa.example"),
        "{limited}"
    );

    // Rewind past an earlier file in a shared solid folder. After reading the
    // nested archive the decoder must still deliver the following sibling.
    let content = [b"first".as_slice(), &inner, CERTIFICATE, &inner].concat();
    let packed = deflated(&content);
    let list = [
        &[1, 4, 6, 0, 1, 9][..],
        &long(packed.len() as u64),
        &[0, 7, 11, 1, 0, 1, 3, 4, 1, 8, 12],
        &long(content.len() as u64),
        &[0, 8, 13, 4, 9, 5],
        &long(inner.len() as u64),
        &long(CERTIFICATE.len() as u64),
        &[0, 0, 5, 4, 0, 0],
    ]
    .concat();
    let shared = seven(&packed, &list);
    let all = scan_with(&shared, 32 << 20);
    let findings = all["findings"].to_string();
    assert!(findings.contains("outer.7z!/(file 2)!/(file 65)"), "{all}");
    assert!(findings.contains("outer.7z!/(file 3)"), "{all}");
    // A second large archive cannot start a fresh series of rewinds.
    assert!(
        unread(&all).contains("(file 4): is too large to be read whole"),
        "{all}"
    );
    assert!(!findings.contains("outer.7z!/(file 4)!/"), "{all}");
    let limited = scan_with(&shared, 8 << 20);
    assert!(unread(&limited).contains("is past the limit"), "{limited}");
    assert!(
        !limited["findings"].to_string().contains("rsa.example"),
        "{limited}"
    );
}

#[test]
fn nested_sevens_share_two_rewinds_across_a_solid_folder() {
    use oyzu_cbom::{
        crypto::Cryptography,
        walk::{self, Limits},
    };
    // Each plain directory requires only one rewind to reach its files.
    let size = 64 << 10;
    let data = [vec![0; size].as_slice(), CERTIFICATE].concat();
    let length = long(data.len() as u64);
    let list = [
        &[1, 4, 6, 0, 1, 9][..],
        &length,
        &[0, 7, 11, 1, 0, 1, 1, 0, 12],
        &length,
        &[0, 8, 13, 2, 9],
        &long(size as u64),
        &[0, 0, 5, 2, 0, 0],
    ]
    .concat();
    let inner = seven(&data, &list);
    let read = |second: &[u8], total| {
        let content = [inner.as_slice(), second, &inner, CERTIFICATE].concat();
        let packed = deflated(&content);
        let mut sum = flate2::Crc::new();
        sum.update(&content);
        let list = [
            &[1, 4, 6, 0, 1, 9][..],
            &long(packed.len() as u64),
            &[0, 7, 11, 1, 0, 1, 3, 4, 1, 8, 12],
            &long(content.len() as u64),
            &[10, 1],
            &sum.sum().to_le_bytes(),
            &[0, 8, 13, 4, 9],
            &long(inner.len() as u64),
            &long(second.len() as u64),
            &long(inner.len() as u64),
            &[0, 0, 5, 4, 0, 0],
        ]
        .concat();
        let archive = seven(&packed, &list);

        walk::bytes(
            &archive,
            "solid.7z",
            &mut [&mut Cryptography::new([])],
            Limits {
                file: size as u64,
                total,
                ..Limits::default()
            },
        )
    };
    let answer = read(&inner, 2 << 20);
    assert!(!unread(&answer).contains("checksum"), "{answer}");
    let findings = answer["findings"].to_string();
    for index in [1, 2] {
        assert!(
            findings.contains(&format!("solid.7z!/(file {index})!/(file 2)")),
            "{answer}"
        );
    }
    assert!(findings.contains("solid.7z!/(file 4)"), "{answer}");
    assert!(
        unread(&answer).contains("(file 3): is too large"),
        "{answer}"
    );
    let limited = read(&inner, 6 * size as u64);
    assert!(
        unread(&limited).contains("(file 2): is past the limit"),
        "{limited}"
    );
    // If the second directory itself needs unpacking, a third rewind is
    // refused without losing the position of the last ordinary sibling.
    let n = long(list.len() as u64);
    let packed_list = [
        &[23, 6][..],
        &length,
        &[1, 9],
        &n,
        &[0, 7, 11, 1, 0, 1, 1, 0, 12],
        &n,
        &[0, 0],
    ]
    .concat();
    let second = seven(&[data, list].concat(), &packed_list);
    let exhausted = read(&second, 2 << 20);
    assert!(
        unread(&exhausted).contains("needs more rewinds"),
        "{exhausted}"
    );
    assert!(
        exhausted["findings"]
            .to_string()
            .contains("solid.7z!/(file 4)"),
        "{exhausted}"
    );
}

#[test]
fn seven_folder_and_file_checksums_keep_the_next_folder_readable() {
    let crc = |bytes: &[u8]| {
        let mut sum = flate2::Crc::new();
        sum.update(bytes);
        sum.sum().to_le_bytes()
    };
    // Two independent Copy folders. The first has two files, the second
    // inherits its checksum from the folder instead of the substream list.
    let size = long(CERTIFICATE.len() as u64);
    let list = [
        &[1, 4, 6, 0, 2, 9, 4][..],
        &size,
        &[0, 7, 11, 2, 0, 1, 1, 0, 1, 1, 0, 12, 4],
        &size,
        &[10, 1],
        &crc(b"abcd"),
        &crc(CERTIFICATE),
        &[0, 8, 13, 2, 1, 9, 2, 10, 0, 0x40],
        &crc(b"cd"),
        &[0, 0, 5, 3, 0, 0],
    ]
    .concat();
    let archive = |text: &[u8]| seven(&[text, CERTIFICATE].concat(), &list);
    let clean = scan("sample.7z", &archive(b"abcd"));
    assert!(!unread(&clean).contains("checksum"), "{clean}");
    for text in [b"xbcd", b"abcx"] {
        let bytes = archive(text);
        is_shown("sample.7z", &bytes, "sample.7z!/(file 3)");
        is_reported("sample.7z", &bytes, "(folder 1): has a wrong checksum");
        let answer = scan("sample.7z", &bytes);
        assert_eq!(
            unread(&answer).contains("(file 2): has a wrong 7z file checksum"),
            text == b"abcx",
            "{answer}"
        );
    }
}

#[test]
fn a_damaged_folder_does_not_hide_the_next_one() {
    let size = long(CERTIFICATE.len() as u64);
    let all = [b"x", CERTIFICATE].concat();
    // A short copy stream, then a decoder with missing settings. Both fail
    // before the second file of the first folder can be read.
    for step in [&[1, 0][..], &[1, 0x21]] {
        let list = [
            &[1, 4, 6, 0, 2, 9, 1][..],
            &size,
            &[0, 7, 11, 2, 0, 1],
            step,
            &[1, 1, 0, 12, 5],
            &size,
            &[0, 8, 13, 2, 1, 9, 3, 0, 0, 5, 3, 0, 0],
        ];
        let archive = seven(&all, &list.concat());
        is_reported("a.7z", &archive, "(folder 1)");
        is_reported(
            "a.7z",
            &archive,
            "2 times, such as in a.7z!/(file 1): is in a damaged folder",
        );
        is_shown("a.7z", &archive, "a.7z!/(file 3)");

        // Also force the inner archive to be read by replaying the outer
        // decoder. A failure must leave it positioned for the next folder.
        use oyzu_cbom::{
            crypto::Cryptography,
            walk::{self, Limits},
        };
        let packed = one(&[3, 4, 1, 8], &deflated(&archive), archive.len() as u64);
        let limits = Limits {
            file: CERTIFICATE.len() as u64,
            ..Limits::default()
        };
        assert!(packed.len() < CERTIFICATE.len() && CERTIFICATE.len() < archive.len());
        let answer = walk::bytes(
            &packed,
            "outer.7z",
            &mut [&mut Cryptography::new([])],
            limits,
        );
        assert!(
            unread(&answer).contains("(folder 1): is damaged"),
            "{answer}"
        );
        assert!(
            answer["findings"]
                .to_string()
                .contains("outer.7z!/(file without a name)!/(file 3)"),
            "{answer}"
        );
    }
}

/// The rest of a damaged file is skipped, and some decoders never end when they are
/// asked again after they failed.
#[test]
fn a_damaged_stream_in_an_archive_ends() {
    // LZMA2 that is packed: how large it is before and after, and then it ends.
    let packed = [0xe0, 5, 0xf7, 4, 0xb3, 0x7f, 0, 0];
    let archive = one(&[0x21, 0x21, 1, 2], &packed, 5);
    let answer = unread(&scan("a.7z", &archive));
    assert!(answer.contains("is damaged"), "{answer}");
}

/// Everything that an archive lists belongs to something.
#[test]
fn an_archive_cannot_list_what_it_does_not_have() {
    let all = [b"hello", CERTIFICATE].concat();
    let size = long(CERTIFICATE.len() as u64);
    // A second stream that no folder has, and a folder in a second list of them.
    let start = [&[1, 4, 6, 0, 2, 9, 5][..], &size, &[0]].concat();
    let folder = [7, 11, 1, 0, 1, 1, 0, 12];
    let spare = [&start[..], &folder, &[5, 0, 0, 0]].concat();
    is_reported("a.7z", &seven(&all, &spare), "damaged");
    let again = [
        &start[..],
        &folder,
        &[5, 0, 8, 13, 1, 0],
        &folder,
        &[5],
        &size,
        &[0, 0, 0],
    ];
    is_reported("a.7z", &seven(&all, &again.concat()), "damaged");
    // Something in the list that has no meaning, and what is behind it.
    let about = [&[1, 5, 0, 22][..], &size, CERTIFICATE, &[0, 0]].concat();
    is_shown("a.7z", &seven(b"", &about), "!/(list)");
    let behind = [&[1, 5, 0, 0, 0], CERTIFICATE].concat();
    is_shown("a.7z", &seven(b"", &behind), "!/(list)");
}

/// A cabinet with one folder, whose blocks have what is given and unpack to so much, and
/// one file with the first five bytes if it has a name. Some bytes are kept with the
/// folder and with each block.
fn cabinet(how: u16, blocks: &[(&[u8], usize)], name: &str, kept: [&[u8]; 2]) -> Vec<u8> {
    let files = u16::from(!name.is_empty());
    let mut entry = Vec::new();
    if files > 0 {
        entry.extend(5_u32.to_le_bytes());
        entry.extend([0; 12]);
        entry.extend([name.as_bytes(), &[0]].concat());
    }
    let list = 36 + 4 + 8 + kept[0].len();
    let start = list + entry.len();
    let mut content = Vec::new();
    for (packed, whole) in blocks {
        content.extend([0; 4]);
        content.extend((packed.len() as u16).to_le_bytes());
        content.extend((*whole as u16).to_le_bytes());
        content.extend([kept[1], packed].concat());
    }
    let mut all = b"MSCF\0\0\0\0".to_vec();
    all.extend((start as u32 + content.len() as u32).to_le_bytes());
    all.extend([0; 4]);
    all.extend((list as u32).to_le_bytes());
    all.extend([0, 0, 0, 0, 3, 1, 1, 0]);
    all.extend([files.to_le_bytes(), [4, 0], [0; 2], [0; 2]].as_flattened());
    all.extend([0, 0, kept[0].len() as u8, kept[1].len() as u8]);
    all.extend((start as u32).to_le_bytes());
    all.extend((blocks.len() as u16).to_le_bytes());
    all.extend(how.to_le_bytes());
    [&all[..], kept[0], &entry, &content].concat()
}

#[test]
fn a_wrong_cabinet_checksum_does_not_hide_the_files() {
    let mut cab = image("zip.cab");
    let start = u32::from_le_bytes(cab[36..40].try_into().unwrap()) as usize;
    assert_ne!(&cab[start..start + 4], &[0; 4]);
    assert!(!unread(&scan("a.cab", &cab)).contains("checksum"));
    cab[start] ^= 1;
    is_reported("a.cab", &cab, "(folder 1, block 1): has a wrong checksum");
    is_shown("a.cab", &cab, "cert.pem");
    cab[start..start + 4].fill(0);
    assert!(!unread(&scan("a.cab", &cab)).contains("checksum"));
    is_shown("a.cab", &cab, "cert.pem");
}

#[test]
fn a_cabinet_reports_a_wrong_checksum_even_if_the_block_cannot_be_decoded() {
    // The first file fills a block. The next MSZIP block lacks its CK marker.
    let mut plain = CERTIFICATE.to_vec();
    plain.resize(32 << 10, b' ');
    let first = [b"CK", &deflated(&plain)[..]].concat();
    let mut cab = cabinet(
        1,
        &[(&first, plain.len()), (b"NO", 5)],
        "cert.pem",
        [&[], &[]],
    );
    let entry = u32::from_le_bytes(cab[16..20].try_into().unwrap()) as usize;
    cab[entry..entry + 4].copy_from_slice(&(plain.len() as u32).to_le_bytes());
    let second = cab.len() - 10;
    let correct = 0x0005_0002_u32 ^ 0x4e4f;
    for sum in [0, correct, correct ^ 1] {
        cab[second..second + 4].copy_from_slice(&sum.to_le_bytes());
        let answer = scan("two.cab", &cab);
        let parts = unread(&answer);
        assert!(parts.contains("damaged"), "{answer}");
        assert_eq!(
            parts.contains("(folder 1, block 2): has a wrong checksum"),
            sum == correct ^ 1,
            "{answer}"
        );
        is_shown("two.cab", &cab, "cert.pem");
    }
}

#[test]
fn cabinet_checksums_include_reserved_bytes_and_a_short_last_word() {
    let mut cab = cabinet(0, &[(b"hello", 5)], "a.txt", [&[], b"AB"]);
    let start = cab.len() - 15;
    let sum = 0x0005_0005_u32 ^ 0x4142 ^ 0x6c6c_6568 ^ 0x6f;
    cab[start..start + 4].copy_from_slice(&sum.to_le_bytes());
    assert!(!unread(&scan("a.cab", &cab)).contains("checksum"));
    cab[start + 8] ^= 1;
    is_reported("a.cab", &cab, "wrong checksum");
}

#[test]
fn a_cabinet_cannot_hide_a_file() {
    let plain = cabinet(0, &[(b"hello", 5)], "a.txt", [&[], &[]]);
    assert!(!unread(&scan("a.cab", &plain)).contains("(folder"));
    let more = "!/(folder 1): has more in its blocks";
    let behind = |packed: &[u8]| [packed, CERTIFICATE].concat();
    let block = cabinet(0, &[(&behind(b"hello"), 5)], "a.txt", [&[], &[]]);
    is_reported("a.cab", &block, more);
    let zip = behind(&[b"CK", &deflated(b"hello")[..]].concat());
    let zip = cabinet(1, &[(&zip, 5)], "a.txt", [&[], &[]]);
    is_reported("a.cab", &zip, more);
    // LZX with a block that isn't packed: no calls, which kind and size it has, three
    // distances, and a byte that fills it up.
    let bits = [0x00, 0x30, 0x50, 0x00];
    let lzx = [&bits[..], &[1, 0, 0, 0].repeat(3), b"hello\0"].concat();
    let known = cabinet(0xf03, &[(&lzx, 5)], "a.txt", [&[], &[]]);
    let answer = unread(&scan("a.cab", &known));
    assert!(
        !answer.contains("(folder") && !answer.contains("damaged"),
        "{answer}"
    );
    let lzx = cabinet(0xf03, &[(&behind(&lzx), 5)], "a.txt", [&[], &[]]);
    is_reported("a.cab", &lzx, more);
    // What is kept with folders and blocks for whoever made it.
    let line = "-----";
    let key = format!("MC4CAQAwBQYDK2VwBCIEIA{}", "A".repeat(42));
    let key = format!("{line}BEGIN PRIVATE KEY{line}\n{key}\n{line}END PRIVATE KEY{line}\n");
    for kept in [[key.as_bytes(), &[]], [&[], key.as_bytes()]] {
        let bytes = cabinet(0, &[(b"hello", 5)], "a.txt", kept);
        let answer = scan("a.cab", &bytes)["findings"].to_string();
        assert!(answer.contains("Ed25519 private key"), "{answer}");
    }
    let quantum = cabinet(2, &[(CERTIFICATE, 5)], "", [&[], &[]]);
    is_reported("a.cab", &quantum, "!/(folder 1): is compressed in a way");
}

/// More than a MiB that isn't packed, then a file that is there only as matches with
/// what stands near its start. Such a distance needs more bits than one word has.
#[test]
fn a_cabinet_can_go_far_back() {
    const BLOCK: usize = 32 << 10;
    // Number and how many bits it has, from the highest bit on.
    let packed = |bits: &[(usize, usize)]| {
        let each = |(number, count): &(usize, usize)| {
            let number = *number;
            (0..*count).rev().map(move |bit| number >> bit & 1)
        };
        let mut bits: Vec<_> = bits.iter().flat_map(each).collect();
        bits.resize(bits.len().next_multiple_of(16), 0);
        let words = bits.chunks(16).map(|word| {
            let word = word.iter().fold(0, |word, bit| word << 1 | *bit as u16);
            word.to_le_bytes()
        });
        words.collect::<Vec<_>>().concat()
    };
    let mut file = CERTIFICATE.to_vec();
    file.resize(file.len().next_multiple_of(8), b'\n');
    let mut before = vec![0; 40 * BLOCK];
    before[4096..4096 + file.len()].copy_from_slice(&file);
    // No calls, which kind and size this has, and three distances.
    let start = packed(&[(0, 1), (3, 3), (before.len(), 24)]);
    let start = [&start[..], &[1, 0, 0, 0].repeat(3), &before[..BLOCK]].concat();

    // A tree for the lengths of the codes: 0, 16 (one more than before) and the
    // two for many zeros, with two bits each.
    let tree = (0..20).map(|code| (2 * usize::from([0, 16, 17, 18].contains(&code)), 4));
    let tree: Vec<_> = tree.collect();
    let (one, zeros) = ([(1, 2)], |count: usize| {
        let mut bits = [(3, 2), (31, 5)].repeat(count / 51);
        bits.extend(vec![(0, 2); count % 51]);
        bits
    });
    // Eight bytes from the distance before, and from the 43rd kind of distances.
    let (again, far) = (6, 8 * 43 + 6);
    let mut trees = [&tree[..], &zeros(256)].concat();
    trees.extend(
        [
            &tree[..],
            &zeros(again),
            &one,
            &zeros(far - again - 1),
            &one,
        ]
        .concat(),
    );
    trees.extend(zeros(8 * 50 - far - 1));
    trees.extend([&tree[..], &zeros(249)].concat());

    // Some zeros first, so that the distance starts at each bit of a word once.
    for zeros in 0..16 {
        let size = 8 * zeros + file.len();
        let distance = before.len() + 8 * zeros - 4096 + 2 - (9 << 17);
        let mut bits = [&[(1, 3), (size, 24)], &trees[..], &vec![(0, 1); zeros]].concat();
        bits.extend([(1, 1), (distance, 17)]);
        bits.extend(vec![(0, 1); file.len() / 8 - 1]);
        let end = packed(&bits);
        let mut blocks = vec![(&start[..], BLOCK)];
        blocks.extend(before[BLOCK..].chunks(BLOCK).map(|block| (block, BLOCK)));
        blocks.push((&end, size));
        let mut cabinet = cabinet(0x1503, &blocks, "far.pem", [&[], &[]]);
        let from = before.len() + 8 * zeros;
        let place = [file.len() as u32, from as u32].map(u32::to_le_bytes);
        cabinet[48..56].copy_from_slice(place.as_flattened());
        is_shown("a.cab", &cabinet, "a.cab!/far.pem");
    }
}

#[test]
fn a_compound_file_cannot_hide_a_file() {
    // The size of a stream in its folder, and all of its sectors.
    let named = |bytes: &[u8], name: &str| {
        let name: Vec<u8> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        bytes.windows(name.len()).position(|w| w == name).unwrap()
    };
    let content = [&[b' '; 512][..], CERTIFICATE].concat();
    let mut long = ole(&[("one", &content)]);
    let size = named(&long, "one") + 120;
    long[size..size + 4].copy_from_slice(&5_u32.to_le_bytes());
    is_shown("a.doc", &long, "!/(unused)");
    // Tables that nothing says how to read.
    let table = ole(&[("\u{4840}Keys", CERTIFICATE)]);
    is_shown("a.doc", &table, "!/(tables)/Keys");
    let known = [("Name", TEXT, 1), ("Data", TEXT, 1)];
    let mut unknown = msi(&[b"a"], &[("Icon", 700, &known)]);
    let at = unknown.windows(4).position(|w| w == [1, 0, 1, 0]).unwrap();
    unknown[at..at + CERTIFICATE.len()].copy_from_slice(CERTIFICATE);
    let size = named(&unknown, "\u{4840}Icon") + 120;
    unknown[size] += 1;
    is_shown("a.msi", &unknown, "!/(tables)/Icon");
}

/// The texts of an installer are behind each other, and one can be longer than 64 KiB.
#[test]
fn a_long_text_does_not_move_the_others() {
    let script = [
        ("Action", TEXT, 2),
        ("Type", NUMBER, 0x8000 + 38),
        ("Target", TEXT, 3),
    ];
    let long = vec![b'a'; 100_000];
    let bytes = msi(
        &[&long, b"Run", b"openssl rand 16"],
        &[("CustomAction", 1, &script)],
    );
    let answer = scan("a.msi", &bytes).to_string();
    assert!(answer.contains("(scripts)/Run.vbs"), "{answer}");
}

#[test]
fn a_script_cannot_hide_a_file() {
    // Behind the one stream that has all of it, and behind the one of a file.
    let script = script(&[], b"\0a\0");
    let size = script.len() as u32;
    let one = [
        &size.to_le_bytes(),
        &script[..],
        &5_u32.to_le_bytes(),
        b"hello",
    ]
    .concat();
    let solid = [deflated(&one), CERTIFICATE.to_vec()].concat();
    let place = "!/(behind the end of the files)";
    is_shown("a.exe", &installer(size, &solid), place);
    let packed = |bytes: &[u8]| {
        let size = bytes.len() as u32 | 1 << 31;
        [&size.to_le_bytes(), bytes].concat()
    };
    let file = [deflated(b"hello"), CERTIFICATE.to_vec()].concat();
    let alone = [packed(&deflated(&script)), packed(&file)].concat();
    let place = "!/(behind the end of the file at 0)";
    is_shown("a.exe", &installer(size, &alone), place);
    // A text that is longer than a name can be, and what is in none of its parts.
    let text = [&[0], &[b'a'; 1100][..], b"\n", CERTIFICATE, &[0]].concat();
    is_shown("a.exe", &nsis(&[], &text), "!/(script).txt");
    let mut gap = nsis(&[[0; 7]; 100], b"\0a\0");
    gap[200..200 + CERTIFICATE.len()].copy_from_slice(CERTIFICATE);
    is_shown("a.exe", &gap, "!/(script)");
    // It asks for a dictionary of 4 GiB.
    let large = [&[93, 0xff, 0xff, 0xff, 0xff][..], &[0; 99]].concat();
    is_reported("a.exe", &installer(size, &large), "takes more memory");
    // All of it is no longer than its header, with or without a sum at the end.
    for (all, settings) in [(27, 4), (28, 0), (31, 12)] {
        let mut short = nsis(&[], b"\0");
        short[0] = settings;
        short[24..28].copy_from_slice(&u32::to_le_bytes(all));
        is_reported("a.exe", &short, "damaged");
    }
}

/// The header of a program can say anything of what is attached to it.
fn base64(text: &str) -> Vec<u8> {
    const LETTERS: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut bytes = Vec::new();
    let (mut bits, mut count) = (0_u32, 0);
    for value in text.chars().map_while(|letter| LETTERS.find(letter)) {
        (bits, count) = (bits << 6 | value as u32, count + 6);
        if count >= 8 {
            count -= 8;
            bytes.push((bits >> count) as u8);
        }
    }
    bytes
}

/// A part of a signature.
fn part(kind: u8, content: &[u8]) -> Vec<u8> {
    let size = (content.len() as u32).to_be_bytes();
    let size = match content.len() {
        0..0x80 => &size[3..],
        0x80..0x100 => &[&[0x81][..], &size[3..]].concat(),
        _ => &[&[0x82][..], &size[2..]].concat(),
    };
    [&[kind], size, content].concat()
}

fn signed(inner: &[u8]) -> Vec<u8> {
    let kind = b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02";
    part(0x30, &[&kind[..], &part(0xa0, inner)].concat())
}

/// The certificate without the text around it.
fn whose() -> Vec<u8> {
    let text = std::str::from_utf8(CERTIFICATE).unwrap();
    let lines: String = text.lines().filter(|line| !line.contains('-')).collect();
    base64(&lines)
}

/// A PKCS #7 message with separate file and signer digests. The signature
/// bytes serve only to exercise the format; the scanner does not verify them.
fn authenticode(length: usize) -> Vec<u8> {
    let sequence = |parts: &[&[u8]]| part(0x30, &parts.concat());
    let algorithm = |last| sequence(&[&part(6, &[0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, last])]);
    let data = sequence(&[&part(6, b"\x2b\x06\x01\x04\x01\x82\x37\x02\x01\x0f")]);
    let digest = sequence(&[&algorithm(3), &part(4, &vec![7; length])]);
    let content = sequence(&[
        &part(6, b"\x2b\x06\x01\x04\x01\x82\x37\x02\x01\x04"),
        &part(0xa0, &sequence(&[&data, &digest])),
    ]);
    let rsa = sequence(&[&part(6, b"\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01")]);
    let version = part(2, &[1]);
    let signer = sequence(&[
        &version,
        &sequence(&[&part(0x30, &[]), &version]),
        &algorithm(2),
        &rsa,
        &part(4, &[7; 256]),
    ]);
    signed(&sequence(&[
        &version,
        &part(0x31, &algorithm(2)),
        &content,
        &part(0xa0, &whose()),
        &part(0x31, &signer),
    ]))
}

#[test]
fn windows_signatures_list_certificates_and_algorithms() {
    let sign = |mut bytes: Vec<u8>, signature: &[u8]| {
        let start = u32::from_le_bytes(*bytes[60..].first_chunk().unwrap()) as usize;
        let at = start + 24 + if bytes[start + 25] == 2 { 144 } else { 128 };
        let length = signature.len() + 8;
        let directory =
            [bytes.len() as u32, length.next_multiple_of(8) as u32].map(u32::to_le_bytes);
        bytes[at..at + 8].copy_from_slice(directory.as_flattened());
        bytes.extend((length as u32).to_le_bytes());
        bytes.extend([0, 2, 2, 0]);
        bytes.extend(signature);
        bytes.resize(bytes.len() + length.next_multiple_of(8) - length, 0);
        bytes
    };
    // A self-extracting program can carry both an archive and a signature.
    // Only a separate, unexplained trailer should cause an attachment report.
    let archive = one(
        &[3, 4, 1, 8],
        &deflated(CERTIFICATE),
        CERTIFICATE.len() as u64,
    );
    let mut installer = [program(), archive].concat();
    installer.resize(installer.len().next_multiple_of(8), 0);
    let mut installer = sign(installer, &authenticode(64));
    let answer = scan("a.exe", &installer);
    let findings = answer["findings"].to_string();
    assert!(findings.contains("Authenticode file digest"), "{answer}");
    assert!(
        findings.contains("a.exe!/(file without a name)"),
        "{answer}"
    );
    let reason = "unknown attachment behind the program";
    assert!(!unread(&answer).contains(reason), "{answer}");
    installer.extend(b"trailing data");
    is_reported("a.exe", &installer, reason);

    let exe = |signature: &[u8]| sign(program(), signature);
    let msi = |signature: &[u8]| ole(&[("\u{5}DigitalSignature", signature)]);
    for (name, make) in [
        ("a.exe", &exe as &dyn Fn(&[u8]) -> Vec<u8>),
        ("a.msi", &msi),
    ] {
        let times = scan(name, &make(&made::signed_data::times()));
        for label in [
            "PKCS #7 countersigner",
            "RFC 3161 timestamp signer",
            "RFC 3161 message imprint",
        ] {
            assert!(
                times["findings"].to_string().contains(label),
                "{name}: {times}"
            );
        }
        let malformed = made::signed_data::signed(
            &made::signed_data::attribute(b"\x2b\x06\x01\x04\x01\x82\x37\x02\x04\x01", &[0x30, 0]),
            false,
        );
        is_reported(
            name,
            &make(&malformed),
            "nested signature that could not be read",
        );
        let answer = scan(name, &make(&authenticode(64)));
        let findings = answer["findings"].to_string();
        for expected in [
            "rsa.example",
            "SHA-512",
            "SHA-384",
            "RSASSA-PKCS1",
            "Authenticode file digest",
            "PKCS #7 signer",
        ] {
            assert!(findings.contains(expected), "{expected}: {answer}");
        }
        is_reported(
            name,
            &make(&authenticode(63)),
            "Authenticode digest that could not be read",
        );
    }
}

#[test]
fn a_signature_of_an_installer_cannot_hide_anything() {
    let msi = |signature: &[u8]| ole(&[("\u{5}DigitalSignature", signature)]);
    let place = "a.msi!/(signature)/DigitalSignature";
    let right = signed(&part(0x30, &part(2, &[1])));
    assert!(!unread(&scan("a.msi", &msi(&right))).contains("should be"));
    let packed = part(4, &made::gzip(CERTIFICATE));
    is_shown("a.msi", &msi(&signed(&packed)), &format!("{place}/value"));
    let packed = [whose(), part(4, &deflated(CERTIFICATE))].concat();
    is_reported("a.msi", &msi(&signed(&packed)), &format!("{place}/value"));
    let more = [&right[..], b"something"].concat();
    is_reported("a.msi", &msi(&more), &format!("{place}: is not where"));
}

#[test]
fn a_program_cannot_hide_what_is_attached() {
    let program = program();
    let start = u32::from_le_bytes(*program[60..].first_chunk().unwrap()) as usize;
    let optional = usize::from(program[start + 20]) | usize::from(program[start + 21]) << 8;
    let table = start + 24 + optional;
    let is_wide = program[start + 25] == 2;
    let signature = start + 24 + if is_wide { 144 } else { 128 };
    let archive = [&b"CK"[..], &deflated(CERTIFICATE)].concat();
    let archive = cabinet(1, &[(&archive, CERTIFICATE.len())], "", [&[], &[]]);
    let with = |at: usize, to: &[u8], more: &[u8]| {
        [&changed(program.clone(), at, to)[..], more, &archive].concat()
    };
    let shown = "a.exe!/(unused at 0)";
    is_shown("a.exe", &with(0, b"MZ", &[]), shown);
    let place = |at: usize, size: usize| [at as u32, size as u32].map(u32::to_le_bytes);
    // The signature is said to be in the header, to be nothing, or to have all of it.
    let low = place(64, 8);
    let wrong = "!/(signature): is not where or what one should be";
    is_shown("a.exe", &with(signature, low.as_flattened(), &[]), shown);
    is_reported("a.exe", &with(signature, low.as_flattened(), &[]), wrong);
    for size in [8, 8 + archive.len()] {
        let about = [&(size as u32).to_le_bytes()[..], &[0, 2, 2, 0]].concat();
        let bytes = with(signature, place(program.len(), size).as_flattened(), &about);
        is_shown("a.exe", &bytes, shown);
        is_reported("a.exe", &bytes, wrong);
    }
    // One that is as it should be, and others that only seem so. PKCS #7 begins with what
    // it is, and has parts of parts down to the last.
    let signed_by = |content: &[u8]| {
        let mut table = (content.len() as u32 + 8).to_le_bytes().to_vec();
        table.extend([0, 2, 2, 0]);
        table.extend(content);
        table.resize(table.len().next_multiple_of(8), 0);
        let place = place(program.len(), table.len());
        with(signature, place.as_flattened(), &table)
    };
    let bytes = signed_by(&signed(&part(0x30, &[2, 1, 1])));
    is_shown("a.exe", &bytes, shown);
    assert!(!unread(&scan("a.exe", &bytes)).contains(wrong));
    // Whose it is.
    let text = std::str::from_utf8(CERTIFICATE).unwrap();
    let whose = whose();
    let bytes = signed(&whose);
    is_shown("a.exe", &signed_by(&bytes), "a.exe!/(signature)");
    let mut xz = lzma_rust2::XzWriter::new(Vec::new(), Default::default()).unwrap();
    xz.write_all(CERTIFICATE).unwrap();
    for packed in [made::gzip(CERTIFICATE), xz.finish().unwrap()] {
        for bytes in [part(0x30, &packed), signed(&packed)] {
            is_reported("a.exe", &signed_by(&bytes), wrong);
        }
        // In a value, which can be anything, and in one that is in another.
        let value = part(4, &[b"??", &packed[..]].concat());
        for value in [signed(&value), signed(&part(4, &value))] {
            is_shown("a.exe", &signed_by(&value), "a.exe!/(signature)/value");
        }
    }
    // What has no mark: raw deflate, LZMA behind a zero, both in front of something that
    // has one, and a text in letters of two bytes.
    let mut lzma = lzma_rust2::LzmaWriter::new_use_header(
        vec![0],
        &lzma_rust2::LzmaOptions::with_preset(1),
        None,
    )
    .unwrap();
    lzma.write_all(CERTIFICATE).unwrap();
    let lzma = lzma.finish().unwrap();
    let wide: Vec<u8> = text.encode_utf16().flat_map(u16::to_be_bytes).collect();
    let before = [&lzma[..], &[7; 1100], &made::gzip(b"hello")].concat();
    let value = "a.exe!/(signature)/value";
    for hidden in [&deflated(CERTIFICATE), &lzma, &wide, &before] {
        // Where nothing is known, or in the place of a signature.
        for bytes in [
            signed(&[&whose[..], &part(4, hidden)].concat()),
            signed(&[&whose[..], &part(0x31, &part(0x30, &part(4, hidden)))].concat()),
        ] {
            let answer = scan("a.exe", &signed_by(&bytes));
            assert!(unread(&answer).contains(value), "{answer}");
        }
    }
    // As long as a sum where there is none, and what only seems to be a key or a signature.
    let sum = [7; 64];
    let list = |parts: &[&[u8]]| part(0x30, &parts.concat());
    let rsa = b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01";
    let how = &list(&[rsa]);
    let name = b"\x06\x03\x2a\x03\x04";
    let inside = |sum: &[u8]| list(&[&part(4, sum)]);
    let bits = |bytes: &[u8]| part(3, &[&[0], bytes].concat());
    let long = [7; 190];
    // Version, certificates and signers.
    let data = |whose: &[u8], who: &[u8]| {
        signed(&list(&[&[2, 1, 1], &part(0xa0, whose), &part(0x31, who)]))
    };
    let of = |key: &[u8], more: &[u8], signature: &[u8]| {
        let empty = [0x30, 0];
        let about = [
            &[2, 1, 1][..],
            &empty,
            &empty,
            &empty,
            &empty,
            &list(&[how, &bits(key)]),
            more,
        ];
        list(&[&list(&about), how, &bits(signature)])
    };
    let by = |signature: &[u8], more: &[u8]| {
        list(&[&[2, 1, 1, 0x30, 0, 0x30, 0], how, &part(4, signature), more])
    };
    let key = list(&[&part(2, &[7; 256]), &[2, 3, 1, 0, 1]]);
    let about = |sum: &[u8]| part(0xa1, &list(&[name, &part(0x31, &part(4, sum))]));
    let extension = |sum: &[u8]| part(0xa3, &list(&[&list(&[name, &part(4, sum)])]));
    let number = |name: &[u8]| {
        part(
            0xa3,
            &list(&[&list(&[&part(6, name), &part(4, &part(4, &sum))])]),
        )
    };
    let right = [7; 256];
    let numbers = |count| {
        let one = list(&[&part(6, b"\x55\x1d\x0e"), &part(4, &part(4, &sum))]);
        part(0xa3, &list(&[&one.repeat(count)]))
    };
    let message = b"\x2a\x86\x48\x86\xf7\x0d\x01\x09\x04";
    let message = list(&[&part(6, message), &part(0x31, &part(4, &sum))]);
    let signed_of = |count| {
        let about = part(0xa0, &message.repeat(count));
        list(&[&[2, 1, 1, 0x30, 0, 0x30, 0], &about, how, &part(4, &right)])
    };
    for (bytes, is_known) in [
        (data(&of(&key, &[], &right), &by(&right, &[])), true),
        (data(&of(&key, &number(b"\x55\x1d\x0e"), &right), &[]), true),
        (
            data(&of(&key, &number(b"\x55\x1d\x0f"), &right), &[]),
            false,
        ),
        (data(&of(&key, &extension(&sum), &right), &[]), false),
        (data(&of(&inside(&long), &[], &right), &[]), false),
        (data(&of(&key, &[], &inside(&long)), &[]), false),
        (data(&[], &by(&right, &about(&sum))), false),
        (data(&[], &by(&right, &about(&[7; 20]))), true),
        (data(&[], &by(&inside(&long), &[])), false),
        (data(&[], &by(&[7; 224], &[])), false),
        // Each of these once, and nothing about the signature that isn't signed.
        (data(&of(&key, &numbers(1), &right), &[]), true),
        (data(&of(&key, &numbers(2), &right), &[]), false),
        (data(&[], &signed_of(1)), true),
        (data(&[], &signed_of(2)), false),
        (data(&[], &by(&right, &part(0xa1, &message))), false),
        (
            data(&[], &[by(&right, &[]), by(&right, &[])].concat()),
            false,
        ),
    ] {
        let answer = scan("a.exe", &signed_by(&bytes));
        let count = unread(&answer).contains("(signature)/value")
            || unread(&answer).contains("2 times, such as in a.exe!/(signature)");
        assert_eq!(count, !is_known, "{answer}");
    }
    // Behind the end of one, in what fills it up to eight bytes.
    let mut one = (1..9).map(|size| signed(&part(0x30, &part(2, &[1; 9][..size]))));
    let one = one.find(|one| one.len() % 8 == 1).unwrap();
    for (filled, is_wrong) in [([0; 7], false), (*b"\x1f\x8b\x08\0\0\0\0", true)] {
        let size = (one.len() as u32 + 8).to_le_bytes();
        let entry = [&size[..], &[0, 2, 2, 0], &one, &filled].concat();
        let place = place(program.len(), entry.len());
        let bytes = with(signature, place.as_flattened(), &entry);
        let answer = scan("a.exe", &bytes);
        assert_eq!(unread(&answer).contains(wrong), is_wrong, "{answer}");
    }
    // The first section has the rest of the file, or there are none.
    let all = (program.len() + archive.len()) as u32;
    is_shown("a.exe", &with(table + 16, &all.to_le_bytes(), &[]), shown);
    is_shown("a.exe", &with(start + 6, &[0, 0], &[]), shown);
    // Something else that is packed, and something that can't be read.
    let gzip = [&program[..], &[0; 99], &made::gzip(CERTIFICATE)].concat();
    is_shown("a.exe", &gzip, "a.exe!/(behind the end)");
    let other = [&program[..], b"\x01\x02\x03 something else"].concat();
    is_reported("a.exe", &other, "a.exe!/(behind the end)");
}

#[test]
fn unknown_bytes_behind_a_program_are_reported() {
    let mut pe = vec![0; 512];
    pe[..2].copy_from_slice(b"MZ");
    pe[60] = 64;
    pe[64..72].copy_from_slice(b"PE\0\0\x64\x86\x01\0");
    pe[84] = 240;
    pe[86] = 2;
    pe[88..90].copy_from_slice(&0x20b_u16.to_le_bytes());
    pe[148..152].copy_from_slice(&512_u32.to_le_bytes());
    pe[328..333].copy_from_slice(b".data");
    let mac = [0xfeed_facf_u32, 0x0100_000c, 0, 2, 0, 0, 0, 0].map(u32::to_le_bytes);
    let elf = made::elf(&[0x1000], b"contents");
    let reason = "unknown attachment behind the program";
    for (name, mut program) in [
        ("a.exe", pe),
        ("linux", elf),
        ("mac", mac.as_flattened().to_vec()),
    ] {
        program.extend([0; 16]);
        assert!(!unread(&scan(name, &program)).contains(reason));
        let gzip = [&program[..], &made::gzip(CERTIFICATE)].concat();
        is_shown(name, &gzip, "(behind the end)");
        assert!(!unread(&scan(name, &gzip)).contains(reason));
        program.extend(b"EVP_aes_128_ecb");
        is_reported(name, &program, reason);
    }
}

#[test]
fn installation_settings_end_before_the_archive() {
    let mut bytes = built("planted-7z.exe");
    let at = bytes
        .windows(6)
        .position(|w| w == b"7z\xbc\xaf\x27\x1c")
        .unwrap();
    bytes.splice(at..at, b"something else".iter().copied());
    is_reported("a.exe", &bytes, "unknown attachment behind the program");
}
