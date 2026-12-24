//! Installers for Windows: each in all of its forms, and ones that are broken or made
//! to fool or exhaust what reads them.

#[allow(dead_code)]
mod made;
#[allow(dead_code)]
mod packs;

use packs::{built, image, is_cheap, is_found, is_reported, scan, survives, unread};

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

/// An installer of NSIS that isn't packed, with these steps and texts.
fn nsis(steps: &[[u32; 7]], texts: &[u8]) -> Vec<u8> {
    let start = 4 + 8 * 8;
    let end = start + 28 * steps.len() as u32;
    let blocks = [(300, 0), (300, 0), (start, steps.len() as u32), (end, 0)];
    let mut script = vec![0; 4];
    for (at, count) in blocks {
        script.extend([at.to_le_bytes(), count.to_le_bytes()].concat());
    }
    script.resize(start as usize, 0);
    script.extend(steps.iter().flatten().flat_map(|value| value.to_le_bytes()));
    script.extend(texts);
    let size = script.len() as u32;
    let mut all = [0; 4].to_vec();
    all.extend(b"\xef\xbe\xad\xdeNullsoftInst");
    all.extend([size.to_le_bytes(), (size + 36).to_le_bytes()].concat());
    all.extend(size.to_le_bytes());
    all.extend(script);
    all.extend([0; 4]);
    all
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
            let row = [name, index as u16 | 0x8000, number(column), kind | 0x8000];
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
            pool.extend([0, 0, (text.len() >> 16) as u8, 0]);
        }
        pool.extend((text.len() as u16).to_le_bytes());
        pool.extend([1, 0]);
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

/// What no list in it names is shown all the same.
#[test]
fn an_installer_cannot_hide_a_file() {
    let certificate = include_bytes!("corpus/cert.pem");
    let is_shown = |name: &str, bytes: &[u8], place: &str| {
        let answer = scan(name, bytes);
        let found = answer["findings"].to_string();
        assert!(found.contains("rsa.example"), "{name}: {answer}");
        assert!(found.contains(place), "{name}: {answer}");
    };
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
