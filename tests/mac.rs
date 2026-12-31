//! Installers and disk images of macOS: each in all of its forms, and ones that are
//! broken or made to fool or exhaust what reads them.

#[allow(dead_code)]
mod made;
#[allow(dead_code)]
mod packs;

use packs::{
    built, has_certificate, image, is_cheap, is_found, is_reported, scan, survives, unread,
};
use std::io::{Read, Write};

/// Each has the same three files.
const FORMS: [&str; 10] = [
    "planted.pkg",
    "planted.dmg",
    "planted-apfs.dmg",
    "pbzx.pkg",
    "bzip2.dmg",
    "xz.dmg",
    "adc.dmg",
    "plain.dmg",
    "apfs.img",
    "scattered.img",
];

fn form(name: &str) -> Vec<u8> {
    match name.starts_with("planted") {
        true => built(name),
        false => image(name),
    }
}

#[test]
fn every_form_of_an_image_is_read() {
    let findings =
        |answer: &serde_json::Value| answer["findings"]["cryptography"].as_array().unwrap().len();
    let expected = findings(&scan("a", &built("planted.snap")));
    assert!(expected > 30);
    for name in FORMS {
        let answer = scan(name, &form(name));
        assert_eq!(findings(&answer), expected, "{name}: {answer}");
        packs::knows_what_is_inside(&answer);
        assert!(
            !unread(&answer).contains("not in the artifact"),
            "{name}: {answer}"
        );
        let text = answer["findings"].to_string();
        for file in ["app.jar", "Planted.dll", "cert.pem"] {
            assert!(text.contains(file), "{name} {file}");
        }
        assert!(!unread(&answer).contains("damaged"), "{name}: {answer}");
        if name.ends_with(".pkg") {
            assert!(text.contains("(signature)/certificate 1.cer"), "{name}");
            assert!(text.contains("/postinstall"), "{name}: {answer}");
        }
    }
    // The other name of a file, which is kept once.
    let answer = scan("a", &image("bzip2.dmg")).to_string();
    assert!(answer.contains("(partition 1)!/again"), "{answer}");
}

#[test]
fn links_are_followed_in_every_file_system() {
    for name in ["links.pkg", "links.hfs", "links.apfs"] {
        let reason = format!("{name}: has a link to something that is not in the artifact");
        is_reported(name, &image(name), &reason);
    }
    // The one that an app is dropped on leads out of nearly every disk image.
    let answer = scan("apps.hfs", &image("apps.hfs"));
    assert!(!unread(&answer).contains("not in the artifact"), "{answer}");
}

/// In an archive, an image can't be told by its end before all of it is there.
#[test]
fn an_image_in_an_archive_is_read() {
    for name in FORMS {
        let jar = made::zip(&[("inner", &form(name)[..])]);
        let answer = scan("a.zip", &jar)["findings"].to_string();
        assert!(answer.contains("Planted.dll"), "{name}: {answer}");
    }
    // Two files that are compressed in a row begin like an image, and are none.
    let packed: Vec<u8> = [&made::md5()[..10], &made::md5()[10..]]
        .iter()
        .flat_map(|part| bzip2(part))
        .collect();
    is_found("a.bz2", &packed);
}

fn bzip2(bytes: &[u8]) -> Vec<u8> {
    let mut packed = Vec::new();
    let level = bzip2::Compression::best();
    let mut encoder = bzip2::read::BzEncoder::new(bytes, level);
    encoder.read_to_end(&mut packed).unwrap();
    packed
}

#[test]
fn an_image_cannot_hide_a_file() {
    for name in ["hidden.hfs", "hidden.apfs"] {
        let bytes = image(name);
        for place in [
            "!/(attribute user.cert)",
            "!/lib (attribute user.cert)",
            "!/lib/a.txt (attribute user.cert)",
            "!/lib/a.txt (attribute user.long)",
            "!/lib/long.txt/..namedfork/rsrc (unused 1)",
        ] {
            has_certificate(name, &bytes, place);
        }
        let reason = "(attribute com.apple.cs.CodeSignature): is a signature";
        is_reported(name, &bytes, reason);
        survives(name, &bytes, 150);
    }
    for place in [
        "!/a.txt (behind the end)",
        "!/a.txt (attribute user.cert)",
        "!/(list)/1",
        "!/(behind the end)",
    ] {
        has_certificate("hidden.pkg", &image("hidden.pkg"), place);
    }

    let certificate = include_bytes!("corpus/cert.pem");
    let size = certificate.len() as u64;
    let row = |how: u32, first: u64, at: u64, packed: u64| {
        let mut row = [how.to_be_bytes(), [0; 4]].concat();
        for value in [first, 1, at, packed] {
            row.extend(value.to_be_bytes());
        }
        row
    };
    // What no chunk leads to, and what is behind a chunk that is stored.
    let content = [&certificate[..], &[7; 512], certificate].concat();
    let image = dmg(&content, &row(1, 0, size, 512 + size));
    has_certificate("a.dmg", &image, "!/(unused 1)");
    has_certificate("a.dmg", &image, "!/(unused 2)");
    // Two that are for the same place, of which each program takes the one it likes.
    let both = [row(1, 0, 0, 512), row(1, 0, 512, 512)].concat();
    is_reported("a.dmg", &dmg(&[7; 1024], &both), "damaged");
    // Something behind the end of what is compressed in a chunk.
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(&[7; 512]).unwrap();
    let packed = [&encoder.finish().unwrap()[..], certificate].concat();
    let image = dmg(&packed, &row(0x8000_0005, 0, 0, packed.len() as u64));
    is_reported("a.dmg", &image, "could not be read");
}

/// Everything that a list has is either known or shown.
#[test]
fn a_list_cannot_hide_a_file() {
    let certificate = include_bytes!("corpus/cert.pem");
    let mut padded = certificate.to_vec();
    padded.resize(padded.len().next_multiple_of(120), b'\n');
    // Rows behind the one that says that there are no more.
    let rows = [&[0xff; 4][..], &[0; 36], &padded].concat();
    let place = "!/(resources)/blkx/ (behind the end)";
    has_certificate("a.dmg", &dmg(b"", &rows), place);
    let list = format!(
        "<plist><dict><key>other</key><data>{}</data></dict></plist>",
        base64(&padded)
    );
    has_certificate("a.dmg", &listed(b"", &list), "!/(list)/1");
    let mut image = dmg(b"", &[]);
    assert!(!unread(&scan("a.dmg", &image)).contains("(end)"));
    let end = image.len() - 512;
    // Its size, settings, places of what isn't there, parts, and of what it is.
    for at in [8, 13, 16, 32, 40, 48, 56, 488] {
        is_reported("a.dmg", &changed(image.clone(), end + at, &[7]), "!/(end)");
    }
    image[end + 240..end + 272].fill(7);
    is_reported("a.dmg", &image, "!/(end)");
    assert!(!unread(&scan("a.dmg", &image)).contains("(end)!/"));

    let text = std::str::from_utf8(certificate).unwrap();
    let remark = xar(&format!("<xar><!-- {text} --><toc></toc></xar>"));
    has_certificate("a.pkg", &remark, "!/(list)");
}

fn number(bytes: &[u8], at: usize) -> usize {
    u32::from_be_bytes(*bytes[at..].first_chunk().unwrap()) as usize
}

/// No part of these is free for anybody to write to, and none is skipped.
#[test]
fn what_a_file_system_has_besides_files_is_shown() {
    const HEAD: usize = 1024;
    const BLOCK: usize = 4096;
    let left = "may contain what is left of entries that were moved or deleted";
    let secret = &[7; 8];
    let find = |bytes: &[u8], what: &[u8]| {
        let found = bytes.windows(what.len()).position(|window| window == what);
        found.unwrap()
    };

    let hfs = image("links.hfs");
    let before = unread(&scan("a.hfs", &hfs));
    let start = |fork: usize| number(&hfs, HEAD + fork + 16) * BLOCK;
    let (catalog, attributes) = (start(272), start(352));
    let leaf = catalog + BLOCK;
    let count = usize::from(u16::from_be_bytes([hfs[leaf + 10], hfs[leaf + 11]]));
    // The first entry is a folder, whose key comes first.
    let folder = leaf + 14 + 2 + usize::from(hfs[leaf + 15]);
    assert_eq!(hfs[folder..folder + 2], [0, 1]);
    let end = hfs.len();
    for (at, place) in [
        (catalog + 60, "(catalog) (unused)"),
        (catalog + 120, "(catalog) (unused)"),
        (leaf + BLOCK - 2 * count - 2 - 8, "(catalog) (unused)"),
        (attributes + 120, "(attributes) (unused)"),
        (find(&hfs, b"Text.") + 100, " (behind the end)"),
        (folder + 80, "(records)/"),
        (HEAD + 600, "(head)"),
        (end - 300, "(end)"),
        (end - 900, "(end)/head"),
    ] {
        assert!(!before.contains(place), "{place}: {before}");
        is_reported("a.hfs", &changed(hfs.clone(), at, secret), place);
    }
    let gap = changed(hfs.clone(), leaf + BLOCK - 2 * count - 2 - 8, secret);
    is_reported("a.hfs", &gap, left);
    let mixed = changed(gap, catalog + 60, secret);
    assert!(!unread(&scan("a.hfs", &mixed)).contains(left));
    is_reported("(catalog) (unused)", secret, "its format is not known");
    // One that says of itself that it has more than fits in it.
    let broken = changed(hfs.clone(), catalog + 10, &[7, 7]);
    is_reported("a.hfs", &broken, "(catalog) (unused)");
    assert!(!unread(&scan("a.hfs", &broken)).contains("damaged"));

    // The same in the head and in its copy.
    let both = |at: usize, to: &[u8]| {
        let first = changed(hfs.clone(), HEAD + at, to);
        changed(first, end - HEAD + at, to)
    };
    // Pieces of a file behind the last one.
    is_reported("a.hfs", &both(472, secret), "(records)/1");
    // Which blocks are used, according to what isn't about that at all.
    let mut fork = [&[0; 6][..], &[0x10, 0, 0, 0, 0, 0, 0, 0, 0, 1]].concat();
    fork.extend((leaf as u32 / BLOCK as u32).to_be_bytes());
    fork.extend([0, 0, 0, 1]);
    is_reported("a.hfs", &both(112, &fork), "(map)");

    let apfs = image("links.apfs");
    let before = unread(&scan("a.apfs", &apfs));
    let volume = find(&apfs, b"APSB") - 32;
    // One that has only entries, each with a key and a value of its own size.
    let leaves = (0..apfs.len() / BLOCK).map(|block| BLOCK * block);
    let mut leaves = leaves.filter(|at| apfs[at + 24..at + 28] == [3, 0, 0, 0]);
    let leaf = leaves.next().unwrap();
    let short = |at: usize| usize::from(u16::from_le_bytes([apfs[at], apfs[at + 1]]));
    let (count, table) = (short(leaf + 36), leaf + 56);
    let values = (0..count).map(|row| short(table + 8 * row + 4)).max();
    let free = leaf + BLOCK - values.unwrap() - 16;
    let gap = summed(changed(apfs.clone(), free, secret), free);
    is_reported("a.apfs", &gap, left);
    let text = |kind: u8| [&910_u64.to_le_bytes()[..7], &[kind << 4]].concat();
    for (at, to, place) in [
        (free, &secret[..], "(records) (unused)"),
        (volume + 1056, secret, "(records)/1"),
        (volume + 1200, secret, "(records)/1"),
        (volume + 290, secret, "(records)/1"),
        (find(&apfs, b"Text.") + 100, secret, " (behind the end)"),
        // What fills up the name in a list of an entry.
        (
            find(&apfs, b"name\0\0\0\0") + 5,
            &secret[..3],
            "(records)/1",
        ),
        // An entry of a kind that nobody knows, without which that file has only zeros.
        (
            find(&apfs, &text(8)),
            &text(15),
            "4 times, such as in a.apfs!/text 0",
        ),
    ] {
        assert!(!before.contains(place), "{place}: {before}");
        let bytes = changed(apfs.clone(), at, to);
        let is_block = at / BLOCK != find(&apfs, b"Text.") / BLOCK;
        let bytes = if is_block { summed(bytes, at) } else { bytes };
        is_reported("a.apfs", &bytes, place);
    }
}

/// A chunk of a list has room for remarks, sums and places that nobody asks for.
#[test]
fn a_list_of_chunks_has_nothing_else() {
    let row = |how: u32, note: &[u8; 4], numbers: [u64; 4]| {
        let numbers = numbers.iter().flat_map(|number| number.to_be_bytes());
        [&how.to_be_bytes()[..], note]
            .concat()
            .into_iter()
            .chain(numbers)
            .collect::<Vec<u8>>()
    };
    let none = &[0; 4];
    let content = row(1, none, [0, 1, 0, 512]);
    let end = row(u32::MAX, none, [2, 0, 512, 0]);
    let usual = [
        content.clone(),
        row(0x7fff_fffe, b"+beg", [1, 0, 512, 0]),
        row(2, none, [1, 1, 512, 0]),
        end.clone(),
    ];
    let place = "(resources)/blkx";
    let answer = |about: &dyn Fn(&mut [u8]), rows: &[Vec<u8>]| {
        unread(&scan("a.dmg", &dmg_of(&[7; 512], &rows.concat(), about)))
    };
    let size = |list: &mut [u8]| list[23] = 2;
    assert!(!answer(&size, &usual).contains(place));
    let sum = |list: &mut [u8]| {
        size(list);
        list[64..76].copy_from_slice(&[0, 0, 0, 2, 0, 0, 0, 32, 1, 2, 3, 4]);
    };
    assert!(!answer(&sum, &usual).contains(place));
    for at in [40, 80, 199] {
        let hidden = |list: &mut [u8]| {
            sum(list);
            list[at] = 7;
        };
        assert!(answer(&hidden, &usual).contains(place), "{at}");
    }
    for hidden in [
        row(0x7fff_fffe, b"note", [1, 0, 512, 0]),
        row(0x7fff_fffe, none, [1, 7, 512, 0]),
        row(0x7fff_fffe, none, [1, 0, 7, 0]),
        row(0x7fff_fffe, none, [1, 0, 512, 7]),
        row(1, none, [1, 0, 0, 7]),
    ] {
        let rows = [
            content.clone(),
            hidden,
            row(2, none, [1, 1, 512, 0]),
            end.clone(),
        ];
        assert!(answer(&size, &rows).contains(place), "{rows:?}");
    }
    let zeros = [content.clone(), row(2, none, [1, 1, 7, 7]), end];
    assert!(answer(&size, &zeros).contains(place));
    // One that is about nothing.
    assert!(answer(&|list| list[90] = 7, &[]).contains(place));

    // One that ends before its rows.
    let short = base64(b"mish\0\0\0\x01\0");
    let list = format!(
        "<plist><dict><key>resource-fork</key><dict><key>blkx</key><array><dict>\
         <key>Data</key><data>{short}</data></dict></array></dict></dict></plist>"
    );
    let answer = unread(&scan("a.dmg", &listed(b"", &list)));
    assert!(answer.contains("damaged") && !answer.contains("broke this tool"));

    let setting = |kind: &str, size: usize, count: usize| {
        let data = base64(&vec![7; size]);
        let one = format!("<dict><key>Data</key><data>{data}</data></dict>");
        let list = format!(
            "<plist><dict><key>resource-fork</key><dict><key>{kind}</key><array>{}\
             </array></dict></dict></plist>",
            one.repeat(count)
        );
        unread(&scan("a.dmg", &listed(b"", &list)))
    };
    assert!(!setting("plst", 12, 1).contains("(resources)/plst"));
    assert!(setting("plst", 12, 2).contains("(resources)/plst"));
    assert!(setting("cSum", 48, 1).contains("(resources)/cSum"));
}

/// The digest of the list is known by what it is.
#[test]
fn a_digest_in_a_pkg_is_one() {
    let digest = |size: usize, count: usize| {
        let one =
            format!("<checksum style=\"sha1\"><offset>0</offset><size>{size}</size></checksum>");
        let mut all = xar(&format!("<xar><toc>{}</toc></xar>", one.repeat(count)));
        all.truncate(all.len() - b"content".len());
        all
    };
    let sum = |all: &[u8]| {
        use sha1::Digest;
        sha1::Sha1::digest(&all[28..]).to_vec()
    };
    let (one, two) = (digest(20, 1), digest(20, 2));
    let place = "(checksum)";
    let right = [&one[..], &sum(&one)].concat();
    assert!(!unread(&scan("a.pkg", &right)).contains(place));
    is_reported("a.pkg", &[&two[..], &sum(&two)].concat(), place);
    is_reported("a.pkg", &[&one[..], &[7; 20]].concat(), place);
    let long = digest(64, 1);
    is_reported("a.pkg", &[&long[..], &sum(&long), &[7; 44]].concat(), place);
}

/// Pieces of a file that isn't there.
#[test]
fn a_file_system_cannot_have_lost_pieces() {
    let mut hfs = image("scattered.img");
    // Keys of ten bytes: of which fork, and the number of the file.
    let keys = hfs.windows(8).enumerate();
    let keys = keys.filter(|(_, key)| key[..6] == [0, 10, 0, 0, 0, 0]);
    let keys: Vec<usize> = keys.map(|(at, _)| at).collect();
    assert!(!keys.is_empty());
    for at in keys {
        hfs[at + 4] = 9;
    }
    is_reported("lost.img", &hfs, "!/(lost)/");

    let mut apfs = image("apfs.img");
    // The number of the contents with what kind of an entry it is, and the first place.
    let keys = apfs.windows(16).enumerate();
    let keys = keys.filter(|(_, key)| key[3..] == [0, 0, 0, 0, 0x80, 0, 0, 0, 0, 0, 0, 0, 0]);
    let keys: Vec<usize> = keys.map(|(at, _)| at).collect();
    assert!(!keys.is_empty());
    for at in keys {
        apfs[at + 3] = 9;
    }
    // One of them is in this block.
    let certificate = include_bytes!("corpus/cert.pem");
    apfs[12 * 4096..][..certificate.len()].copy_from_slice(certificate);
    has_certificate("lost.img", &apfs, "!/(lost)/contents ");
}

/// Java opens a jar from its end, whatever is in front of it.
#[test]
fn a_jar_behind_an_image_is_read() {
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
fn damaged_images() {
    for name in ["planted.dmg", "planted-apfs.dmg", "xz.dmg", "adc.dmg"] {
        survives(name, &form(name), 150);
    }
}

#[test]
fn damaged_file_systems() {
    for name in ["planted.pkg", "pbzx.pkg", "apfs.img", "scattered.img"] {
        survives(name, &form(name), 150);
    }
}

fn changed(mut bytes: Vec<u8>, at: usize, to: &[u8]) -> Vec<u8> {
    bytes[at..at + to.len()].copy_from_slice(to);
    bytes
}

fn number_of(bytes: &[u8], at: usize) -> usize {
    let number = bytes[at..].first_chunk().unwrap();
    u64::from_le_bytes(*number) as usize
}

/// The same with the right sum in front of the block of APFS that this is in.
fn summed(bytes: Vec<u8>, at: usize) -> Vec<u8> {
    let start = at / 4096 * 4096;
    let (mut one, mut two) = (0_u64, 0_u64);
    for word in bytes[start + 8..start + 4096].as_chunks().0 {
        one = (one + u64::from(u32::from_le_bytes(*word))) % 0xffff_ffff;
        two = (two + one) % 0xffff_ffff;
    }
    let low = 0xffff_ffff - (one + two) % 0xffff_ffff;
    let high = 0xffff_ffff - (one + low) % 0xffff_ffff;
    changed(bytes, start, &(high << 32 | low).to_le_bytes())
}

#[test]
fn apfs_change_allowance_is_shared_but_excludes_file_dates() {
    let original = image("links.apfs");
    let key = [2_u64.to_le_bytes(), 912_u64.to_le_bytes()].concat();
    let inode = original.windows(key.len()).position(|w| w == key).unwrap();
    let disk = |newest: u64, date: u64| {
        let head = 2 * 4096;
        let bytes = changed(original.clone(), head + 16, &newest.to_le_bytes());
        let bytes = changed(bytes, head + 96, &(newest + 1).to_le_bytes());
        let mut bytes = summed(bytes, head);
        for n in 0..4 {
            let time = date + n as u64 * 1_000_000_000;
            bytes = changed(bytes, inode + 16 + n * 8, &time.to_le_bytes());
        }
        summed(bytes, inode)
    };
    // Two runs per container (newest, then eleven copies of 5).
    // A 60-bit newest and 4-bit count cost 128 bits per container.
    let first = disk(1 << 59, 1_700_000_000_000_000_000);
    let both = |newest| {
        let second = disk(newest, 1_750_000_000_000_000_000);
        made::zip(&[("one.apfs", &first), ("two.apfs", &second)])
    };
    let at_limit = unread(&scan("both.zip", &both((1 << 60) - 1)));
    assert!(!at_limit.contains("(changes)"), "{at_limit}");
    assert!(!at_limit.contains("(records)"), "{at_limit}");
    is_reported("both.zip", &both(1 << 60), "two.apfs!/(changes)");
}

/// What each node of a tree says of itself, and what an entry says again of others.
#[test]
fn a_tree_cannot_say_anything_else() {
    const BLOCK: usize = 4096;
    let secret = &[7; 8];
    let find = |bytes: &[u8], what: &[u8]| {
        let found = bytes.windows(what.len()).position(|window| window == what);
        found.unwrap()
    };

    // One with leaves and a node above them.
    let hfs = image("scattered.img");
    let before = unread(&scan("a.hfs", &hfs));
    let catalog = number(&hfs, 1024 + 272 + 16) * 512;
    let (place, records) = ("(catalog) (unused)", "(records)/1");
    let node = |kind: [u8; 2]| {
        let mut nodes = (catalog..hfs.len()).step_by(BLOCK);
        nodes.find(|at| hfs[at + 8..at + 10] == kind).unwrap()
    };
    let (leaf, above) = (node([0xff, 1]), node([0, 2]));
    let folder = leaf + 14 + 2 + usize::from(hfs[leaf + 15]);
    assert_eq!(hfs[folder..folder + 2], [0, 1]);
    let thread = find(&hfs[leaf..], &[0, 0, 0, 3, 0, 0, 0, 0]) + leaf + 2;
    for (at, to, place) in [
        // The node before, the height, and what is reserved.
        (leaf + 4, &secret[..4], place),
        (leaf + 9, &secret[..1], place),
        (leaf + 12, &secret[..2], place),
        (above + 4, &secret[..4], place),
        (above + 9, &secret[..1], place),
        (above + 12, &secret[..2], place),
        // How many entries, the last leaf, how many nodes, and how many are free.
        (catalog + 14 + 6, &secret[..4], place),
        (catalog + 14 + 14, &secret[..4], place),
        (catalog + 14 + 26, &secret[..4], place),
        (catalog + 14 + 30, &secret[..2], place),
        // How many levels, the longest key, what it is, its order, and of which form.
        (catalog + 14, &secret[..2], place),
        (catalog + 14 + 20, &secret[..2], place),
        (catalog + 14 + 36, &secret[..1], place),
        (catalog + 14 + 37, &secret[..1], place),
        (catalog + 14 + 38, &secret[..4], place),
        (thread + 2, &secret[..2], records),
        // How many entries the first folder has.
        (folder + 4, &secret[..2], records),
    ] {
        assert!(!before.contains(place), "{place}: {before}");
        is_reported("a.hfs", &changed(hfs.clone(), at, to), place);
    }
    // More pieces of a fork that is neither of the two, or of what isn't there.
    let more = number(&hfs, 1024 + 192 + 16) * 512 + BLOCK + 14;
    assert_eq!(hfs[more..more + 3], [0, 10, 0]);
    assert!(!before.contains("(lost)"));
    is_reported("a.hfs", &changed(hfs.clone(), more + 2, &[3]), "(lost)/");
    is_reported("a.hfs", &changed(hfs.clone(), more, &[7]), records);
    let bad = changed(hfs.clone(), more + 4, &[0, 0, 0, 5]);
    is_reported("a.hfs", &bad, "(lost)/5");
    // Those of the disk itself have no second fork, and the first is known before these.
    for (kind, number) in [
        (0, 3),
        (0xff, 3),
        (0xff, 4),
        (0xff, 6),
        (0xff, 7),
        (0xff, 8),
    ] {
        let bad = changed(hfs.clone(), more + 2, &[kind, 0, 0, 0, 0, number]);
        is_reported("a.hfs", &bad, &format!("(lost)/{number}"));
    }

    let apfs = image("links.apfs");
    let before = unread(&scan("a.apfs", &apfs));
    assert!(!before.contains(records), "{before}");
    let blocks = (0..apfs.len()).step_by(BLOCK);
    let node = |kind: u32, of: u32| {
        let is = [kind.to_le_bytes(), of.to_le_bytes()].concat();
        let found = blocks.clone().find(|at| apfs[at + 24..at + 32] == is);
        found.unwrap()
    };
    let key = |number: u64, kind: u64| (number | kind << 60).to_le_bytes();
    // The sum itself.
    let leaf = node(3, 14);
    is_reported("a.apfs", &changed(apfs.clone(), leaf, secret), records);
    let other = 77_u64.to_le_bytes();
    for start in [leaf, node(2, 14), node(0x4000_0002, 11), node(13, 0)] {
        // Its number, and when it was written.
        for (at, to) in [(8, &other[..]), (16, secret), (28, &secret[..4])] {
            let bytes = changed(apfs.clone(), start + at, to);
            is_reported("a.apfs", &summed(bytes, start), records);
        }
    }
    // A node below the root that has the mark of one, and then 40 bytes of its own.
    let mut lower = Vec::new();
    for (start, kind) in [(leaf, 2_u32), (node(0x4000_0003, 11), 0x4000_0002)] {
        let bytes = changed(apfs.clone(), start + 32, &[apfs[start + 32] | 1]);
        let bytes = summed(changed(bytes, start + 24, &kind.to_le_bytes()), start);
        is_reported("a.apfs", &bytes, "damaged");
        lower.push(start);
    }
    // The root without it, marks that nobody knows, and the wrong level.
    let root = node(2, 14);
    let bytes = changed(apfs.clone(), root + 32, &[apfs[root + 32] & !1]);
    is_reported("a.apfs", &summed(bytes, root), "damaged");
    for start in lower {
        for at in [33, 34] {
            let bytes = changed(apfs.clone(), start + at, &[0x80]);
            let found = unread(&scan("a.apfs", &summed(bytes, start)));
            assert!(
                found.contains(records) || found.contains("damaged"),
                "{found}"
            );
        }
    }
    // How many names a file has, how it is encrypted, and its size if it was packed.
    let file = find(
        &apfs,
        &[2_u64.to_le_bytes(), 912_u64.to_le_bytes()].concat(),
    );
    for at in [53, 56, 60, 84] {
        let bytes = changed(apfs.clone(), file + at, &secret[..2]);
        is_reported("a.apfs", &summed(bytes, file), records);
    }
    // An older change than the one that the map says.
    let bytes = changed(apfs.clone(), leaf + 16, &[4]);
    is_reported("a.apfs", &summed(bytes, leaf), records);
    // What the root says of the tree.
    for root in [node(2, 14), node(0x4000_0002, 11)] {
        for at in [2, 4, 8, 12, 16, 20, 24, 32] {
            let bytes = changed(apfs.clone(), root + BLOCK - 40 + at, &[0xee; 3]);
            is_reported("a.apfs", &summed(bytes, root), records);
        }
    }

    // The entries of a map: for each a number and a change, then what it is, its size and
    // its place.
    let map = node(0x4000_0003, 11);
    let second = map + BLOCK - 16;
    assert_eq!(apfs[second + 4..second + 8], 4096_u32.to_le_bytes());
    for at in [second, second + 4] {
        let bytes = changed(apfs.clone(), at, &secret[..2]);
        is_reported("a.apfs", &summed(bytes, map), records);
    }
    // Two that nothing asks for, whose block is empty. The one that is there is for the
    // volume, in a tree of one node. Short ones are also shown together.
    let blocks = (0..apfs.len()).step_by(BLOCK);
    let root = blocks.filter(|at| apfs[at + 24..at + 32] == [2, 0, 0, 0x40, 11, 0, 0, 0]);
    let root = root.max().unwrap();
    let end = BLOCK - 40;
    let mut bytes = apfs[root..root + BLOCK].to_vec();
    let volume = (bytes[60..76].to_vec(), bytes[end - 16..end].to_vec());
    bytes[36] = 3;
    bytes[42] = 12;
    bytes[56..].fill(0);
    let secret_key = |half: u8| [&[half; 7][..], &[1, 5, 0, 0, 0, 0, 0, 0, 0]].concat();
    let empty = [&volume.1[..8], &4_u64.to_le_bytes()].concat();
    let rows = [
        volume,
        (secret_key(7), empty.clone()),
        (secret_key(8), empty),
    ];
    for (row, (key, value)) in rows.iter().enumerate() {
        let (at, back) = (16 * row, 16 * row + 16);
        bytes[56 + 4 * row..60 + 4 * row].copy_from_slice(&[at as u8, 0, back as u8, 0]);
        bytes[68 + at..68 + back].copy_from_slice(key);
        bytes[end - back..end - at].copy_from_slice(value);
    }
    bytes[end..].copy_from_slice(&apfs[root + end..root + BLOCK]);
    bytes[end + 24] = 3;
    let bytes = changed(apfs.clone(), root, &bytes);
    let place = "3 times, such as in a.apfs!/(records)/";
    is_reported("a.apfs", &summed(bytes, root), place);

    // The changes themselves, if the newest has a number that is large enough. A map and
    // the node that it leads to say the same.
    let head = 2 * BLOCK;
    let newest = (1_u64 << 56) - 2;
    let bytes = changed(apfs.clone(), head + 16, &newest.to_le_bytes());
    let bytes = changed(bytes, head + 96, &(newest + 1).to_le_bytes());
    let mut bytes = summed(bytes, head);
    let nothing = unread(&scan("a.apfs", &bytes));
    assert!(!nothing.contains(records), "{nothing}");
    // One alone could be right. More of them in one artifact have room for a key.
    assert!(!nothing.contains("(changes)"), "{nothing}");
    let disks = [
        ("1.apfs", &bytes[..]),
        ("2.apfs", &bytes),
        ("3.apfs", &bytes),
    ];
    is_reported("a.zip", &made::zip(&disks), "!/(changes)");
    let maps = (0..apfs.len()).step_by(BLOCK);
    let maps = maps.filter(|at| apfs[at + 24..at + 32] == [3, 0, 0, 0x40, 11, 0, 0, 0]);
    for (part, map) in maps.enumerate() {
        for row in 0..usize::from(apfs[map + 36]) {
            let change = [7 + (2 * part + row) as u8; 6];
            let place = number_of(&apfs, map + BLOCK - 16 * row - 8) * BLOCK;
            bytes = changed(bytes, map + 64 + 16 * row + 8, &change);
            bytes = summed(changed(bytes, place + 16, &change), place);
        }
        bytes = summed(bytes, map);
    }
    let found = unread(&scan("a.apfs", &bytes));
    assert!(found.contains("a.apfs!/(changes)"), "{found}");

    for at in [44, 46, 48, 50, 52, 54] {
        let bytes = changed(apfs.clone(), leaf + at, &secret[..2]);
        is_reported("a.apfs", &summed(bytes, leaf), records);
    }
    for (what, to) in [
        // The sums of a folder that no folder has.
        (key(960, 10), key(961, 10)),
        // The number of a name, for no name, or for another one.
        (key(950, 12), key(77, 12)),
        (key(951, 12), key(950, 12)),
        // How many files have contents that nothing has.
        (key(910, 6), key(77, 6)),
    ] {
        let at = find(&apfs, &what);
        let bytes = changed(apfs.clone(), at, &to);
        is_reported("a.apfs", &summed(bytes, at), records);
    }
    // How a file is encrypted, which it isn't. Without the entry that this was, the
    // file has only zeros, and nothing leads to its block.
    let at = find(&apfs, &key(911, 8));
    let bytes = changed(apfs.clone(), at, &key(911, 7));
    let place = "3 times, such as in a.apfs!/text 1";
    is_reported("a.apfs", &summed(bytes, at), place);
    // The number of a name, where the name is.
    let at = find(&apfs, &[1, 2, 8, 0, 0xb6, 3]) + 4;
    let bytes = changed(apfs.clone(), at, secret);
    is_reported("a.apfs", &summed(bytes, at), records);
}

#[test]
fn what_cannot_be_read_is_named() {
    let dmg = built("planted.dmg");
    let foot = dmg.len() - 512;
    // One of several files, and one that lists its chunks in the oldest way.
    is_reported(
        "a.dmg",
        &changed(dmg.clone(), foot + 60, &[0, 0, 0, 2]),
        "another file",
    );
    is_reported(
        "a.dmg",
        &changed(dmg, foot + 224, &[0; 8]),
        "form of disk image",
    );
    for (mark, reason) in [
        (&b"bvx2"[..], "compressed"),
        (b"pbze", "compressed"),
        (b"AA01", "Apple"),
    ] {
        is_reported("a", &[mark, &[7; 99]].concat(), reason);
    }
    // A disk that was pulled out while something was written.
    let mut hfs = image("scattered.img");
    hfs[1024 + 6] = 0x20;
    is_reported("a.img", &hfs[..], "(journal)");
}

/// The volume says of itself what can't be read of it.
#[test]
fn volumes_that_cannot_be_read_say_so() {
    let whole = image("apfs.img");
    let at = whole.windows(4).position(|w| w == b"APSB").unwrap() - 32;
    is_reported("a.img", &changed(whole.clone(), at + 264, &[0]), "password");
    is_reported("a.img", &changed(whole.clone(), at + 56, &[0x29]), "sealed");
    is_reported("a.img", &changed(whole, at + 216, &[1]), "(snapshots)");
}

fn xz(bytes: &[u8], dictionary: u32) -> Vec<u8> {
    let mut options = lzma_rust2::XzOptions::with_preset(0);
    options.lzma_options.dict_size = dictionary;
    let mut writer = lzma_rust2::XzWriter::new(Vec::new(), options).unwrap();
    writer.write_all(bytes).unwrap();
    writer.finish().unwrap()
}

#[test]
fn small_chunks_cannot_ask_for_much() {
    // Each chunk of a few bytes asks for a dictionary of 32 MiB.
    let chunk = xz(&[0; 512], 32 << 20);
    let head = |size: u64| [size.to_be_bytes(), (chunk.len() as u64).to_be_bytes()].concat();
    let one = [head(512), chunk.clone()].concat();
    let start = [&b"pbzx"[..], &(1_u64 << 24).to_be_bytes()].concat();
    is_cheap("chunks", &[start, one.repeat(100_000)].concat());
    is_cheap("streams.xz", &chunk.repeat(100_000));
    is_cheap("streams.bz2", &bzip2(&[0; 512]).repeat(100_000));

    for (name, how, packed) in [
        ("xz.dmg", 0x8000_0008_u32, chunk),
        ("bzip2.dmg", 0x8000_0006, bzip2(&[0; 512])),
    ] {
        let rows = (0..200_000_u64).flat_map(|sector| {
            let mut row = [how.to_be_bytes(), [0; 4]].concat();
            for value in [sector, 1, 0, packed.len() as u64] {
                row.extend(value.to_be_bytes());
            }
            row
        });
        is_cheap(name, &dmg(&packed, &rows.collect::<Vec<_>>()));
    }
}

/// An image with these bytes, and the rows of its only list.
fn dmg(content: &[u8], rows: &[u8]) -> Vec<u8> {
    dmg_of(content, rows, &|_| {})
}

/// The same, with something else in front of the rows.
fn dmg_of(content: &[u8], rows: &[u8], about: &dyn Fn(&mut [u8])) -> Vec<u8> {
    let count = rows.len() as u32 / 40;
    let mut list = [
        &b"mish\0\0\0\x01"[..],
        &[0; 192],
        &count.to_be_bytes(),
        rows,
    ]
    .concat();
    about(&mut list);
    // Nothing needs to be filled up in the text of this.
    list.resize(list.len().next_multiple_of(3), 0);
    let text = base64(&list);
    let list = format!(
        "<plist><dict><key>resource-fork</key><dict><key>blkx</key><array><dict>\
         <key>Data</key><data>{text}</data></dict></array></dict></dict></plist>"
    );
    listed(content, &list)
}

fn base64(bytes: &[u8]) -> String {
    const LETTERS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let text = bytes.as_chunks::<3>().0.iter().flat_map(|three| {
        let all = u32::from_be_bytes([0, three[0], three[1], three[2]]);
        [18, 12, 6, 0].map(|shift| LETTERS[(all >> shift & 63) as usize])
    });
    String::from_utf8(text.collect()).unwrap()
}

fn listed(content: &[u8], list: &str) -> Vec<u8> {
    let mut foot = b"koly\0\0\0\x04\0\0\x02\0".to_vec();
    foot.resize(32, 0);
    foot.extend((content.len() as u64).to_be_bytes());
    foot.resize(216, 0);
    foot.extend((content.len() as u64).to_be_bytes());
    foot.extend((list.len() as u64).to_be_bytes());
    foot.resize(488, 0);
    foot.extend([0, 0, 0, 1]);
    foot.resize(512, 0);
    [content, list.as_bytes(), &foot].concat()
}

#[test]
fn small_lists_cannot_ask_for_much() {
    // Folders in folders, each with a long name.
    let name = "n".repeat(100_000);
    let open = format!("<file><name>{name}</name><type>directory</type>").repeat(100);
    let file = "<file><name>a</name><data><offset>0</offset><length>1</length></data></file>";
    let list = format!(
        "<xar><toc>{open}{}{}</toc></xar>",
        file.repeat(200_000),
        "</file>".repeat(100)
    );
    is_cheap("deep.pkg", &xar(&list));
    let certificate = "<X509Certificate>AAAA</X509Certificate>".repeat(500_000);
    is_cheap(
        "certificates.pkg",
        &xar(&format!("<xar><toc>{certificate}</toc></xar>")),
    );
    is_reported("open.pkg", &xar("<xar><toc>"), "damaged");
}

fn xar(list: &str) -> Vec<u8> {
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    encoder.write_all(list.as_bytes()).unwrap();
    let packed = encoder.finish().unwrap();
    let mut all = b"xar!\0\x1c\0\x01".to_vec();
    all.extend((packed.len() as u64).to_be_bytes());
    all.extend((list.len() as u64).to_be_bytes());
    all.extend([0; 4]);
    all.extend(packed);
    all.extend(b"content");
    all
}

/// Apple's signatures go on until two zeros, and have room behind them.
#[test]
fn a_signature_of_a_pkg_cannot_hide_anything() {
    let list = |kind: &str, size: usize| {
        let about = format!("<offset>0</offset><size>{size}</size>");
        format!("<xar><toc><{kind} style=\"CMS\">{about}</{kind}></toc></xar>")
    };
    let pkg = |kind: &str, signature: &[u8]| {
        let mut all = xar(&list(kind, signature.len()));
        all.truncate(all.len() - b"content".len());
        [&all[..], signature].concat()
    };
    let signed = |inner: &[u8], behind: &[u8]| {
        let kind = b"\x30\x80\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02\xa0\x80";
        [&kind[..], inner, &[0; 4], &[0; 99], behind].concat()
    };
    let text = std::str::from_utf8(include_bytes!("corpus/cert.pem")).unwrap();
    let mut packed = flate2::write::DeflateEncoder::new(Vec::new(), Default::default());
    packed.write_all(text.as_bytes()).unwrap();
    let packed = packed.finish().unwrap();
    let value = |bytes: &[u8]| {
        let size = (bytes.len() as u16).to_be_bytes();
        [&[4, 0x82][..], &size, bytes].concat()
    };
    let gzip = made::gzip(text.as_bytes());
    let place = "!/(signature)/CMS/value";
    for kind in ["signature", "x-signature"] {
        let right = signed(&[0x30, 0x80, 2, 1, 1, 0, 0], b"");
        let wrong = "is not where or what one should be";
        assert!(!unread(&scan("a.pkg", &pkg(kind, &right))).contains(wrong));
        let more = signed(&[0x30, 0x80, 2, 1, 1, 0, 0], b"more");
        is_reported("a.pkg", &pkg(kind, &more), wrong);
        has_certificate("a.pkg", &pkg(kind, &signed(&value(&gzip), b"")), place);
        // In pieces, of which none is anything by itself.
        let pieces = [&[0x24, 0x80][..], &value(&packed), &value(&packed), &[0, 0]].concat();
        let answer = scan("a.pkg", &pkg(kind, &signed(&pieces, b"")));
        assert!(answer.to_string().contains("3 times"), "{answer}");
    }
}

/// Folders that are inside themselves, and blocks that lead back to where they were.
#[test]
fn what_goes_round_has_an_end() {
    let mut hfs = image("scattered.img");
    // The leaves of the catalog, each of which now follows itself.
    let nodes = (0..hfs.len() / 512).map(|sector| 512 * sector);
    let leaves =
        nodes.filter(|at| hfs[at + 8..at + 10] == [0xff, 1] && hfs[at + 4..at + 8] == [0; 4]);
    let leaves: Vec<usize> = leaves.collect();
    assert!(!leaves.is_empty());
    for at in leaves {
        hfs[at..at + 4].copy_from_slice(&[0, 0, 0, 1]);
    }
    is_reported("ring.img", &hfs, "damaged");

    let mut apfs = image("apfs.img");
    // The first tree of the volume, all of whose children are now itself.
    let root = apfs.windows(8).position(|w| w == 1099_u64.to_le_bytes());
    let root = root.unwrap() - 8;
    let end = root + 4096 - 40;
    for at in (root + 200..end).step_by(1) {
        if apfs[at..at + 2] == 1100_u16.to_le_bytes() {
            apfs[at..at + 2].copy_from_slice(&1099_u16.to_le_bytes());
        }
    }
    is_cheap("ring.img", &apfs);
}
