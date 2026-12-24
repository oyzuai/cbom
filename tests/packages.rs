//! Linux packages, and what they are made of, that are broken or made to fool or
//! exhaust what reads them.

#[allow(dead_code)]
mod made;
#[allow(dead_code)]
mod packs;

use lzma_rust2::{XzOptions, XzWriter};
use made::{entry, md5, END};
use packs::{built, is_cheap, is_covered, is_found, is_reported, survives};
use sha2::{Digest, Sha256};
use std::io::{Read, Write};

fn xz(bytes: &[u8]) -> Vec<u8> {
    let mut out = XzWriter::new(Vec::new(), XzOptions::with_preset(1)).unwrap();
    out.write_all(bytes).unwrap();
    out.finish().unwrap()
}

fn bzip2(bytes: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    let mut packed = bzip2::read::BzEncoder::new(bytes, bzip2::Compression::fast());
    packed.read_to_end(&mut out).unwrap();
    out
}

/// A frame of LZ4 with these blocks, each as it is.
fn lz4(blocks: &[&[u8]]) -> Vec<u8> {
    let mut out = vec![0x04, 0x22, 0x4d, 0x18, 0x60, 0x40, 0];
    for block in blocks {
        out.extend((block.len() as u32 | 1 << 31).to_le_bytes());
        out.extend(*block);
    }
    out.extend([0; 4]);
    out
}

fn tar(files: &[(&str, &[u8])]) -> Vec<u8> {
    let files = files.iter().map(|(name, bytes)| entry(name, b'0', bytes));
    files.flatten().chain(END).collect()
}

const FILE: u32 = 0o100_644;
const LINK: u32 = 0o120_777;

fn cpio(name: &str, mode: u32, bytes: &[u8]) -> Vec<u8> {
    let mut out = b"070701".to_vec();
    let fields = [
        1,
        mode,
        0,
        0,
        1,
        0,
        bytes.len() as u32,
        0,
        0,
        0,
        0,
        name.len() as u32 + 1,
        0,
    ];
    for field in fields {
        out.extend(format!("{field:08x}").bytes());
    }
    out.extend(name.bytes().chain([0]));
    out.resize(out.len().next_multiple_of(4), 0);
    out.extend(bytes);
    out.resize(out.len().next_multiple_of(4), 0);
    out
}

fn last() -> Vec<u8> {
    cpio("TRAILER!!!", 0, b"")
}

/// A header of an RPM package with these values: a tag, its kind, how many, and
/// the bytes.
fn header(values: &[(u32, u32, u32, &[u8])]) -> Vec<u8> {
    let (mut index, mut store) = (Vec::new(), Vec::new());
    for (tag, kind, count, bytes) in values {
        for field in [*tag, *kind, store.len() as u32, *count] {
            index.extend(field.to_be_bytes());
        }
        store.extend(*bytes);
        store.resize(store.len().next_multiple_of(8), 0);
    }
    let mut out = vec![0x8e, 0xad, 0xe8, 1, 0, 0, 0, 0];
    out.extend((values.len() as u32).to_be_bytes());
    out.extend((store.len() as u32).to_be_bytes());
    [out, index, store].concat()
}

fn rpm(signature: &[u8], header: &[u8], files: &[u8]) -> Vec<u8> {
    let mut out = vec![0; 96];
    out[..4].copy_from_slice(&[0xed, 0xab, 0xee, 0xdb]);
    out.extend(signature);
    out.resize(out.len().next_multiple_of(8), 0);
    out.extend(header);
    out.extend(files);
    out
}

#[test]
fn damaged_packages() {
    survives("planted.deb", &built("planted.deb"), 400);
    survives("planted.rpm", &built("planted.rpm"), 400);
    survives("planted-bzip2.rpm", &built("planted-bzip2.rpm"), 400);
}

#[test]
fn damaged_archives_of_linux() {
    survives("planted.apk", &built("planted.apk"), 400);
    survives("planted.pkg.tar.zst", &built("planted.pkg.tar.zst"), 400);
    survives("initrd.img", &built("initrd.img"), 400);
}

#[test]
fn whatever_it_is_compressed_with_it_is_read_to_its_end() {
    let (first, second) = (
        entry("c.txt", b'0', b"hello"),
        tar(&[("A.class", &md5()[..])]),
    );
    for pack in [xz, bzip2, |bytes: &[u8]| lz4(&[bytes])] {
        // Both parts, one after the other.
        is_found("a.tar.x", &[pack(&first), pack(&second)].concat());
        let whole = pack(&tar(&[("c.txt", b"hello")]));
        is_covered("a.tar.x", &whole);
        is_reported("a.tar.x", &whole[..whole.len() - 3], "damaged");
        is_reported("a.tar.x", &[&whole[..], b"more"].concat(), "damaged");
    }
}

#[test]
fn an_empty_block_does_not_end_a_file() {
    let (first, second) = (
        entry("c.txt", b'0', b"hello"),
        tar(&[("A.class", &md5()[..])]),
    );
    is_found("a.tar.lz4", &lz4(&[&first, b"", &second]));
    // The first form of LZ4 has no mark for its end.
    let mut old = vec![0x02, 0x21, 0x4c, 0x18];
    for part in [&first, &second] {
        let packed = lz4_flex::block::compress(part);
        old.extend((packed.len() as u32).to_le_bytes());
        old.extend(packed);
    }
    is_found("a.tar.lz4", &old);
}

#[test]
fn what_cannot_be_unpacked_is_named() {
    for start in [
        &b"\x1f\x9d\x90"[..],
        b"LZIP\x01",
        b"\x89LZO\0\r\n\x1a\n",
        b"ADBd",
    ] {
        let bytes = [start, &[7; 600]].concat();
        is_reported("a", &bytes, "is not read yet");
    }
    // The size of the dictionary, in the first block of a small file.
    let mut large = xz(b"hello");
    assert_eq!(large[14..16], [0x21, 1]);
    large[16] = 40;
    let sum = flate2::Crc::new();
    let mut sum = sum;
    sum.update(&large[12..20]);
    large[20..24].copy_from_slice(&sum.sum().to_le_bytes());
    is_reported("a.xz", &large, "more memory");
}

#[test]
fn every_entry_of_a_cpio_archive_is_read() {
    let text = cpio("c.txt", FILE, b"hello");
    is_covered("a.cpio", &[&text[..], &last()].concat());
    is_found(
        "a.cpio",
        &[&text[..], &cpio("A.class", FILE, &md5()), &last()].concat(),
    );
    // Whatever it says it is.
    for mode in [LINK, 0o040_755, 0o020_644, 0] {
        is_found(
            "a.cpio",
            &[&cpio("A.class", mode, &md5())[..], &last()].concat(),
        );
    }
    is_covered(
        "a.cpio",
        &[&cpio("a", LINK, b"../b")[..], &text, &last()].concat(),
    );
    // Behind its end, as another archive or as anything else.
    let class = cpio("A.class", FILE, &md5());
    is_found("a.cpio", &[&text[..], &last(), &[0; 99], &class].concat());
    is_found(
        "a.cpio",
        &[&text[..], &last(), &[0; 99], &made::gzip(&class)].concat(),
    );
    is_found("a.cpio", &[&text[..], &last(), &md5()].concat());
    // One that is cut short.
    is_reported("a.cpio", &class[..class.len() - 20], "damaged");
}

#[test]
fn all_of_an_rpm_package_is_shown() {
    let files = [cpio("./A.class", FILE, &md5()), last()].concat();
    let plain = [cpio("./c.txt", FILE, b"hello"), last()].concat();
    let none = header(&[]);
    for files in [files.clone(), xz(&files), bzip2(&files), made::gzip(&files)] {
        is_found("a.rpm", &rpm(&none, &none, &files));
    }
    is_covered("a.rpm", &rpm(&none, &none, &xz(&plain)));
    let signed = header(&[(268, 7, 64, &[7; 64])]);
    is_reported("a.rpm", &rpm(&signed, &none, &plain), "(signature)/rsa");
    let script = b"openssl dgst -md5 a\0";
    let scripts = header(&[(1024, 6, 1, script)]);
    let answer = packs::scan("a.rpm", &rpm(&none, &scripts, &plain));
    let found = answer["findings"].to_string();
    assert!(
        found.contains("MD5") && found.contains("(scripts)/postin.sh"),
        "{answer}"
    );
    let two = header(&[
        (1065, 8, 2, b"true\0openssl rand 16\0"),
        (1092, 8, 2, b"/bin/sh\0/usr/bin/perl\0"),
    ]);
    is_reported("a.rpm", &rpm(&none, &two, &plain), "(scripts)/trigger");
    let delta = header(&[(1124, 6, 1, b"drpm\0")]);
    is_reported(
        "a.rpm",
        &rpm(&none, &delta, &plain),
        "a kind of RPM package",
    );
}

/// In the short form for large packages, an entry only has the number of a file.
#[test]
fn the_short_form_of_an_rpm_package_is_read() {
    let class = md5();
    let numbers =
        |numbers: &[u32]| -> Vec<u8> { numbers.iter().flat_map(|n| n.to_be_bytes()).collect() };
    let size = class.len() as u32;
    // A folder, and one file under two names, of which the last has the contents.
    let about = header(&[
        (1028, 4, 3, &numbers(&[4096, size, size])),
        (
            1030,
            3,
            3,
            &[0o040_755_u16, 0o100_644, 0o100_644]
                .map(u16::to_be_bytes)
                .concat(),
        ),
        (1095, 4, 3, &numbers(&[1, 1, 1])),
        (1096, 4, 3, &numbers(&[1, 2, 2])),
        (1116, 4, 3, &numbers(&[0, 1, 1])),
        (1117, 8, 3, b"lib\0A.class\0B.class\0"),
        (1118, 8, 2, b"/\0/lib/\0"),
    ]);
    let short = |index: u32| [format!("07070X{index:08x}").as_bytes(), &[0, 0]].concat();
    let mut files = [short(0), short(1), short(2), class].concat();
    files.resize(files.len().next_multiple_of(4), 0);
    files.extend(last());
    let whole = rpm(&header(&[]), &about, &xz(&files));
    is_found("a.rpm", &whole);
    let answer = packs::scan("a.rpm", &whole).to_string();
    assert!(answer.contains("a.rpm!/./lib/B.class"), "{answer}");
    let odd = rpm(&header(&[]), &about, &short(9));
    is_reported("a.rpm", &odd, "damaged");
}

#[test]
fn small_files_cannot_ask_for_much() {
    // Zeros in zeros, which nobody wants to have unpacked.
    let zeros = vec![0; 64 << 20];
    let one = xz(&xz(&zeros));
    let many = tar(&[("a", &one[..]); 200]);
    assert!(is_cheap("zeros.tar", &many).contains("past the limit"));
    // Files with nothing in them, each of which takes its time to begin.
    let empty = bzip2(b"").repeat(200_000);
    is_cheap("empty.bz2", &empty);
    let small = bzip2(&[0; 512]).repeat(100_000);
    assert!(is_cheap("small.bz2", &small).contains("too much work"));
    let blocks = [lz4(&vec![&b""[..]; 200_000]), lz4(&[]).repeat(200_000)].concat();
    is_cheap("empty.lz4", &blocks);
    is_cheap("empty.xz", &xz(b"").repeat(50_000));
}

#[test]
fn small_packages_cannot_ask_for_much() {
    // Entries, and scripts, that are all empty.
    let entries = cpio("a", FILE, b"").repeat(500_000);
    is_cheap("entries.cpio.xz", &xz(&entries));
    let store = vec![0; 1 << 20];
    let scripts = header(&[(1065, 8, 1 << 20, &store), (5066, 8, u32::MAX, &store)]);
    is_cheap("scripts.rpm", &rpm(&header(&[]), &scripts, &last()));
    // Headers that say they are larger than the file.
    let mut large = rpm(&header(&[]), &header(&[]), b"");
    large[104..112].copy_from_slice(&[0, 0, 0xff, 0xff, 3, 0xff, 0xff, 0xff]);
    assert!(is_cheap("large.rpm", &large).contains("damaged"));
}

/// The same jar has the same digest in every package, which is how its own bill is
/// found.
#[test]
fn what_is_in_a_package_has_its_digest() {
    let digest = |bytes: &[u8]| -> String {
        let digest = Sha256::digest(bytes);
        digest.iter().map(|byte| format!("{byte:02x}")).collect()
    };
    let jar = digest(&built("planted.jar"));
    for name in [
        "planted.deb",
        "planted.rpm",
        "planted.apk",
        "planted.pkg.tar.zst",
        "initrd.img",
    ] {
        let answer = packs::scan(name, &built(name));
        let mut inside = answer["containers"].as_array().unwrap().iter();
        assert!(
            inside.any(|one| one["sha256"] == jar.as_str()
                && one["path"].as_str().unwrap().ends_with("/app.jar")),
            "{name}: {answer}"
        );
    }
}
