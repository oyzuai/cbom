//! Linux packages, and what they are made of, that are broken or made to fool or
//! exhaust what reads them.

#[allow(dead_code)]
mod made;
#[allow(dead_code)]
mod packs;

use lzma_rust2::{LzipOptions, LzipWriter, LzmaOptions, LzmaWriter, XzOptions, XzWriter};
use made::{entry, frame, gzip, md5, END};
use oyzu_cbom::{
    crypto::Cryptography,
    walk::{self, Limits},
};
use packs::{
    built, has_certificate, is_cheap, is_covered, is_found, is_reported, scan, survives, unread,
};
use std::io::{Cursor, Read, Write};

type Pack = fn(&[u8]) -> Vec<u8>;

fn lzip(bytes: &[u8]) -> Vec<u8> {
    let mut out = LzipWriter::new(Vec::new(), LzipOptions::with_preset(1));
    out.write_all(bytes).unwrap();
    out.finish().unwrap()
}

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
    let mut out = vec![0x04, 0x22, 0x4d, 0x18, 0x60, 0x40, 0x82];
    for block in blocks {
        out.extend((block.len() as u32 | 1 << 31).to_le_bytes());
        out.extend(*block);
    }
    out.extend([0; 4]);
    out
}

/// The same in the first form of LZ4, packed.
fn old_lz4(bytes: &[u8]) -> Vec<u8> {
    let packed = lz4_flex::block::compress(bytes);
    let size = (packed.len() as u32).to_le_bytes();
    [&[0x02, 0x21, 0x4c, 0x18], &size[..], &packed].concat()
}

fn lzma(bytes: &[u8]) -> Vec<u8> {
    let options = LzmaOptions::with_preset(1);
    let mut out = LzmaWriter::new_use_header(Vec::new(), &options, None).unwrap();
    out.write_all(bytes).unwrap();
    out.finish().unwrap()
}

/// This has its size in its header, and no mark at its end.
fn lzma_with_size(bytes: &[u8]) -> Vec<u8> {
    let options = LzmaOptions::with_preset(1);
    let size = Some(bytes.len() as u64);
    let mut out = LzmaWriter::new_use_header(Vec::new(), &options, size).unwrap();
    out.write_all(bytes).unwrap();
    out.finish().unwrap()
}

fn ar(members: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = b"!<arch>\n".to_vec();
    for (name, bytes) in members {
        let size = bytes.len();
        out.extend(format!("{name:16}{:12}{:6}{:6}{:8}{size:<10}`\n", 0, 0, 0, 644).bytes());
        out.extend(*bytes);
        out.resize(out.len().next_multiple_of(2), b'\n');
    }
    out
}

/// A link in a tar, of either kind.
fn link(name: &str, kind: u8, to: &str) -> Vec<u8> {
    let mut out = entry(name, kind, b"");
    out[157..157 + to.len()].copy_from_slice(to.as_bytes());
    out[148..156].copy_from_slice(b"        ");
    let sum: u32 = out.iter().map(|byte| u32::from(*byte)).sum();
    out[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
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

fn tar_of(name: &str) -> Vec<u8> {
    tar(&[(name, b"hello")])
}

fn last() -> Vec<u8> {
    cpio("TRAILER!!!", 0, b"")
}

/// A header of an RPM package with these values: a tag, its kind, how many, and
/// the bytes.
fn header(values: &[(u32, u32, u32, &[u8])]) -> Vec<u8> {
    let (mut places, mut store) = (Vec::new(), Vec::new());
    for (tag, kind, count, bytes) in values {
        places.push([*tag, *kind, store.len() as u32, *count]);
        store.extend(*bytes);
        store.resize(store.len().next_multiple_of(8), 0);
    }
    placed(&places, &store)
}

/// The same with the place of each value before how many there are.
fn placed(values: &[[u32; 4]], store: &[u8]) -> Vec<u8> {
    let index: Vec<u8> = values
        .iter()
        .flatten()
        .flat_map(|n| n.to_be_bytes())
        .collect();
    let mut out = vec![0x8e, 0xad, 0xe8, 1, 0, 0, 0, 0];
    out.extend((values.len() as u32).to_be_bytes());
    out.extend((store.len() as u32).to_be_bytes());
    [&out, &index, store].concat()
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

fn kind_is_a_size(head: &[u8]) -> bool {
    let size = u32::from_le_bytes([head[0], head[1], head[2], head[3]]) as usize;
    size <= lz4_flex::block::get_maximum_output_size(8 << 20)
}

#[test]
fn lzip_members_can_grow_inside_tar_cpio_and_rpm_entries() {
    // A producer can shrink the first dictionary when that member is short.
    // The second uses 6 KiB (8 KiB less four sixteenths), not a power of two.
    let split = |plain: &[u8], at| {
        let mut first = lzip(&plain[..at]);
        let mut second = lzip(&plain[at..]);
        first[5] = 12;
        second[5] = 13 | (4 << 5);
        [first, second].concat()
    };
    let archive = tar(&[("A.class", &md5())]);
    let packed = split(&archive, 512 + 4);
    is_found("sample.tar.lz", &packed);
    // A small allowance should still fit these two small dictionaries, but
    // an allowance below the first dictionary plus overhead must refuse it.
    let limited = |held| {
        let mut detector = Cryptography::new([]);
        let limits = Limits {
            held,
            ..Limits::default()
        };
        walk::bytes(&packed, "sample.tar.lz", &mut [&mut detector], limits)
    };
    let small = limited(3 << 20);
    assert!(small["findings"].to_string().contains("MD5"), "{small}");
    let short = limited(1 << 20);
    assert!(unread(&short).contains("more memory"), "{short}");
    let files = [cpio("./A.class", FILE, &md5()), last()].concat();
    let packed = split(&files, 128);
    is_found("initramfs.cpio.lz", &packed);
    let none = header(&[]);
    is_found("sample.rpm", &rpm(&none, &none, &packed));
}

#[test]
fn whatever_it_is_compressed_with_it_is_read_to_its_end() {
    let (first, second) = (
        entry("c.txt", b'0', b"hello"),
        tar(&[("A.class", &md5()[..])]),
    );
    let packs: [Pack; 8] = [
        lzip,
        xz,
        bzip2,
        lzma,
        lzma_with_size,
        made::gzip,
        old_lz4,
        |bytes| lz4(&[bytes]),
    ];
    for pack in packs {
        // Both parts, one after the other.
        is_found("a.tar.x", &[pack(&first), pack(&second)].concat());
        let whole = pack(&tar(&[("c.txt", b"hello")]));
        // Something else behind them, whatever that is.
        for other in packs {
            let both = [&whole[..], &other(&second)].concat();
            // The first form of LZ4 can take what follows for a block.
            match whole.starts_with(&[2, 0x21]) && kind_is_a_size(&other(b"")) {
                true => is_reported("a.tar.x", &both, "damaged"),
                false => is_found("a.tar.x", &both),
            }
        }
        for other in [&second, &md5(), &cpio("A.class", FILE, &md5())] {
            is_found("a.tar.x", &[&whole[..], other].concat());
            is_found("a.tar.x", &[&whole[..], &[0; 8], other].concat());
        }
        is_covered("a.tar.x", &[&whole[..], &[0; 512]].concat());
        let more = [&whole[..], &[7; 9]].concat();
        is_reported("a.tar.x", &more, "(behind the end)");
        is_covered("a.tar.x", &whole);
        is_reported("a.tar.x", &whole[..whole.len() - 3], "damaged");
    }
}

#[test]
fn compressed_frames_check_sums_without_losing_their_contents() {
    use twox_hash::{XxHash32, XxHash64};

    let content = tar(&[("A.class", &md5())]);
    let mut zstd = frame(&content);
    zstd[4] |= 4;
    let sum = XxHash64::oneshot(0, &content) as u32;
    zstd.extend(sum.to_le_bytes());
    let mut lz = vec![4, 0x22, 0x4d, 0x18, 0x7c, 0x40];
    lz.extend((content.len() as u64).to_le_bytes());
    lz.push((XxHash32::oneshot(0, &lz[4..]) >> 8) as u8);
    let mut checks = vec![14];
    for part in content.chunks(256) {
        let packed = lz4_flex::block::compress(part);
        lz.extend((packed.len() as u32).to_le_bytes());
        lz.extend(&packed);
        checks.push(lz.len());
        lz.extend(XxHash32::oneshot(0, &packed).to_le_bytes());
    }
    lz.extend([0; 4]);
    checks.push(lz.len());
    lz.extend(XxHash32::oneshot(0, &content).to_le_bytes());

    for (bytes, positions) in [(&zstd, vec![zstd.len() - 4]), (&lz, checks)] {
        assert!(!unread(&scan("a.tar.x", bytes)).contains("checksum"));
        for position in positions {
            let mut changed = bytes.clone();
            changed[position] ^= 1;
            is_reported("a.tar.x", &changed, "wrong checksum");
            is_found("a.tar.x", &changed);
        }
    }
}

#[test]
fn compressed_frames_report_a_late_checksum_error() {
    // Empty frame produced by zstd, with the checksum of an empty string.
    let empty = [
        0x28, 0xb5, 0x2f, 0xfd, 0x24, 0, 1, 0, 0, 0x99, 0xe9, 0xd8, 0x51,
    ];
    let content = tar(&[("hello.txt", b"hello")]);
    for (mut many, last) in [
        (empty.repeat(24), frame(&content)),
        (lz4(&[]).repeat(24), lz4(&[&content])),
    ] {
        let at = many.len() - if many[0] == 4 { 5 } else { 1 };
        many.extend(last);
        is_covered("a.tar.x", &many);
        many[at] ^= 1;
        is_reported("a.tar.x", &many, "wrong checksum");
    }
}

#[test]
fn multipart_archives_check_the_last_nonempty_member() {
    use twox_hash::{XxHash32, XxHash64};

    let zstd: Pack = |part| {
        let mut out = frame(part);
        out[4] |= 4;
        out.extend((XxHash64::oneshot(0, part) as u32).to_le_bytes());
        out
    };
    let lz: Pack = |part| {
        let mut out = lz4(&[part]);
        out[4] |= 4;
        out[6] = (XxHash32::oneshot(0, &out[4..6]) >> 8) as u8;
        out.extend(XxHash32::oneshot(0, part).to_le_bytes());
        out
    };
    let content = tar(&[("hello.txt", b"hello world\n")]);
    let (start, end) = content.split_at(512 + 6);
    // The gzip trailer has a size after its CRC.
    for (name, pack, trailer, reason) in [
        ("a.tar.gz", gzip as Pack, 8, "damaged"),
        ("a.tar.zst", zstd, 4, "wrong checksum"),
        ("a.tar.lz4", lz, 4, "wrong checksum"),
    ] {
        let mut packed: Vec<_> = start.chunks(32).flat_map(pack).collect();
        packed.extend(pack(end));
        is_covered(name, &packed);
        let at = packed.len() - trailer;
        packed[at] ^= 1;
        is_reported(name, &packed, reason);
    }
}

#[test]
fn gzip_reports_unusual_flags_systems_and_changing_dates() {
    let content = tar(&[("a.txt", b"hello")]);
    let mut member = gzip(&content);
    member[4..8].copy_from_slice(&1_700_000_000_u32.to_le_bytes());
    is_covered("a.tar.gz", &member);
    for at in [8, 9] {
        let mut unusual = member.clone();
        unusual[at] = 99;
        is_reported("a.tar.gz", &unusual, "gzip header fields");
    }
    let mut many = Vec::new();
    for (i, part) in content.chunks(64).enumerate() {
        let mut member = gzip(part);
        member[4..8].copy_from_slice(&(1_700_000_000 + i as u32).to_le_bytes());
        many.extend(member);
    }
    is_reported("a.tar.gz", &many, "gzip header fields");
}

/// Every unpacker skips it, so nobody would know that it is there.
#[test]
fn a_packed_file_cannot_hide_what_it_says_besides() {
    let content = tar(&[("c.txt", b"hello")]);
    let certificate = include_bytes!("corpus/cert.pem");
    let header = |header: flate2::GzBuilder| {
        let mut out = header.write(Vec::new(), flate2::Compression::fast());
        out.write_all(&content).unwrap();
        out.finish().unwrap()
    };
    let new = flate2::GzBuilder::new;
    let place = "!/(aside)/1";
    for bytes in [
        header(new().comment(&certificate[..])),
        header(new().extra(&certificate[..])),
        // In the second of two.
        [gzip(&content), header(new().comment(&certificate[..]))].concat(),
    ] {
        has_certificate("a.tar.gz", &bytes, place);
    }
    let packed = gzip(certificate);
    has_certificate("a.tar.gz", &header(new().extra(&packed[..])), place);
    // However short it is.
    for size in [1, 48, 90] {
        is_reported("a.tar.gz", &header(new().comment(vec![7; size])), place);
        is_reported("a.tar.gz", &header(new().extra(vec![7; size])), place);
    }
    // Frames that only fill up, but for how many zeros they have and which of the 16 marks.
    let filled = |mark: u8, size: u8| {
        let head = [mark, 0x2a, 0x4d, 0x18, size, 0, 0, 0];
        [&head[..], &vec![0; size.into()]].concat()
    };
    let one = [frame(&content), filled(0x50, 9)].concat();
    is_covered("a.tar.zst", &one);
    let twice = [&one[..], &filled(0x50, 7)].concat();
    is_reported("a.tar.zst", &twice, place);
    is_reported(
        "a.tar.zst",
        &[frame(&content), filled(0x57, 9)].concat(),
        place,
    );
    let usual = new().filename("a.tar").comment("made by hand");
    is_covered("a.tar.gz", &header(usual.extra([0; 90])));
    is_covered("a.tar.gz", &header(new().filename("made by hand.tar")));
    let name = "!/(aside)/name";
    has_certificate("a.tar.gz", &header(new().filename(&certificate[..])), name);
    is_reported("a.tar.gz", &header(new().filename([0x87; 90])), name);
    // In pieces, one for each of the parts that were packed.
    let pieces = certificate.chunks(48).map(|piece| {
        let piece: Vec<u8> = piece.iter().map(|byte| (*byte).max(1)).collect();
        header(new().comment(piece))
    });
    let pieces: Vec<Vec<u8>> = pieces.collect();
    has_certificate("a.tar.gz", &pieces.concat(), "!/(aside)/all");

    let skipped = |bytes: &[u8]| {
        let size = (bytes.len() as u32).to_le_bytes();
        [&[0x5f, 0x2a, 0x4d, 0x18][..], &size, bytes].concat()
    };
    for pack in [frame as Pack, |bytes| lz4(&[bytes])] {
        let packed = pack(&content);
        for bytes in [
            [&skipped(certificate)[..], &packed].concat(),
            [&packed[..], &skipped(certificate)].concat(),
        ] {
            has_certificate("a.tar.x", &bytes, place);
        }
        is_reported("a.tar.x", &[&skipped(&[7; 4])[..], &packed].concat(), place);
        let long = [&packed[..], &skipped(&vec![0; 600 << 10])].concat();
        is_reported("a.tar.x", &long, "(aside)");
    }
}

/// Programs that pack in parts say where each part ends. That is only skipped if it is right.
#[test]
fn where_a_part_ends_is_checked() {
    let content = tar(&[("c.txt", b"hello")]);
    let place = "(aside)/";
    let gz = |extra: &[u8]| {
        let header = flate2::GzBuilder::new().extra(extra);
        let mut out = header.write(Vec::new(), flate2::Compression::fast());
        out.write_all(&content).unwrap();
        out.finish().unwrap()
    };
    let sized = |more: usize| {
        let size = gz(b"BC\x02\0\0\0").len() - 1 + more;
        gz(&[b"BC\x02\0", &(size as u16).to_le_bytes()[..]].concat())
    };
    // Where the list of all files is, in the last part that has something.
    let first = gzip(&content);
    let stargz = |at: usize| {
        let end = format!("SG\x16\0{at:016x}STARGZ");
        flate2::GzBuilder::new()
            .extra(end)
            .write(Vec::new(), flate2::Compression::fast())
            .finish()
            .unwrap()
    };
    let listed = |at: usize| [&first[..], &first, &stargz(at)].concat();

    let packed = frame(&content);
    let skipped = |mark: u8, bytes: &[u8]| {
        let size = (bytes.len() as u32).to_le_bytes();
        [&[mark, 0x2a, 0x4d, 0x18][..], &size, bytes].concat()
    };
    let size = |more: usize| ((packed.len() + more) as u32).to_le_bytes();
    let part = |more: usize| [&skipped(0x50, &size(more))[..], &packed].concat();
    let table = |more: usize| {
        let row = [size(more), (content.len() as u32).to_le_bytes()].concat();
        let end = [2, 0, 0, 0, 0, 0xb1, 0xea, 0x92, 0x8f];
        let table = skipped(0x5e, &[&row[..], &row, &end].concat());
        [&packed[..], &packed, &table].concat()
    };
    // Two lists in frames that are skipped, and where they are.
    let list = frame(b"{\"version\":1}");
    let chunked = |at: u64, size: u64| {
        let start = (packed.len() + 8) as u64;
        let long = list.len() as u64;
        let second = [start + long + 8, long, 13];
        let numbers = [start + at, long, size, 1, second[0], second[1], second[2]];
        let numbers = numbers.map(u64::to_le_bytes);
        let end = skipped(0x50, &[numbers.as_flattened(), b"GNUlInUx"].concat());
        let list = skipped(0x50, &list);
        [&packed[..], &list, &list, &end].concat()
    };
    for (right, wrong) in [
        ([sized(0), sized(0)].concat(), [sized(0), sized(1)].concat()),
        (listed(first.len()), listed(0)),
        // Only the last one can be the end of everything.
        (
            listed(first.len()),
            [listed(first.len()), stargz(2 * first.len())].concat(),
        ),
        (
            table(0),
            [
                &table(0)[..],
                &skipped(0x5e, &table(0)[2 * packed.len() + 8..]),
            ]
            .concat(),
        ),
        (chunked(0, 13), chunked(1, 13)),
        (chunked(0, 13), chunked(0, 12)),
        (chunked(0, 13), chunked(0, 1 << 40)),
        (table(0), [&table(0)[..], &packed].concat()),
        ([part(0), part(0)].concat(), [part(0), part(1)].concat()),
        (table(0), table(1)),
    ] {
        assert!(!unread(&scan("a.x", &right)).contains(place));
        is_reported("a.x", &wrong, place);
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
    let two = [&old_lz4(&first)[..], &old_lz4(&second)[4..]].concat();
    is_found("a.tar.lz4", &two);
    // Frames of something else, which every reader has to skip.
    let skipped = [&[0x5a, 0x2a, 0x4d, 0x18, 3, 0, 0, 0][..], b"abc"].concat();
    let frames = [&skipped[..], &lz4(&[&first]), &skipped, &lz4(&[&second])];
    is_found("a.tar.lz4", &frames.concat());
}

#[test]
fn what_cannot_be_unpacked_is_named() {
    for start in [&b"\x1f\x9d\x90"[..], b"\x89LZO\0\r\n\x1a\n", b"ADBd"] {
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
    let mut large = lzip(b"hello");
    large[5] = 29;
    is_reported("a.lz", &large, "more memory");
    is_reported("a.lz", &[lzip(b"hello"), large].concat(), "more memory");
    is_reported("a.lz", b"LZIP\x01", "damaged");
}

/// A link is only as good as what it leads to.
#[test]
fn links_that_lead_out_are_named() {
    let cpio = |links: &[(&str, &str)]| {
        let links = links
            .iter()
            .map(|(name, to)| cpio(name, LINK, to.as_bytes()));
        let links: Vec<u8> = links.flatten().collect();
        let folder = cpio("usr/empty", 0o040_755, b"");
        [
            cpio("./usr/lib/c.txt", FILE, b"hello"),
            folder,
            links,
            last(),
        ]
        .concat()
    };
    let tar = |links: &[(&str, &str)]| {
        let links = links.iter().map(|(name, to)| link(name, b'2', to));
        let links: Vec<u8> = links.flatten().collect();
        let folder = entry("usr/empty/", b'5', b"");
        let file = entry("usr/lib/c.txt", b'0', b"hello");
        [links, folder, file, vec![0; 1024]].concat()
    };
    let zip = |links: &[(&str, &str)]| {
        let mut out = zip::ZipWriter::new(Cursor::new(Vec::new()));
        let options = zip::write::SimpleFileOptions::default();
        for (name, to) in links {
            out.add_symlink(*name, *to, options).unwrap();
        }
        out.add_directory("usr/empty", options).unwrap();
        out.start_file("usr/lib/c.txt", options).unwrap();
        out.write_all(b"hello").unwrap();
        out.finish().unwrap().into_inner()
    };
    type WithLinks<'a> = &'a dyn Fn(&[(&str, &str)]) -> Vec<u8>;
    for archive in [&cpio as WithLinks, &tar, &zip] {
        for inside in [
            &[("a", "usr/lib/c.txt")][..],
            &[("a", "/usr/lib/c.txt"), ("usr/b", "../a")],
            // By way of another one, and above the top, which is the top.
            &[("lib", "usr/lib"), ("usr/a", "/lib/c.txt")],
            &[("usr/a", "../../../../usr/./lib//c.txt")],
            &[("a", "usr"), ("b", "/"), ("c", "usr/empty")],
            // The system makes these.
            &[("log", "/dev/stdout"), ("etc/mtab", "../proc/self/mounts")],
            &[
                ("fd", "/proc/self/fd"),
                ("in", "fd/0"),
                ("cpu", "/proc/cpuinfo"),
            ],
            &[("a", "/run/lock/b"), ("b", "/run/systemd/resolve/c")],
        ] {
            is_covered("a", &archive(inside));
        }
        let one = "a: has a link to something that is not in the artifact";
        for out in [
            &[("a", "/etc/ssl/certs/ca.pem")][..],
            &[("usr/a", "lib/c.txt/../../../etc/key.pem")],
            &[("a", "c.txt")],
            &[("lib", "usr/lib"), ("usr/a", "/lib/d.txt")],
            // The disk of the machine, whatever program asks.
            &[("a", "/proc/self/root/etc/key.pem")],
            &[("a", "/proc/1/root")],
            &[("a", "/proc/self"), ("b", "a/cwd/key.pem")],
            &[("a", "/proc/self/root/../etc/key.pem")],
            &[("a", "/proc/self"), ("b", "a/root/../../usr")],
            &[("a", "/proc/self/exe")],
            // Where the keys of a container are.
            &[("a", "/run/secrets/key.pem")],
            &[("run", "usr"), ("a", "/run/systemd/key.pem")],
            &[("a", "/dev/fd/3")],
            // Nothing to be seen by going around in circles.
            &[("a", "a")],
        ] {
            is_reported("a", &archive(out), one);
        }
        let many = &[("a", "b"), ("b", "a"), ("c", "../../d")];
        is_reported("a", &archive(many), "a: has 3 links");
    }
    // The two parts of a package, like the layers of an image, are one.
    let parts = [
        ("a.tar", &tar(&[("b", "/etc/c.pem")])[..]),
        ("b.tar", &tar_of("etc/c.pem")),
    ];
    is_covered("a", &ar(&parts));
    is_reported("a", &ar(&parts[..1]), "a!/a.tar: has a link");
    // The other kind, which leads to an entry of the same archive.
    let end = [0; 1024];
    let file = entry("etc/c", b'0', b"hello");
    is_covered("a", &[&file[..], &link("d", b'1', "etc/c"), &end].concat());
    let out = [&file[..], &link("etc/d", b'1', "c"), &end].concat();
    is_reported("a", &out, "a: has a link");
    // Where it leads can be in a header of its own, in two ways.
    let long = format!("/etc/{}", "c/".repeat(99));
    for head in [
        entry("x", b'K', long.as_bytes()),
        entry("x", b'x', &made::line("linkpath", &long)),
    ] {
        let there = entry(&long[1..99], b'5', b"");
        let bytes = [&head[..], &link("d", b'2', "etc"), &there, &end].concat();
        is_reported("a", &bytes, "a: has a link");
    }
}

/// What an ar archive calls its tables can be anything.
#[test]
fn every_member_of_an_ar_archive_is_read() {
    let second = tar(&[("A.class", &md5()[..])]);
    for name in ["/", "//", "/SYM64/", "__.SYMDEF"] {
        is_found("a.deb", &ar(&[(name, &second)]));
        let hidden = [&[0; 8][..], &md5()].concat();
        is_reported("a.deb", &ar(&[(name, &hidden)]), "s): ");
        is_reported("a.deb", &ar(&[(name, b"\0\0\0\x01")]), "s): ");
    }
    let tables: [(&str, &[u8]); 7] = [
        ("/", b"\0\0\0\x02\0\0\0\x08\0\0\0\x08main\0md5\0"),
        ("/", b"\0\0\0\0"),
        // The second one of Windows.
        (
            "/",
            b"\x01\0\0\0\x08\0\0\0\x02\0\0\0\x01\0\x01\0main\0md5\0",
        ),
        (
            "/SYM64/",
            b"\0\0\0\0\0\0\0\x01\0\0\0\0\0\0\0\x08main\0\0\0\0",
        ),
        (
            "__.SYMDEF",
            b"\x08\0\0\0\0\0\0\0\x08\0\0\0\x08\0\0\0main\0\0\0\0",
        ),
        ("//", b"a-long-name.o/\nanother-long-name.o/\n\n"),
        ("//", b"a-long-name.obj\0another.obj\0"),
    ];
    for (name, table) in tables {
        is_covered("a.lib", &ar(&[(name, table), ("c.txt", b"hello")]));
    }
}

/// Where the work runs out, whatever is next is named.
#[test]
fn nothing_is_dropped_where_the_work_ends() {
    let first = [cpio("c.txt", FILE, b"hello"), last()].concat();
    let whole = [first, made::gzip(&tar(&[("A.class", &md5()[..])]))].concat();
    for work in 0..6000 {
        let limits = Limits {
            work,
            ..Limits::default()
        };
        let mut detector = Cryptography::new([]);
        let answer = walk::bytes(&whole, "a", &mut [&mut detector], limits);
        let is_whole = answer["findings"].to_string().contains("MD5");
        let state = &answer["detectors"][0]["state"];
        assert!(is_whole || state != "covered", "{work}: {answer}");
    }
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
    let signature = [0xc2, 13, 4, 0, 1, 8, 0, 0, 0, 0, 0, 0, 0, 1, 1];
    let pgp = header(&[(268, 7, signature.len() as u32, &signature)]);
    let answer = scan("test.rpm", &rpm(&pgp, &none, &plain));
    assert!(
        answer["findings"].to_string().contains("RSASSA-PKCS1"),
        "{answer}"
    );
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
    for tag in [259, 266, 267, 274, 276, 278, 1002, 1005, 1006, 4711] {
        let signed = header(&[(tag, 8, 1, b"0302046e\0")]);
        is_reported("a.rpm", &rpm(&signed, &none, &plain), "(signature)/");
    }
    for tag in [276, 5090] {
        let signed = header(&[(tag, 8, 1, b"0302046e\0")]);
        is_reported("a.rpm", &rpm(&none, &signed, &plain), "(signature)/");
    }
    // Sums and sizes are no signatures.
    let sums = header(&[
        (269, 6, 1, b"da39a3ee5e6b4b0d3255bfef95601890afd80709\0"),
        (1000, 4, 1, &[0; 4]),
    ]);
    is_covered("a.rpm", &rpm(&sums, &none, &plain));
    let short = header(&[(269, 6, 1, b"da39a3ee\0")]);
    is_reported("a.rpm", &rpm(&short, &none, &plain), "malformed checksum");
    // Values that aren't there, or not all of them, and two for one tag.
    for broken in [
        placed(&[[1024, 6, 0, 1]], b"true"),
        placed(&[[1024, 8, 0, 3]], b"true\0true\0"),
        header(&[(268, 7, 65, &[7; 64])]),
        header(&[(268, 5, 9, &[7; 64])]),
        header(&[(268, 77, 1, &[7; 64])]),
        header(&[(1024, 6, 1, b"true\0"), (1024, 6, 1, b"false\0")]),
        placed(&[[1024, 6, 0x7fff_ff00, 1]], b"true\0"),
        placed(&[[268, 7, 0x7fff_fff0, 64]], b""),
        placed(&[[268, 7, 0, u32::MAX]], b"true"),
        placed(&[[1028, 4, 4, u32::MAX]], b"true"),
    ] {
        is_reported("a.rpm", &rpm(&broken, &none, &plain), "damaged");
        is_reported("a.rpm", &rpm(&none, &broken, &plain), "damaged");
    }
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
fn many_empty_lzip_members_end_somewhere() {
    assert!(is_cheap("empty.lz", &lzip(b"").repeat(50_000)).contains("too much work"));
}

/// Two names that aren't text can look the same.
#[test]
fn links_to_what_is_no_text_lead_out() {
    let changed = |mut entry: Vec<u8>, at: usize, byte: u8| {
        entry[at] = byte;
        entry[148..156].copy_from_slice(b"        ");
        let sum: u32 = entry[..512].iter().map(|byte| u32::from(*byte)).sum();
        entry[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        entry
    };
    let file = changed(entry("x.pem", b'0', b"hello"), 0, 0xff);
    let link = changed(link("a", b'2', "x.pem"), 157, 0xfe);
    is_reported("a", &[file, link, vec![0; 1024]].concat(), "a: has a link");
}

#[test]
fn small_packages_cannot_ask_for_much() {
    // Entries, and scripts, that are all empty.
    let entries = cpio("a", FILE, b"").repeat(500_000);
    is_cheap("entries.cpio.xz", &xz(&entries));
    let store = vec![0; 1 << 20];
    let scripts = header(&[(1065, 8, 1 << 20, &store), (5066, 8, u32::MAX, &store)]);
    is_cheap("scripts.rpm", &rpm(&header(&[]), &scripts, &last()));
    // All at the same place, which makes millions of a few bytes.
    let store = [&b"cpio\0"[..], &b"A\0".repeat(1_000_000)].concat();
    let tags = [
        1023, 1024, 1025, 1026, 1065, 1079, 1151, 1152, 5066, 5076, 5103, 5104,
    ];
    let scripts = placed(&tags.map(|tag| [tag, 8, 5, 1_000_000]), &store);
    let scripts = made::gzip(&rpm(&header(&[]), &scripts, &last()));
    assert!(is_cheap("shared.rpm.gz", &scripts).contains("limit"));
    let signatures: Vec<_> = (2000..60_000).map(|tag| [tag, 8, 5, 1_000_000]).collect();
    let signatures = placed(&signatures, &store);
    is_cheap(
        "signed.rpm.gz",
        &made::gzip(&rpm(&signatures, &header(&[]), &last())),
    );
    // Links that lead around in circles, or from one to the next.
    let circles = (0..200_000).map(|n| cpio(&n.to_string(), LINK, (n + 1).to_string().as_bytes()));
    let circles: Vec<u8> = circles.flatten().chain(last()).collect();
    is_cheap("circles.cpio.gz", &made::gzip(&circles));
    let deep = cpio(&"a/".repeat(2000), 0o040_755, b"").repeat(10_000);
    is_cheap("deep.cpio.gz", &made::gzip(&deep));
    // Names with many steps: longer than any system opens, and as long as that.
    let folder = |name: &str| {
        let head = entry("x", b'x', &made::line("path", name));
        [head, entry("x", b'5', b"")].concat()
    };
    let long = folder(&"a/".repeat(450_000)).repeat(1_100);
    is_cheap("long.tar.gz", &made::gzip(&long));
    // With more in it that isn't packed, more may be done.
    let padding = entry("padding", b'0', &vec![1; 50 << 20]);
    for name in ["a/".repeat(2_000), "a/".repeat(126)] {
        let long = folder(&name).repeat(400_000);
        let packed = entry("long.gz", b'0', &made::gzip(&long));
        is_cheap("padded.tar", &[&padding[..], &packed, &[0; 1024]].concat());
    }
    // As many folders as there can be, each in many others.
    let names = (0..1_000_000).map(|n| cpio(&format!("{}{n}", "p/".repeat(127)), 0o040_755, b""));
    let many = made::gzip(&names.flatten().collect::<Vec<u8>>());
    is_cheap("many.cpio.gz", &many);
    let many = [
        &padding[..],
        &entry("many.gz", b'0', &many).repeat(7),
        &[0; 1024],
    ]
    .concat();
    is_cheap("many.tar", &many);
    // Many streams with nothing in them.
    for (name, pack) in [
        ("gz", made::gzip as Pack),
        ("xz", xz),
        ("lz", lzip),
        ("lzma", lzma),
        ("lz4", |_| lz4(&[])),
    ] {
        let empty = pack(b"");
        is_cheap(
            &format!("empty.{name}"),
            &empty.repeat((4 << 20) / empty.len()),
        );
    }
    // Headers that say they are larger than the file.
    let mut large = rpm(&header(&[]), &header(&[]), b"");
    large[104..112].copy_from_slice(&[0, 0, 0xff, 0xff, 3, 0xff, 0xff, 0xff]);
    assert!(is_cheap("large.rpm", &large).contains("damaged"));
}

/// The same jar has the same digest in every package, which is how its own bill is
/// found.
#[test]
fn what_is_in_a_package_has_its_digest() {
    for name in [
        "planted.deb",
        "planted.rpm",
        "planted.apk",
        "planted.pkg.tar.zst",
        "initrd.img",
    ] {
        packs::knows_what_is_inside(&packs::scan(name, &built(name)));
    }
}

#[test]
fn package_checksums_name_their_fields_without_printing_digest_values() {
    let digest = "0123456789abcdef".repeat(2);
    let names = format!("{digest}  etc/config\n");
    let control = gzip(&tar(&[("./md5sums", names.as_bytes())]));
    let deb = ar(&[("debian-binary", b"2.0\n"), ("control.tar.gz", &control)]);
    let arch = format!("#mtree\n./a type=file md5digest={digest} sha256digest={digest}{digest}\n");
    let arch = tar(&[(".MTREE", &gzip(arch.as_bytes()))]);
    let apk = [
        entry(
            "pax",
            b'x',
            &made::line("APK-TOOLS.checksum.SHA1", &"1".repeat(40)),
        ),
        entry("usr/a", b'0', b"hello"),
        END.to_vec(),
    ]
    .concat();
    let check = |name: &str, data: &[u8], algorithm: &str, field: &str| {
        let answer = scan(name, data);
        let items = answer["findings"]["cryptography"].as_array().unwrap();
        assert!(
            items
                .iter()
                .any(|i| i["name"] == algorithm && i["occurrences"].to_string().contains(field)),
            "{answer}"
        );
        assert!(!answer.to_string().contains(&digest));
    };
    check("a.deb", &deb, "MD5", "damage detection only");
    check("a.pkg.tar", &arch, "MD5", ".MTREE");
    check("a.pkg.tar", &arch, "SHA-256", "sha256digest");
    check(
        "a.apk",
        &gzip(&apk),
        "SHA-1",
        "usr/a (attribute APK-TOOLS.checksum.SHA1)",
    );
    for field in [
        "SHA256HEADER",
        "FILEDIGESTS",
        "PAYLOADDIGEST",
        "PAYLOADDIGESTALT",
    ] {
        check("a.rpm", &built("planted.rpm"), "SHA-256", field);
    }
    let bad = header(&[(1035, 8, 1, b"bad\0")]);
    is_reported("a.rpm", &rpm(&header(&[]), &bad, &last()), "FILEDIGESTS");
    is_reported(
        "a.pkg.tar",
        &tar(&[(".MTREE", b"#mtree\n./a sha256digest=bad\n")]),
        "checksum",
    );
}

#[test]
fn ima_and_evm_hashes_are_read_from_binary_attributes() {
    let headers = [
        made::line(
            "SCHILY.xattr.security.ima",
            &format!("\x01{}", "a".repeat(20)),
        ),
        made::line(
            "LIBARCHIVE.xattr.security.ima",
            "BAQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA==",
        ),
        made::line(
            "SCHILY.xattr.security.evm",
            &format!("\x02{}", "c".repeat(20)),
        ),
    ]
    .concat();
    let data = [
        entry("pax", b'x', &headers),
        entry("etc/a", b'0', b"hello"),
        END.to_vec(),
    ]
    .concat();
    let answer = scan("a.tar", &data);
    for (name, field) in [
        ("SHA-1", "security.ima"),
        ("SHA-256", "security.ima"),
        ("HMAC-SHA-1", "security.evm"),
    ] {
        assert!(
            answer["findings"]["cryptography"]
                .as_array()
                .unwrap()
                .iter()
                .any(|i| i["name"] == name && i["occurrences"].to_string().contains(field)),
            "{answer}"
        );
    }
}

#[test]
fn ima_type_four_reports_the_named_digest_only_at_its_declared_length() {
    // Linux v6.12 include/uapi/linux/hash_info.h and crypto/hash_info.c
    // give the IDs, kernel names and widths. crypto/wp512.c and v4.19 crypto/tgr192.c
    // define truncated outputs. crypto/streebog_generic.c uses GOST R 34.11-2012.
    let known = [
        ("MD4", 16),
        ("MD5", 16),
        ("SHA-1", 20),
        ("RIPEMD-160", 20),
        ("SHA-256", 32),
        ("SHA-384", 48),
        ("SHA-512", 64),
        ("SHA-224", 28),
        ("RIPEMD-128", 16),
        ("RIPEMD-256", 32),
        ("RIPEMD-320", 40),
        ("Whirlpool (truncated to 256 bits)", 32),
        ("Whirlpool (truncated to 384 bits)", 48),
        ("Whirlpool", 64),
        ("Tiger (truncated to 128 bits)", 16),
        ("Tiger (truncated to 160 bits)", 20),
        ("Tiger", 24),
        ("SM3", 32),
        ("GOST R 34.11-2012-256", 32),
        ("GOST R 34.11-2012-512", 64),
        ("SHA3-256", 32),
        ("SHA3-384", 48),
        ("SHA3-512", 64),
    ];
    let archive = |id: u8, size| {
        let value = format!("\x04{}{}", char::from(id), "a".repeat(size));
        let ima = made::line("SCHILY.xattr.security.ima", &value);
        [entry("x", b'x', &ima), tar(&[("app", b"")])].concat()
    };
    for (id, (name, size)) in known.into_iter().enumerate() {
        let id = id as u8;
        let answer = scan("a.tar", &archive(id, size));
        let findings = answer["findings"]["cryptography"].as_array().unwrap();
        assert!(
            findings.iter().any(|item| item["name"] == name
                && item["occurrences"]
                    .to_string()
                    .contains("app (attribute security.ima)")),
            "{name}: {answer}"
        );
        for wrong in [size - 1, size + 1] {
            let answer = scan("a.tar", &archive(id, wrong));
            assert!(
                !answer["findings"].to_string().contains("security.ima"),
                "{name}: {answer}"
            );
            // Beyond the maximum digest length the attribute still goes
            // through ordinary file detection, which reports its own reason.
            let reason = if wrong > 64 {
                "its format is not known"
            } else {
                "checksum"
            };
            assert!(unread(&answer).contains(reason), "{name}: {answer}");
        }
    }
    is_reported("a.tar", &archive(127, 32), "checksum");
}
