//! File systems, disks and Linux apps: each in all of its forms, and ones that are
//! broken or made to fool or exhaust what reads them.

#[allow(dead_code)]
mod made;
#[allow(dead_code)]
mod packs;

use oyzu_cbom::{
    crypto::Cryptography,
    walk::{self, Limits},
};
use packs::{built, is_cheap, is_reported, scan, survives, unread};
use sha2::{Digest, Sha256};
use std::{fs, io::Read, path::Path};

/// One of those that `tests/corpus/images.sh` writes.
fn image(name: &str) -> Vec<u8> {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/images");
    let packed = fs::read(folder.join(format!("{name}.zst"))).unwrap();
    let mut bytes = Vec::new();
    let mut decoder = ruzstd::decoding::StreamingDecoder::new(&packed[..]).unwrap();
    decoder.read_to_end(&mut bytes).unwrap();
    bytes
}

/// Each has the same three files on every one of its parts.
const FORMS: [(&str, usize); 23] = [
    ("gzip.squashfs", 1),
    ("lzma.squashfs", 1),
    ("lzo.squashfs", 1),
    ("lz4.squashfs", 1),
    ("plain.squashfs", 1),
    ("ext2.img", 1),
    ("ext4.img", 1),
    ("ext4-inline.img", 1),
    ("fat12.img", 1),
    ("fat16.img", 1),
    ("fat32.img", 1),
    ("joliet.iso", 1),
    ("round.img", 1),
    ("mbr.img", 3),
    ("zstd.qcow2", 3),
    ("plain.qcow2", 3),
    ("sparse.vmdk", 3),
    ("dynamic.vhd", 3),
    ("fixed.vhd", 3),
    ("dynamic.vhdx", 3),
    ("dynamic.vdi", 3),
    ("footer.vmdk", 3),
    ("large-sectors.img", 2),
];

fn form(name: &str) -> Vec<u8> {
    match name {
        "footer.vmdk" => footer(),
        "large-sectors.img" => large_sectors(),
        _ => image(name),
    }
}

/// VMware writes the place of the table to the end if it can't go back.
fn footer() -> Vec<u8> {
    let mut disk = built("planted.vmdk");
    let head = disk[..512].to_vec();
    disk[56..64].fill(0xff);
    disk.extend([&head[..], &[0; 512]].concat());
    disk
}

/// The table of parts in the sizes of disks that have sectors of 4096 bytes.
fn large_sectors() -> Vec<u8> {
    const SECTOR: usize = 4096;
    let parts = [image("ext4.img"), image("lzo.squashfs")];
    let mut disk = vec![0; 16 * SECTOR];
    disk[SECTOR..SECTOR + 8].copy_from_slice(b"EFI PART");
    disk[SECTOR + 72] = 2;
    disk[SECTOR + 80] = 128;
    disk[SECTOR + 84] = 128;
    for (index, part) in parts.iter().enumerate() {
        let first = disk.len() / SECTOR;
        disk.extend(part);
        disk.resize(disk.len().next_multiple_of(SECTOR), 0);
        let last = disk.len() / SECTOR - 1;
        let entry = 2 * SECTOR + 128 * index;
        disk[entry] = 1;
        disk[entry + 32..entry + 40].copy_from_slice(&(first as u64).to_le_bytes());
        disk[entry + 40..entry + 48].copy_from_slice(&(last as u64).to_le_bytes());
    }
    disk
}

#[test]
fn every_form_of_an_image_is_read() {
    let findings =
        |answer: &serde_json::Value| answer["findings"]["cryptography"].as_array().unwrap().len();
    let expected = findings(&scan("a", &built("planted.snap")));
    assert!(expected > 30);
    for (name, parts) in FORMS {
        let answer = scan(name, &form(name));
        assert_eq!(findings(&answer), expected, "{name}: {answer}");
        let text = answer["findings"].to_string();
        for file in ["app.jar", "Planted.dll", "cert.pem"] {
            for part in 1..=parts {
                let part = match parts {
                    1 => String::new(),
                    _ => format!("(partition {part})!/"),
                };
                let from = text.split('"').filter(|place| place.contains(&part));
                assert!(
                    from.clone().any(|place| place.contains(file)),
                    "{name} {part}"
                );
            }
        }
        assert!(!unread(&answer).contains("damaged"), "{name}: {answer}");
        packs::knows_what_is_inside(&answer);
    }
}

/// An image is read in place, and still has the digest of the whole file.
#[test]
fn an_image_has_its_digest() {
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join("images-in-a-folder");
    let _ = fs::remove_dir_all(&folder);
    fs::create_dir_all(&folder).unwrap();
    let names = ["planted.iso", "planted.qcow2", "planted.AppImage"];
    let digest = |bytes: &[u8]| -> String {
        let digest = Sha256::digest(bytes);
        digest.iter().map(|byte| format!("{byte:02x}")).collect()
    };
    let files = names.map(built);
    for (name, bytes) in names.iter().zip(&files) {
        fs::write(folder.join(name), bytes).unwrap();
    }
    let on_disk = {
        let mut detector = Cryptography::new([]);
        walk::artifact(&folder, "a", &mut [&mut detector], Limits::default())
    };
    let packed = names.iter().zip(&files);
    let packed: Vec<_> = packed.map(|(name, all)| (*name, &all[..])).collect();
    let in_a_zip = scan("a", &made::zip(&packed));
    for (answer, between) in [(on_disk, "/"), (in_a_zip, "!/")] {
        packs::knows_what_is_inside(&answer);
        for name in names {
            let path = format!("a{between}{name}");
            let mut all = answer["containers"].as_array().unwrap().iter();
            let one = all.find(|one| one["path"] == path.as_str());
            let one = one.unwrap_or_else(|| panic!("{path}: {answer}"));
            assert_eq!(one["sha256"], digest(&built(name)).as_str(), "{path}");
        }
    }
}

/// Where a link leads is written in a different way in each.
#[test]
fn links_are_followed_in_every_file_system() {
    for kind in ["squashfs", "ext2", "ext4", "iso", "flatpak"] {
        let name = format!("links.{kind}");
        let reason = format!("{name}: has a link to something that is not in the artifact");
        is_reported(&name, &image(&name), &reason);
    }
}

/// Java opens a jar from its end, whatever is in front of it.
#[test]
fn a_jar_behind_an_image_is_read() {
    let jar = made::zip(&[("A.class", &made::md5())]);
    let clean = |bytes: &[u8]| {
        let answer = scan("a", bytes)["findings"].to_string();
        answer.matches("A.class").count()
    };
    for (name, _) in FORMS {
        let bytes = [form(name), jar.clone()].concat();
        assert!(clean(&form(name)) == 0 && clean(&bytes) > 0, "{name}");
    }
    for name in ["planted.iso", "planted.vmdk", "planted.AppImage"] {
        assert!(clean(&[built(name), jar.clone()].concat()) > 0, "{name}");
    }
    // The first blocks belong to nobody.
    let mut disk = image("ext2.img");
    disk[..jar.len()].copy_from_slice(&jar);
    assert!(clean(&disk) > 0);
}

#[test]
fn damaged_file_systems() {
    for name in [
        "gzip.squashfs",
        "ext2.img",
        "ext4-inline.img",
        "fat12.img",
        "joliet.iso",
    ] {
        survives(name, &image(name), 300);
    }
}

#[test]
fn damaged_disks() {
    for name in [
        "mbr.img",
        "zstd.qcow2",
        "sparse.vmdk",
        "dynamic.vhd",
        "dynamic.vdi",
    ] {
        survives(name, &image(name), 100);
    }
    survives("a.vmdk", &footer(), 100);
}

#[test]
fn damaged_apps() {
    for name in [
        "planted.AppImage",
        "planted.snap",
        "planted.flatpak",
        "planted.iso",
    ] {
        survives(name, &built(name), 300);
    }
}

#[test]
fn what_cannot_be_read_is_named() {
    let with = |size: usize, marks: &[(usize, &[u8])]| {
        let mut disk = vec![0; size];
        for (at, mark) in marks {
            disk[*at..at + mark.len()].copy_from_slice(mark);
        }
        disk
    };
    for (at, mark, reason) in [
        (0, &b"XFSB"[..], "XFS"),
        (65_600, b"_BHRfS_M", "Btrfs"),
        (1024, b"\xe2\xe1\xf5\xe0", "EROFS"),
        (3, b"NTFS    ", "NTFS"),
        (3, b"-FVE-FS-", "BitLocker"),
        (0, b"LUKS\xba\xbe", "LUKS"),
        (512, b"LABELONE", "volume group"),
    ] {
        is_reported("a.img", &with(1 << 17, &[(at, mark)]), reason);
    }
    // One that builds on another image, and one that is encrypted.
    let mut based = image("plain.qcow2");
    based[8..16].copy_from_slice(&512_u64.to_be_bytes());
    is_reported("a.qcow2", &based, "another image");
    let mut locked = image("plain.qcow2");
    locked[35] = 1;
    is_reported("a.qcow2", &locked, "encrypted");
    let mut newer = image("zstd.qcow2");
    newer[79] |= 16;
    is_reported("a.qcow2", &newer, "form of disk image");
    // A file system whose journal still has to be played.
    let mut dirty = image("ext4.img");
    dirty[1024 + 96] |= 4;
    is_reported("a.img", &dirty, "journal");
}

/// What a part of a flatpak says goes with it, and nothing of it may be left out.
#[test]
fn a_flatpak_that_lacks_a_file_says_so() {
    let whole = built("planted.flatpak");
    let at = whole.windows(6).position(|w| w == b"\xfd7zXZ\0").unwrap();
    let mut broken = whole.clone();
    broken[at + 200] ^= 0x55;
    is_reported("a.flatpak", &broken, "damaged");
}

fn part(kind: u8, start: u32, size: u32) -> Vec<u8> {
    let mut entry = vec![0, 0, 0, 0, kind, 0, 0, 0];
    entry.extend(start.to_le_bytes());
    entry.extend(size.to_le_bytes());
    entry
}

#[test]
fn small_disks_cannot_ask_for_much() {
    // A chain of parts that comes back to where it was.
    let mut ring = vec![0; 1 << 16];
    ring[446..462].copy_from_slice(&part(5, 1, 100));
    for (at, next) in [(1, 1), (2, 1)] {
        let rows = [part(0x83, 1, 4), part(5, next, 9)].concat();
        ring[at * 512 + 446..at * 512 + 478].copy_from_slice(&rows);
        ring[at * 512 + 510..at * 512 + 512].copy_from_slice(&[0x55, 0xaa]);
    }
    ring[510..512].copy_from_slice(&[0x55, 0xaa]);
    is_cheap("ring.img", &ring);

    // Every part is the whole disk again.
    let mut same = large_sectors();
    let last = (same.len() / 4096) as u64 - 1;
    same[4096 + 80..4096 + 84].copy_from_slice(&224_u32.to_le_bytes());
    for index in 0..224 {
        let entry = 2 * 4096 + 128 * index;
        same[entry] = 1;
        same[entry + 32..entry + 40].copy_from_slice(&0_u64.to_le_bytes());
        same[entry + 40..entry + 48].copy_from_slice(&last.to_le_bytes());
    }
    assert!(is_cheap("same.img", &same).contains("past the limit"));

    // Files with far more in them than the image has, all of it zeros.
    for name in ["hole.squashfs", "hole.img"] {
        assert!(is_cheap(name, &image(name)).contains("too large"));
    }
    is_cheap("many.squashfs", &image("many.squashfs"));
}

/// Tables that point to the same packed piece, whatever is asked for.
#[test]
fn small_machines_cannot_ask_for_much() {
    let mut disk = image("zstd.qcow2");
    let big = |disk: &[u8], at: usize| {
        u64::from_be_bytes(disk[at..at + 8].try_into().unwrap()) & 0x00ff_ffff_ffff_fe00
    };
    let first = big(&disk, 40) as usize;
    let second = big(&disk, first) as usize;
    let entry: [u8; 8] = disk[second..second + 8].try_into().unwrap();
    for at in (second..second + (1 << 16)).step_by(8) {
        disk[at..at + 8].copy_from_slice(&entry);
    }
    // As large as one can be, with the same table for all of it.
    let table = disk[first..first + 8].to_vec();
    let start = disk.len().next_multiple_of(1 << 16);
    disk.resize(start, 0);
    disk.extend(table.repeat(1 << 16));
    disk[24..32].copy_from_slice(&(1_u64 << 45).to_be_bytes());
    disk[36..40].copy_from_slice(&(1_u32 << 16).to_be_bytes());
    disk[40..48].copy_from_slice(&(start as u64).to_be_bytes());
    is_cheap("same.qcow2", &disk);
}
