//! File systems, disks and Linux apps: each in all of its forms, and ones that are
//! broken or made to fool or exhaust what reads them.

#[allow(dead_code)]
mod made;
#[allow(dead_code)]
mod packs;

use oyzu_cbom::{
    crypto::Cryptography,
    walk::{self, Limits},
    Detector, File, Look, Outcome, State,
};
use packs::{built, image, is_cheap, is_reported, scan, survives, unread};
use sha2::{Digest, Sha256};
use std::{fs, io::Write, path::Path};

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
        // Everything in it has a name of its own.
        for left in ["(unused)", "(outside", "(behind"] {
            assert!(!unread(&answer).contains(left), "{name}: {answer}");
        }
        packs::knows_what_is_inside(&answer);
    }
}

fn digest(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

/// An image is read in place, and still has the digest of the whole file.
#[test]
fn an_image_has_its_digest() {
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("images-in-a-folder-{}", std::process::id()));
    let _ = fs::remove_dir_all(&folder);
    fs::create_dir_all(&folder).unwrap();
    let names = ["planted.iso", "planted.qcow2", "planted.AppImage"];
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
    fs::remove_dir_all(folder).unwrap();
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
    assert!(is_cheap("same.img", &same).contains("where the whole disk does"));

    // Files with far more in them than the image has, all of it zeros.
    for name in ["hole.squashfs", "hole.img"] {
        assert!(is_cheap(name, &image(name)).contains("too large"));
    }
    is_cheap("many.squashfs", &image("many.squashfs"));
    is_cheap("shared.ext4", &image("shared.ext4"));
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

const CERTIFICATE: &[u8] = include_bytes!("corpus/cert.pem");

/// The certificate is found, and at this place.
fn has_certificate(name: &str, bytes: &[u8], place: &str) {
    let answer = scan(name, bytes);
    let found = answer["findings"].to_string();
    assert!(found.contains("rsa.example"), "{name}: {answer}");
    assert!(found.contains(place), "{name}: {answer}");
}

fn position(bytes: &[u8], wanted: &[u8]) -> usize {
    let mut all = bytes.windows(wanted.len());
    all.position(|window| window == wanted).unwrap()
}

/// Writes to an image as soon as the first file in it is read.
struct Meddler<'a>(&'a Path, usize);

impl Detector for Meddler<'_> {
    fn name(&self) -> &'static str {
        "meddler"
    }
    fn version(&self) -> &'static str {
        "1"
    }
    fn covers(&self) -> &'static [&'static str] {
        &[]
    }
    fn begin(&mut self) {}
    fn file(&mut self, _: &File) -> Look {
        self.1 += 1;
        if self.1 == 1 {
            #[cfg(not(windows))]
            {
                let mut bytes = fs::read(self.0).unwrap();
                *bytes.last_mut().unwrap() ^= 1;
                fs::write(self.0, bytes).unwrap();
            }
            #[cfg(windows)]
            {
                use std::{os::windows::fs::OpenOptionsExt, time::Duration};

                assert_writes_denied(self.0);
                // The reader denies writes to the data but allows metadata access.
                const FILE_WRITE_ATTRIBUTES: u32 = 0x100;
                let file = fs::OpenOptions::new()
                    .access_mode(FILE_WRITE_ATTRIBUTES)
                    .open(self.0)
                    .unwrap();
                let time = fs::metadata(self.0).unwrap().modified().unwrap();
                file.set_modified(time - Duration::from_secs(60)).unwrap();
            }
        }
        Ok(())
    }
    fn unread(&mut self, _: &str, _: &str) {}
    fn finish(&mut self) -> Outcome {
        Outcome {
            state: State::Covered,
            reason: None,
            parts: Vec::new(),
            findings: Vec::new(),
        }
    }
}

/// Exercise the CLI's fallback digest for a plain file and the in-place
/// digest of a folder image. Neither may open around a conflicting writer.
#[test]
fn the_cli_reads_and_hashes_a_file_and_a_folder_image() {
    let root =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("cli-handles-{}", std::process::id()));
    let folder = root.join("folder");
    fs::create_dir_all(&folder).unwrap();
    let file = root.join("hash.py");
    let source = b"import hashlib\nhashlib.sha256(b'example')\n";
    fs::write(&file, source).unwrap();
    let path = folder.join("app.iso");
    let iso = built("planted.iso");
    fs::write(&path, &iso).unwrap();
    let scan = |input: &Path| {
        std::process::Command::new(env!("CARGO_BIN_EXE_oyzu-cbom"))
            .arg("scan")
            .arg(input)
            .output()
            .unwrap()
    };
    let report = |input: &Path| {
        let output = scan(input);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        serde_json::from_slice::<serde_json::Value>(&output.stdout).unwrap()
    };

    #[cfg(windows)]
    {
        // The writers share reads. It is the scanner's own sharing mode
        // that must refuse to coexist with them.
        let writer = |p: &Path| fs::OpenOptions::new().write(true).open(p).unwrap();
        let _file = writer(&file);
        let _image = writer(&path);
        let blocked = scan(&file);
        assert!(!blocked.status.success());
        assert!(blocked.stdout.is_empty());
        assert!(String::from_utf8_lossy(&blocked.stderr).contains("os error 32"));
        let blocked = report(&folder);
        let artifact = &blocked["components"][0];
        assert!(artifact["properties"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["name"] == "oyzu-cbom:unread-path" && p["value"] == "folder/app.iso"));
        assert!(artifact["components"].is_null());
    }

    let single = report(&file);
    let hash = |bytes: &[u8]| {
        serde_json::json!([{
            "alg": "SHA-256", "content": digest(bytes)
        }])
    };
    assert_eq!(single["components"][0]["hashes"], hash(source));
    assert!(single["components"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["name"] == "SHA-256" && c["type"] == "cryptographic-asset"));
    let tree = report(&folder);
    let image = &tree["components"][0]["components"][0];
    assert_eq!(image["name"], "folder/app.iso");
    assert_eq!(image["hashes"], hash(&iso));
    assert!(image.to_string().contains("Planted.dll"));
    fs::remove_dir_all(root).unwrap();
}

#[cfg(windows)]
fn assert_writes_denied(path: &Path) {
    let error = fs::OpenOptions::new().write(true).open(path).unwrap_err();
    const ERROR_SHARING_VIOLATION: i32 = 32;
    assert_eq!(error.raw_os_error(), Some(ERROR_SHARING_VIOLATION));
}

#[cfg(windows)]
#[test]
fn a_single_file_stays_read_only_until_its_digest_is_made() {
    use std::io::{Read, Seek};
    let path =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("held-{}.txt", std::process::id()));
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(&path, b"one file").unwrap();
    let mut input = walk::open(&path).unwrap();
    assert_writes_denied(&path);
    let mut detector = Cryptography::new([]);
    walk::opened(
        &input,
        &path,
        "a.txt",
        &mut detector,
        Limits::default(),
        false,
        None,
    );
    assert_writes_denied(&path);
    input.rewind().unwrap();
    let mut bytes = Vec::new();
    input.read_to_end(&mut bytes).unwrap();
    assert_eq!(bytes, b"one file");
    drop(input);
    fs::write(&path, b"changed").unwrap();
    fs::remove_file(path).unwrap();
}

#[test]
fn an_image_that_changes_has_no_digest() {
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("image-that-changes-{}", std::process::id()));
    let _ = fs::remove_dir_all(&folder);
    fs::create_dir_all(&folder).unwrap();
    let path = folder.join("a.iso");
    let bytes = built("planted.iso");
    fs::write(&path, &bytes).unwrap();
    #[cfg(windows)]
    let before = fs::metadata(&path).unwrap().modified().unwrap();
    let mut detector = Cryptography::new([]);
    let mut meddler = Meddler(&path, 0);
    let mut both: [&mut dyn Detector; 2] = [&mut meddler, &mut detector];
    let answer = walk::artifact(&folder, "a", &mut both, Limits::default());
    #[cfg(not(windows))]
    assert_ne!(fs::read(&path).unwrap(), bytes);
    #[cfg(windows)]
    assert_ne!(fs::metadata(&path).unwrap().modified().unwrap(), before);
    let mut said = answer["detectors"].as_array().unwrap().iter();
    let reason = "a/a.iso: changed while it was read";
    assert!(
        said.any(|one| one["parts"].to_string().contains(reason)),
        "{answer}"
    );
    let mut all = answer["containers"].as_array().unwrap().iter();
    assert!(!all.any(|one| one["path"] == "a/a.iso"), "{answer}");
    fs::remove_dir_all(folder).unwrap();
}

/// A CD keeps folders that are too deep elsewhere, and marks both places. The marks
/// can also stand where they mean nothing.
#[test]
fn a_cd_cannot_hide_a_file() {
    let deep = image("deep.iso");
    let place = "a.iso!/1/2/3/4/5/6/7/8/9/10/cert.pem";
    has_certificate("a.iso", &deep, place);
    let mut lost = deep.clone();
    let at = position(&lost, b"CL\x0c\x01");
    lost[at] = b'X';
    has_certificate("a.iso", &lost, "cert.pem");
    let field = position(&deep, b"cert.pem");
    let field = field + position(&deep[field..], b"TF");
    for mark in [b"RE", b"CL"] {
        let mut marked = deep.clone();
        marked[field..field + 2].copy_from_slice(mark);
        // To the first folder, which is one.
        marked[field + 4..field + 8].copy_from_slice(&deep[16 * 2048 + 158..][..4]);
        has_certificate("a.iso", &marked, place);
    }
    let mut more = deep;
    more[field..field + 2].copy_from_slice(b"AL");
    is_reported(
        "a.iso",
        &more,
        "cert.pem (attributes): are extended attributes",
    );
}

/// The text in it about the disk, in other words.
fn told(text: &str, sectors: usize) -> Vec<u8> {
    let mut disk = image("sparse.vmdk");
    disk.resize(disk.len().next_multiple_of(512), 0);
    let start = disk.len();
    disk[28..36].copy_from_slice(&(start as u64 / 512).to_le_bytes());
    disk[36..44].copy_from_slice(&(sectors as u64).to_le_bytes());
    disk.extend(text.as_bytes());
    disk.resize(start + 512 * sectors, 0);
    disk
}

#[test]
fn a_disk_that_needs_another_file_says_so() {
    let based = "is only what changed since another image";
    let whole = "parentCID=ffffffff\nRW 100 SPARSE \"a.vmdk\"\n";
    let answer = scan("a.vmdk", &told(whole, 1));
    assert!(!unread(&answer).contains("(disk)"), "{answer}");
    for (text, sectors, reason) in [
        ("parentCID=abcdef01\n", 1, based),
        ("parentCID=abcdef01\n", 257, based),
        ("# parentCID=ffffffff\nparentCID=abcdef01\n", 1, based),
        ("parentCID = abcdef01\r\n", 1, based),
        ("parentCID=ffffffff\nparentFileNameHint=\"/a\"\n", 1, based),
        ("#parentFileNameHint=\"/a\"\n", 1, based),
        ("ddb.parentFileNameHint=\"/a\"\n", 1, based),
        ("ddb.comment = parentFileNameHint=\"/a\"\n", 1, based),
        ("CID=1 parentFileNameHint=\"/a\"\n", 1, based),
        ("CID=1 parentCID=abcdef01\n", 1, based),
        (whole, 2049, "described at such length"),
    ] {
        is_reported("a.vmdk", &told(text, sectors), reason);
    }
    for more in ["RW 9 FLAT \"/etc/a\" 0\n", "RW 1 SPARSE \"b\"\n"] {
        let text = [whole, more].concat();
        is_reported("a.vmdk", &told(&text, 1), "only in part in this file");
    }
    let large = whole.replace("100", "10000000");
    is_reported("a.vmdk", &told(&large, 1), "only in part in this file");
}

#[test]
fn a_vhdx_uses_the_newest_header_with_a_valid_sum_in_either_slot() {
    let name = "dynamic.vhdx";
    let mut disk = image(name);
    let expected = scan(name, &disk)["findings"].clone();
    assert!(expected.to_string().contains("cert.pem"));

    // Give the newer header a pending log and a matching CRC-32C. The log
    // must stop a read only while that header is valid (MS-VHDX 2.2.2).
    let first = 64 << 10;
    let second = 128 << 10;
    let header = &mut disk[second..second + 4096];
    header[48] = 1;
    header[4..8].fill(0);
    let mut sum = u32::MAX;
    for &byte in header.iter() {
        sum ^= u32::from(byte);
        for _ in 0..8 {
            sum = (sum >> 1) ^ if sum & 1 == 1 { 0x82f6_3b78 } else { 0 };
        }
    }
    header[4..8].copy_from_slice(&(!sum).to_le_bytes());
    for newest in [second, first] {
        is_reported(name, &disk, "changes that were not written");
        disk[newest + 4] ^= 1;
        assert_eq!(scan(name, &disk)["findings"], expected);
        disk[newest + 4] ^= 1;
        let (left, right) = disk.split_at_mut(second);
        left[first..first + 4096].swap_with_slice(&mut right[..4096]);
    }
}

#[test]
fn a_vhdx_requires_a_unique_current_header() {
    let name = "dynamic.vhdx";
    let mut disk = image(name);
    // Both checksums still match, but neither sequence number is greater.
    disk.copy_within((64 << 10)..(68 << 10), 128 << 10);
    is_reported(name, &disk, "damaged");
    // A tie with an invalid header does not disqualify the good one.
    disk[(64 << 10) + 4] ^= 1;
    assert!(scan(name, &disk)["findings"]
        .to_string()
        .contains("cert.pem"));
}

#[test]
fn a_vhdx_rejects_two_damaged_headers() {
    let name = "dynamic.vhdx";
    let mut disk = image(name);
    let expected = scan(name, &disk)["findings"].clone();
    assert!(expected.to_string().contains("cert.pem"));

    // Make the newest header claim that it has pending changes.
    disk[(128 << 10) + 48] = 1;
    assert_eq!(scan(name, &disk)["findings"], expected);
    // Even the last byte of the other header is covered by its sum.
    disk[(68 << 10) - 1] ^= 1;
    is_reported(name, &disk, "damaged");
}

#[test]
fn a_vhdx_uses_the_region_table_copy_only_if_its_sum_checks() {
    let name = "dynamic.vhdx";
    let mut disk = image(name);
    let expected = scan(name, &disk)["findings"].clone();
    assert!(expected.to_string().contains("cert.pem"));
    // Leave the signature intact but move the allocation table.
    disk[(192 << 10) + 34] ^= 0x20;
    assert_eq!(scan(name, &disk)["findings"], expected);
    disk[(320 << 10) - 1] ^= 1;
    is_reported(name, &disk, "damaged");
}

/// What a disk was before, and what its tables don't lead to.
#[test]
fn a_disk_cannot_hide_a_file() {
    has_certificate("a.qcow2", &image("snapshot.qcow2"), "(snapshot 1)!/1/2/3");
    let mut stopped = image("snapshot.qcow2");
    let at = u64::from_be_bytes(stopped[64..72].try_into().unwrap()) as usize;
    stopped[at + 35] = 1;
    is_reported("a.qcow2", &stopped, "(snapshot 1): has the memory");
    for name in [
        "plain.qcow2",
        "zstd.qcow2",
        "sparse.vmdk",
        "footer.vmdk",
        "dynamic.vhd",
        "dynamic.vhdx",
        "dynamic.vdi",
    ] {
        let mut disk = form(name);
        disk.resize(disk.len().next_multiple_of(1 << 16), 0);
        let behind = [&disk[..], CERTIFICATE].concat();
        if name != "footer.vmdk" {
            has_certificate(name, &behind, "!/(behind the end)");
        }
    }
    // A piece that nothing leads to any more, with others behind it.
    let mut lost = image("zstd.qcow2");
    let end = lost.len().next_multiple_of(1 << 16);
    lost.resize(end, 0);
    let table = u64::from_be_bytes(lost[40..48].try_into().unwrap()) as usize;
    let copy = lost[table..table + 8].to_vec();
    lost.extend(CERTIFICATE);
    lost.resize(end + (1 << 16), 0);
    lost.extend(copy);
    lost.resize(end + (2 << 16), 0);
    lost[40..48].copy_from_slice(&(end as u64 + (1 << 16)).to_be_bytes());
    has_certificate("a.qcow2", &lost, "!/(unused)");
}

#[test]
fn what_stands_between_partitions_is_read() {
    let place = "!/(outside the partitions ";
    let mut old = image("mbr.img");
    let mut chained = old.clone();
    old[5120..5120 + CERTIFICATE.len()].copy_from_slice(CERTIFICATE);
    has_certificate("a.img", &old, place);
    // The second part begins a chain, and its table is all that belongs there.
    let begin = u32::from_le_bytes(chained[470..474].try_into().unwrap()) as usize * 512;
    chained[begin..begin + 11].copy_from_slice(b"hello there");
    is_reported("a.img", &chained, place);
    let mut new = large_sectors();
    new[28672..28672 + CERTIFICATE.len()].copy_from_slice(CERTIFICATE);
    has_certificate("a.img", &new, place);
}

#[test]
fn extended_attributes_are_read() {
    for name in [
        "attributes128.ext4",
        "attributes256.ext4",
        "attributes.squashfs",
    ] {
        let bytes = image(name);
        for place in [
            "lib/(attribute user.cert)",
            "lib/a.txt (attribute trusted.cert)",
            "lib/link (attribute trusted.cert)",
        ] {
            has_certificate(name, &bytes, place);
        }
        let reason = "lib/a.txt (attribute security.ima): is a signature";
        is_reported(name, &bytes, reason);
        // A sum of a file, and what it may do, are no news.
        let answer = scan(name, &bytes);
        assert_eq!(unread(&answer).matches("(attribute").count(), 1, "{answer}");
        survives(name, &bytes, 300);
    }
    // One that is a file of its own, which nothing else leads to.
    let mut apart = image("apart.ext4");
    let place = "a.txt (attribute user.cert)";
    has_certificate("a.img", &apart, place);
    let entry = apart.windows(4).position(|w| w == b"cert").unwrap() - 16;
    apart[entry + 4] = 11;
    is_reported("a.img", &apart, "a.txt (attributes): is damaged");

    let mut sealed = image("attributes256.ext4");
    let inode = inode(&sealed, b"a.txt");
    sealed[inode + 34] |= 0x10;
    is_reported("a.img", &sealed, "a.txt (attribute fs-verity)");
}

#[test]
fn extended_attributes_check_the_whole_external_block_when_enabled() {
    let mut apart = image("apart.ext4");
    let block = little(&apart, inode(&apart, b"a.txt") + 104) * 4096;
    assert_eq!(little(&apart, block), 0xea02_0000);
    let broken = "a.txt (attributes): is damaged";
    let place = "a.txt (attribute user.cert)";
    has_certificate("a.img", &apart, place);
    for at in [block + 16, block + 4095] {
        let mut bad = apart.clone();
        bad[at] ^= 1;
        is_reported("a.img", &bad, broken);
        assert!(!scan("a.img", &bad)["findings"].to_string().contains(place));
    }
    // Without metadata_csum the header checksum is unused. The block
    // count and the external value's own entry hash are still mandatory.
    apart[1024 + 101] &= !4;
    apart[block + 16] ^= 1;
    has_certificate("a.img", &apart, place);
    for at in [block + 8, position(&apart, b"cert") - 4] {
        let mut bad = apart.clone();
        bad[at] ^= 1;
        is_reported("a.img", &bad, broken);
    }
}

#[test]
fn extended_attributes_require_a_live_inode_and_matching_hashes() {
    let mut apart = image("apart.ext4");
    let entry = position(&apart, b"cert") - 16;
    let value = inode_number(&apart, little(&apart, entry + 4));
    let broken = "a.txt (attributes): is damaged";
    let payload = position(&apart, CERTIFICATE);
    for at in [
        value + 26,
        value + 20,
        value + 36,
        value + 8,
        entry + 12,
        payload,
    ] {
        let mut bad = apart.clone();
        bad[at] ^= 1;
        is_reported("a.img", &bad, broken);
        let answer = scan("a.img", &bad);
        assert!(!answer["findings"].to_string().contains("rsa.example"));
    }
    // The same seed, now stored explicitly rather than derived from the UUID.
    apart[1024 + 97] |= 0x20;
    apart[1024 + 0x270..1024 + 0x274].copy_from_slice(&0x688c_b585_u32.to_le_bytes());
    apart[1024 + 104] ^= 1;
    has_certificate("a.img", &apart, "a.txt (attribute user.cert)");
    apart[1024 + 0x270] ^= 1;
    is_reported("a.img", &apart, broken);
}

fn little(bytes: &[u8], at: usize) -> usize {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize
}

/// Where the inode is that this name has, in a file system with one group.
fn inode(disk: &[u8], name: &[u8]) -> usize {
    // Its number stands before it, and the sizes of both.
    inode_number(disk, little(disk, position(disk, name) - 8))
}

fn inode_number(disk: &[u8], number: usize) -> usize {
    let block = 1024 << little(disk, 1024 + 24);
    let table = little(disk, block.max(2048) + 8) * block;
    let size = little(disk, 1024 + 88) & 0xffff;
    table + (number - 1) * size
}

/// Lists that name the same blocks again and again.
#[test]
fn small_file_systems_cannot_ask_for_much_memory() {
    // The first cluster comes after itself, on a disk that says it is very large.
    let mut fat = vec![0; 44 * 512];
    fat[..3].copy_from_slice(b"\xeb\x58\x90");
    for (at, value) in [
        (11, &[0, 2, 1, 32, 0, 1][..]),
        (21, &[0xf8]),
        (32, &[0xff; 4]),
        (36, &[8]),
        (44, &[2]),
        (510, &[0x55, 0xaa]),
        (32 * 512, b"\xf8\xff\xff\x0f\xff\xff\xff\x0f\x02"),
    ] {
        fat[at..at + value.len()].copy_from_slice(value);
    }
    let padded = |disk: &[u8]| {
        let mut disk = disk.to_vec();
        disk.resize(disk.len() + (50 << 20), 0);
        made::zip(&[("a.img", &disk)])
    };
    for bytes in [fat.clone(), padded(&fat)] {
        assert!(is_cheap("fat.img", &bytes).contains("damaged"));
    }

    // A list of blocks in which every entry is the list.
    let mut lists = image("attributes128.ext4");
    let file = inode(&lists, b"a.txt");
    let block = lists.len() - 2 * 4096;
    lists[block..block + 4096].copy_from_slice(&((block / 4096) as u32).to_le_bytes().repeat(1024));
    lists[file + 32..file + 36].fill(0);
    lists[file + 40..file + 96].fill(0);
    lists[file + 96..file + 100].copy_from_slice(&((block / 4096) as u32).to_le_bytes());
    lists[file + 108..file + 112].copy_from_slice(&1024_u32.to_le_bytes());
    for bytes in [lists.clone(), padded(&lists)] {
        assert!(is_cheap("lists.img", &bytes).contains("a.txt: is damaged"));
    }

    // Extents of no length, in a tree whose branches are all the same one.
    let mut tree = image("attributes128.ext4");
    let node = |depth: u16, count: u16, below: usize| {
        let mut node = [0xf30a, count, 340, depth, 0, 0]
            .map(u16::to_le_bytes)
            .concat();
        for _ in 0..count {
            let place = (below as u32).to_le_bytes();
            match depth {
                0 => node.extend([[0; 4], [0; 4], [100, 0, 0, 0]].concat()),
                _ => node.extend([[0; 4], place, [0; 4]].concat()),
            }
        }
        node
    };
    let last = tree.len() / 4096 - 1;
    for depth in 0..5 {
        let at = (last - depth) * 4096;
        let node = node(depth as u16, 340, last - depth + 1);
        tree[at..at + node.len()].copy_from_slice(&node);
    }
    let node = node(5, 4, last - 4);
    tree[file + 40..file + 40 + node.len()].copy_from_slice(&node);
    for bytes in [tree.clone(), padded(&tree)] {
        assert!(is_cheap("tree.img", &bytes).contains("not read"));
    }

    // A folder of some gigabytes, almost all of it holes.
    let mut folder = image("attributes128.ext4");
    let root = little(&folder, 4096 + 8) * 4096 + 128;
    folder[root + 4..root + 8].copy_from_slice(&(3_u32 << 30).to_le_bytes());
    for bytes in [folder.clone(), padded(&folder)] {
        assert!(is_cheap("folder.img", &bytes).contains("damaged"));
    }
}

/// Almost all of a large disk was never written, and that takes no time to see.
#[test]
fn a_large_disk_that_is_empty_is_read() {
    let mut disk = image("zstd.qcow2");
    let table = u64::from_be_bytes(disk[40..48].try_into().unwrap()) as usize;
    let first = disk[table..table + 8].to_vec();
    let start = disk.len().next_multiple_of(1 << 16);
    disk.resize(start, 0);
    disk.extend(first);
    disk.resize(start + (1 << 20), 0);
    disk[24..32].copy_from_slice(&(1_u64 << 46).to_be_bytes());
    disk[36..40].copy_from_slice(&(1_u32 << 17).to_be_bytes());
    disk[40..48].copy_from_slice(&(start as u64).to_be_bytes());
    let said = is_cheap("large.qcow2", &disk);
    assert!(!said.contains("too much work"), "{said}");
}

/// The first file of a zip can hold what looks like a table of partitions.
#[test]
fn a_zip_is_not_a_disk() {
    let mut first = vec![0; 600];
    let table = 446 - 30 - "a.bin".len();
    first[table..table + 16].copy_from_slice(&part(0x83, 2, 1));
    first[table + 64..table + 66].copy_from_slice(&[0x55, 0xaa]);
    let mut zip = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let plain = zip::write::SimpleFileOptions::default();
    let plain = plain.compression_method(zip::CompressionMethod::Stored);
    for (name, content) in [("a.bin", &first[..]), ("cert.pem", CERTIFICATE)] {
        zip.start_file(name, plain).unwrap();
        zip.write_all(content).unwrap();
    }
    let zip = zip.finish().unwrap().into_inner();
    assert_eq!(zip[510..512], [0x55, 0xaa]);
    has_certificate("a.zip", &zip, "a.zip!/cert.pem");
}

/// The program in it looks for its files behind the last section, whatever another
/// one says.
#[test]
fn an_app_cannot_hide_its_files() {
    let mut app = built("planted.AppImage");
    let sections = u64::from_le_bytes(app[40..48].try_into().unwrap()) as usize;
    let end = app.len() as u64 - 8;
    app[sections + 24..sections + 32].copy_from_slice(&end.to_le_bytes());
    packs::knows_what_is_inside(&scan("a.AppImage", &app));
}
