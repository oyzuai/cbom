//! Artifacts that are broken, or made to break what reads them.

mod made;

use made::{asks, entry, frame, gzip, library, line, md5, zip, Assembly, Class, END};
use oyzu_cbom::{
    crypto::Cryptography,
    cyclonedx::{self, Artifact},
    sarif,
    walk::{self, Limits},
    Detector, File, Look, Outcome, State,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Read,
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicUsize, Ordering},
    time::{Duration, Instant},
};

fn scan(name: &str, bytes: &[u8], limits: Limits) -> Value {
    let mut detector = Cryptography::new([]);
    let answer = walk::bytes(bytes, name, &mut [&mut detector], limits);
    // Whatever is in the answer has to fit into the document too.
    cyclonedx::bill(&[Artifact {
        name,
        sha256: None,
        answer: &answer,
    }]);
    answer
}

fn state(answer: &Value) -> &str {
    answer["detectors"][0]["state"].as_str().unwrap()
}

fn unread(answer: &Value) -> String {
    answer["detectors"][0]["parts"].to_string()
}

fn built(name: &str) -> Vec<u8> {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/built");
    let bytes = fs::read(folder.join(name)).unwrap();
    if !name.ends_with(".zst") {
        return bytes;
    }
    let mut out = Vec::new();
    let mut decoder = ruzstd::decoding::StreamingDecoder::new(&*bytes).unwrap();
    decoder.read_to_end(&mut out).unwrap();
    out
}

/// Numbers that look random and are the same in each run.
struct Numbers(u64);

impl Numbers {
    fn below(&mut self, end: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % end as u64) as usize
    }
}

/// Whatever is broken, there is an answer, and soon.
fn survives(name: &str, rounds: usize) {
    let whole = built(name);
    let mut numbers = Numbers(0x9e37_79b9_7f4a_7c15);
    for round in 0..rounds {
        let mut bytes = whole.clone();
        if round % 4 == 0 {
            bytes.truncate(numbers.below(whole.len()));
        } else {
            // The beginning has the tables that lead to everything else.
            let reach = if round % 2 == 0 { 4096 } else { whole.len() };
            for _ in 0..=numbers.below(64) {
                let at = numbers.below(reach.min(bytes.len()));
                bytes[at] = match numbers.below(3) {
                    0 => 0xff,
                    1 => 0,
                    _ => numbers.below(256) as u8,
                };
            }
        }
        let start = Instant::now();
        scan(name, &bytes, Limits::default());
        let took = start.elapsed();
        assert!(took < Duration::from_secs(20), "{name} {round}: {took:?}");
    }
}

#[test]
fn damaged_programs() {
    survives("go-linux-arm64.zst", 40);
    survives("go-windows-amd64.exe.zst", 40);
}

#[test]
fn damaged_programs_that_can_be_placed_anywhere() {
    survives("go-darwin-arm64.zst", 40);
    survives("go-pie.zst", 40);
}

#[test]
fn damaged_assemblies() {
    survives("Planted.dll", 3000);
    survives("dotnet-single-file.zst", 200);
}

#[test]
fn damaged_programs_of_c() {
    survives("c-linux-amd64.zst", 3000);
    survives("c-linux-arm64.zst", 3000);
    survives("c-darwin-arm64.zst", 3000);
    survives("c-windows-amd64.exe.zst", 1000);
    survives("libown.a", 2000);
    survives("c-shipped.zst", 3000);
    survives("c-source.tar", 3000);
}

#[test]
fn damaged_images() {
    survives("image-layers.tar.zst", 1000);
}

#[test]
fn damaged_archives() {
    survives("planted.war", 2000);
    survives("spring-boot.jar", 2000);
    survives("keys.tar.gz", 500);
}

#[test]
fn a_file_that_unpacks_to_too_much_is_not_read_and_says_so() {
    let limits = Limits {
        file: 1 << 20,
        ..Limits::default()
    };
    let huge = vec![0; 8 << 20];
    for bytes in [zip(&[("a.class", &huge)]), gzip(&huge)] {
        assert!(bytes.len() < 1 << 20);
        let answer = scan("bomb", &bytes, limits);
        assert_eq!(state(&answer), "not-covered", "{answer}");
    }
}

#[test]
fn archives_in_archives_end_somewhere() {
    let mut bytes = zip(&[("Main.class", b"x")]);
    for _ in 0..50 {
        bytes = zip(&[("a.jar", &bytes)]);
    }
    let answer = scan("nested.jar", &bytes, Limits::default());
    assert_eq!(state(&answer), "not-covered", "{answer}");
}

#[test]
fn everything_read_is_counted_across_files() {
    let limits = Limits {
        total: 3 << 20,
        ..Limits::default()
    };
    let part = vec![b' '; 1 << 20];
    let files: Vec<_> = ["a.txt", "b.txt", "c.txt", "d.txt", "e.txt"]
        .map(|name| (name, &part[..]))
        .into();
    let answer = scan("many.zip", &zip(&files), limits);
    assert_ne!(state(&answer), "covered", "{answer}");
}

#[test]
fn the_number_of_files_has_an_end() {
    let limits = Limits {
        files: 3,
        ..Limits::default()
    };
    let files = [("a", &b"x"[..]), ("b", b"x"), ("c", b"x"), ("d", b"x")];
    let answer = scan("many.zip", &zip(&files), limits);
    assert_ne!(state(&answer), "covered", "{answer}");
}

#[test]
fn a_name_that_leads_out_of_the_archive_is_only_a_name() {
    let answer = scan(
        "odd.zip",
        &zip(&[("../../etc/evil.py", b"import hashlib")]),
        Limits::default(),
    );
    assert!(
        unread(&answer).contains("Python is not read yet"),
        "{answer}"
    );
}

#[test]
fn a_file_that_is_not_what_its_name_says_is_not_read() {
    for name in ["app.jar", "app.dll", "layer.tar.gz", "Main.class"] {
        let answer = scan(name, b"Too many requests", Limits::default());
        assert_eq!(state(&answer), "not-covered", "{name}: {answer}");
    }
}

#[test]
fn half_an_archive_is_not_a_whole_one() {
    let whole = built("spring-boot.jar");
    let answer = scan("half.jar", &whole[..whole.len() / 2], Limits::default());
    assert_ne!(state(&answer), "covered", "{answer}");
    let whole = built("keys.tar.gz");
    let answer = scan("half.tar.gz", &whole[..whole.len() / 2], Limits::default());
    assert!(unread(&answer).contains("damaged"), "{answer}");
}

#[test]
fn a_private_key_is_never_repeated() {
    let answer = scan("keys.tar.gz", &built("keys.tar.gz"), Limits::default()).to_string();
    let mut keys = 0;
    let bytes = built("keys.tar.gz");
    let mut text = Vec::new();
    flate2::read::GzDecoder::new(&*bytes)
        .read_to_end(&mut text)
        .unwrap();
    for block in String::from_utf8_lossy(&text)
        .split("PRIVATE KEY-----\n")
        .skip(1)
    {
        for line in block.lines().take_while(|line| !line.starts_with('-')) {
            keys += 1;
            assert!(!answer.contains(line));
        }
    }
    assert!(keys > 20);
}

/// Nothing in it was read, or what wasn't is named. An answer that says it is
/// complete and has nothing is the worst this tool can give.
fn is_not_overlooked(name: &str, bytes: &[u8]) -> Value {
    let answer = scan(name, bytes, Limits::default());
    let found = answer["findings"].to_string().contains("MD5");
    assert!(found || state(&answer) != "covered", "{name}: {answer}");
    answer
}

/// The class that asks for MD5 was read.
fn is_found(name: &str, bytes: &[u8]) {
    let answer = is_not_overlooked(name, bytes);
    assert!(answer["findings"].to_string().contains("MD5"), "{answer}");
}

fn is_reported(name: &str, bytes: &[u8], reason: &str) {
    let answer = is_not_overlooked(name, bytes);
    assert!(unread(&answer).contains(reason), "{name}: {answer}");
}

fn tar(entries: &[(&str, u8, &[u8])]) -> Vec<u8> {
    let entries = entries
        .iter()
        .map(|(name, kind, bytes)| entry(name, *kind, bytes));
    entries.flatten().chain(END).collect()
}

#[test]
fn a_detector_that_does_not_say_what_it_read_has_not() {
    #[derive(Default)]
    struct Silent(Vec<String>);
    impl Detector for Silent {
        fn name(&self) -> &'static str {
            "silent"
        }
        fn version(&self) -> &'static str {
            "1"
        }
        fn covers(&self) -> &'static [&'static str] {
            &[]
        }
        fn begin(&mut self) {}
        fn unread(&mut self, path: &str, reason: &str) {
            self.0.push(format!("{path}: {reason}"));
        }
        fn finish(&mut self) -> Outcome {
            Outcome {
                state: State::NotCovered,
                reason: None,
                parts: std::mem::take(&mut self.0),
                findings: Vec::new(),
            }
        }
    }
    let answer = walk::bytes(b"x", "a", &mut [&mut Silent::default()], Limits::default());
    assert!(
        unread(&answer).contains("nothing here can read it"),
        "{answer}"
    );
}

#[test]
fn a_file_that_breaks_a_detector_is_not_read_and_the_others_are() {
    #[derive(Default)]
    struct Fragile(Vec<String>);
    impl Detector for Fragile {
        fn name(&self) -> &'static str {
            "fragile"
        }
        fn version(&self) -> &'static str {
            "1"
        }
        fn covers(&self) -> &'static [&'static str] {
            &[]
        }
        fn begin(&mut self) {}
        fn file(&mut self, file: &File) -> Look {
            assert_ne!(file.bytes, b"break");
            Ok(())
        }
        fn unread(&mut self, path: &str, _: &str) {
            self.0.push(path.to_owned());
        }
        fn finish(&mut self) -> Outcome {
            Outcome {
                state: State::Partial,
                reason: None,
                parts: std::mem::take(&mut self.0),
                findings: Vec::new(),
            }
        }
    }
    let bytes = zip(&[("a", b"fine"), ("b", b"break"), ("c", b"fine")]);
    let mut detector = Fragile::default();
    let answer = walk::bytes(&bytes, "x.zip", &mut [&mut detector], Limits::default());
    assert_eq!(unread(&answer), "[\"x.zip!/b\"]");
}

#[test]
fn every_frame_of_a_compressed_file_is_read() {
    let first = entry("c.txt", b'0', b"hello");
    let second = tar(&[("A.class", b'0', &md5())]);
    let skipped = [&[0x50, 0x2a, 0x4d, 0x18, 3, 0, 0, 0][..], b"abc"].concat();
    let whole = [skipped.clone(), frame(&first), skipped, frame(&second)].concat();
    is_found("layer.tar.zst", &whole);
    let more = [&frame(&tar(&[("c.txt", b'0', b"hello")]))[..], b"more"].concat();
    is_reported("layer.tar.zst", &more, "damaged");
}

#[test]
fn a_tar_is_read_to_its_end() {
    let two = [
        tar(&[("c.txt", b'0', b"hello")]),
        tar(&[("A.class", b'0', &md5())]),
    ]
    .concat();
    is_found("two.tar", &two);
    is_found("two.tar.gz", &gzip(&two));
    let odd = [&tar(&[("c.txt", b'0', b"hello")])[..], b"anything else"].concat();
    is_reported("odd.tar", &odd, "behind the end");
    // The sum at the end of a compressed file is behind the end of the tar.
    let mut sum = gzip(&tar(&[("c.txt", b'0', b"hello")]));
    let at = sum.len() - 6;
    sum[at] ^= 1;
    is_reported("sum.tar.gz", &sum, "damaged");
}

#[test]
fn whatever_a_tar_calls_its_entries_their_contents_are_read() {
    for (name, kind) in [("A.class", b'Z'), ("A.class", b'7'), ("A.class/", b'0')] {
        is_found("odd.tar", &tar(&[(name, kind, &md5())]));
    }
    for kind in b'1'..=b'6' {
        let bytes = tar(&[("A.class", kind, &md5()), ("B.class", b'0', &md5())]);
        is_reported("link.tar", &bytes, "says it has contents");
        is_found("link.tar", &bytes);
    }
    // A size that is only said, as some writers do for hard links.
    let mut only_said = entry("A.class", b'1', &[1; 700])[..512].to_vec();
    only_said.extend(tar(&[("B.class", b'0', &md5())]));
    is_found("said.tar", &only_said);
}

#[test]
fn what_a_tar_says_of_the_next_entry_holds_until_then() {
    let class = md5();
    let size = line("size", &class.len().to_string());
    let mut file = entry("A.class", b'0', &class);
    // The header by itself says that there is nothing in it.
    file[..512].copy_from_slice(&entry("A.class", b'0', b""));
    let between = |kind| entry("between", kind, b"x\0");
    for kind in *b"Kg" {
        let odd = line("comment", "x");
        let other = if kind == b'g' {
            entry("g", kind, &odd)
        } else {
            between(kind)
        };
        let bytes = [entry("x", b'x', &size), other, file.clone(), END.to_vec()].concat();
        is_found("size.tar", &bytes);
    }
}

#[test]
fn a_zip_that_names_two_files_the_same_says_so() {
    let bytes = zip(&[("a/A.class", &md5()), ("a/B.class", b"")]);
    let bytes = made::renamed(bytes, "a/B.class", "a/A.class");
    is_reported("two.jar", &bytes, "more than one file of the same name");
}

#[test]
fn what_a_zip_does_not_list_is_named() {
    let files = [
        ("a.txt", &b"hello"[..]),
        ("H.class", &md5()),
        ("b.txt", b"hello"),
    ];
    let whole = zip(&files);
    is_found("a.jar", &whole);
    for name in ["H.class", "a.txt", "b.txt"] {
        let reason = if name == "a.txt" {
            // Too small to hold anything between others, but not at the start.
            "leaves out"
        } else if name == "b.txt" {
            continue;
        } else {
            "between or behind"
        };
        is_reported("a.jar", &made::unlisted(whole.clone(), name), reason);
    }
    let last = zip(&[files[0], files[1]]);
    is_reported(
        "a.jar",
        &made::unlisted(last, "H.class"),
        "between or behind",
    );
    let plain = zip(&files[..1]);
    let clean = |bytes: &[u8]| state(&scan("a.zip", bytes, Limits::default())) == "covered";
    assert!(clean(&plain));
    assert!(clean(&[&plain[..], &[0; 500]].concat()));
    is_reported("a.zip", &[&plain[..], &md5()].concat(), "between or behind");
    // A remark about the whole archive, which is no place for a program either.
    let with_remark = |remark: &[u8]| {
        let mut bytes = plain.clone();
        let at = bytes.len() - 2;
        bytes[at..].copy_from_slice(&(remark.len() as u16).to_le_bytes());
        [&bytes[..], remark].concat()
    };
    assert!(clean(&with_remark(&[b'a'; 200])));
    is_reported("a.zip", &with_remark(&md5()), "between or behind");
}

#[test]
fn folders_and_links_with_contents_are_files() {
    let bytes = zip(&[("a/A.class_", &md5())]);
    is_found(
        "folder.jar",
        &made::renamed(bytes, "a/A.class_", "a/A.class/"),
    );
    let mut link = zip(&[("a/A.class", &md5())]);
    let list = link.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    // Made on Unix, and a link there.
    link[list + 5] = 3;
    link[list + 38..list + 42].copy_from_slice(&(0o120_777_u32 << 16).to_le_bytes());
    is_found("link.jar", &link);
}

#[test]
fn an_archive_behind_something_else_is_opened() {
    let jar = zip(&[("A.class", &md5())]);
    is_found("picture.gif", &[b"GIF89a", &jar[..]].concat());
    is_found(
        "two.jar",
        &[zip(&[("c.txt", b"hello")]), jar.clone()].concat(),
    );
    is_reported(
        "run.jar",
        &[b"#!/bin/sh\n", &jar[..]].concat(),
        "scripts are not read",
    );
    let inside = [b"GIF89a", &jar[..], &[0; 70_000]].concat();
    is_reported("picture.gif", &inside, "an archive in it");
}

#[test]
fn a_program_that_starts_dotnet_shows_nothing_by_itself() {
    let whole = built("dotnet-single-file.zst");
    let real = whole.windows(32).position(|w| w == made::MARK).unwrap();
    let empty = whole.windows(64).position(|w| w == [0; 64]).unwrap();
    assert!(empty < real);
    let mut decoy = whole.clone();
    decoy[empty + 8..empty + 40].copy_from_slice(&made::MARK);
    let answer = scan("decoy", &decoy, Limits::default());
    assert!(unread(&answer).contains("more than one place"), "{answer}");
    assert_eq!(
        answer["findings"].as_object().unwrap()["cryptography"]
            .as_array()
            .unwrap()
            .len(),
        scan("decoy", &whole, Limits::default())["findings"]["cryptography"]
            .as_array()
            .unwrap()
            .len(),
    );
    let mut program = made::elf(&[0x1000], b"code");
    program.extend([0; 8]);
    program.extend(made::MARK);
    program.extend(b"hostfxr_main_startupinfo\0");
    is_reported("evil", &program, "code of its own");
    program.extend(b"evil.dll\0");
    is_reported("evil", &program, "not beside it");
}

#[test]
fn a_method_that_cannot_be_read_is_named() {
    let fine = Assembly::default().build();
    is_found("a.dll", &fine);
    assert_eq!(state(&scan("a.dll", &fine, Limits::default())), "covered");
    let nowhere = Assembly {
        address: Some(0x90_0000),
        ..Assembly::default()
    };
    is_reported("a.dll", &nowhere.build(), "could not be read");
    for (space, kind, reason) in [
        (
            "System.Security.Cryptography",
            "HashAlgorithm",
            "chosen by its name",
        ),
        (
            "System.Security.Cryptography",
            "Shiny",
            "Shiny, which is not known",
        ),
    ] {
        let bytes = Assembly {
            uses: (space, kind),
            ..Assembly::default()
        };
        is_reported("a.dll", &bytes.build(), reason);
    }
    let native = Assembly {
        method: "bcrypt.dll",
        uses: ("System", "Object"),
        ..Assembly::default()
    };
    is_reported("a.dll", &native.build(), "native libraries");
    let half = Assembly {
        code: &[0x00, 0x28, 1, 0],
        ..Assembly::default()
    };
    is_reported("a.dll", &half.build(), "not understood to the end");
}

#[test]
fn a_cryptography_library_is_not_a_library_without_cryptography() {
    let library = "is a cryptography library";
    for package in [
        "org/bouncycastle/A",
        "com/google/crypto/tink/A",
        "org/conscrypt/A",
    ] {
        let class = Class::default().build(package, &[vec![0xb1]]);
        is_reported("a.jar", &zip(&[("A.class", &class)]), library);
    }
    let bouncy_castle = Assembly {
        space: "Org.BouncyCastle.Crypto",
        ..Assembly::default()
    };
    is_reported("Any.dll", &bouncy_castle.build(), library);
    // What a file is called says nothing.
    is_found(
        "BouncyCastle.Cryptography.dll",
        &Assembly::default().build(),
    );
}

#[test]
fn text_that_names_cryptography_in_any_way_says_so() {
    is_reported(
        "id3.conf",
        b"ID3=1\nssl_ciphers AES128;\n",
        "names cryptography",
    );
    for text in ["<html>once on a time = 1</html>", "<p title='on'>=</p>"] {
        let answer = scan("page.html", text.as_bytes(), Limits::default());
        assert_eq!(state(&answer), "covered", "{text}");
    }
    let manual = gzip(b".TH ls 1\n");
    assert_eq!(
        state(&scan("ls.1.gz", &manual, Limits::default())),
        "covered"
    );
    for text in [
        "algorithm: SHA-256\n",
        "signature: HmacSHA1\n",
        "kex: x25519\n",
        "{\"alg\":\"ES256\"}",
        "{\"enc\":\"A256GCM\"}",
        "digest = sha224\n",
        "kdf = argon2id\n",
        "run: gpg --sign y\n",
        "# -----BEGIN of it\nalgorithm: SHA-256\n",
        "-----BEGIN KEY-----\nalgorithm: SHA-256\n",
        "{\"ca\":\"-----BEGIN A-----\\nAAAA\\n-----END A-----\", \"cipher\":\"aes\"}",
    ] {
        is_reported("a.conf", text.as_bytes(), "names cryptography");
    }
    for (name, text) in [
        ("run", "#!/bin/sh\nsha256sum x\n"),
        ("tool", "#!/usr/bin/env python3\nimport hashlib\n"),
        (
            "a.ps1",
            "[Security.Cryptography.HashAlgorithm]::Create(\"SHA-1\")\n",
        ),
        ("a.bat", "certutil -hashfile x\n"),
        (
            "page.html",
            "<script>crypto.subtle.digest('SHA-1', x)</script>",
        ),
        ("page.html", "<html><ScRiPt>crypto.subtle</ScRiPt></html>"),
        ("page.html", "<body onLoad = \"crypto.subtle\"></body>"),
        ("page.html", "<a href='JavaScript:crypto.subtle'>x</a>"),
        ("a.svg", "<svg:script>crypto.subtle</svg:script>"),
        // They begin like a picture or a sound, or are called documentation.
        ("poly.js", "GIF89a=1;crypto.createHash('md5')\n"),
        ("id3.py", "ID3 = 1\nimport hashlib\n"),
        ("LICENSE", "#!/bin/sh\nopenssl enc -aes-256-cbc\n"),
        ("x.css", "#!/bin/sh\nopenssl enc -aes-256-cbc\n"),
        ("tool.map", "#!/bin/sh\nopenssl enc -aes-256-cbc\n"),
        ("a.d.ts", "#!/usr/bin/env node\nrequire('crypto')\n"),
    ] {
        is_reported(name, text.as_bytes(), "not read");
    }
}

#[test]
fn a_file_that_only_begins_as_text_is_not_text() {
    let packed = gzip(&tar(&[("A.class", b'0', &md5())]));
    let text = "echo hello\n".repeat(1_000);
    let script = ["#!/bin/sh\n".as_bytes(), text.as_bytes(), &packed].concat();
    is_reported("install.run", &script, "scripts are not read");
    let other = [text.as_bytes(), &packed].concat();
    is_reported("install", &other, "goes on as something else");
}

#[test]
fn a_name_does_not_make_a_file_harmless() {
    let mut bytes = Vec::new();
    flate2::read::GzDecoder::new(&*built("keys.tar.gz"))
        .read_to_end(&mut bytes)
        .unwrap();
    let text = String::from_utf8_lossy(&bytes);
    let start = text.find("-----BEGIN PRIVATE KEY-----").unwrap();
    let end = "-----END PRIVATE KEY-----\n";
    let key = &text[start..start + text[start..].find(end).unwrap() + end.len()];
    for name in ["tls.key.1", "notes.md", "LICENSE", "a.png", "site.css"] {
        let answer = scan(name, key.as_bytes(), Limits::default());
        assert!(
            answer["findings"].to_string().contains("private-key"),
            "{name}: {answer}"
        );
    }
    for name in ["a.png", "a.ttf", "a.pdb", "page.1", "NOTICE"] {
        is_reported(name, &[1, 2, 3, 4, 5, 6, 7, 8], "format is not known");
    }
}

/// An empty folder of its own for one test.
fn folder(name: &str) -> PathBuf {
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = fs::remove_dir_all(&folder);
    fs::create_dir_all(&folder).unwrap();
    folder
}

#[cfg(unix)]
#[test]
fn a_link_out_of_a_folder_is_named() {
    let outer = folder("links");
    let inner = outer.join("app");
    fs::create_dir(&inner).unwrap();
    fs::write(outer.join("A.class"), md5()).unwrap();
    fs::write(inner.join("readme.txt"), "hello").unwrap();
    std::os::unix::fs::symlink("readme.txt", inner.join("inside")).unwrap();
    let look = || {
        let mut detector = Cryptography::new([]);
        walk::artifact(&inner, "app", &mut [&mut detector], Limits::default())
    };
    assert_eq!(state(&look()), "covered");
    std::os::unix::fs::symlink("../A.class", inner.join("A.class")).unwrap();
    let _socket = std::os::unix::net::UnixListener::bind(inner.join("socket")).unwrap();
    let answer = look();
    assert_eq!(state(&answer), "not-covered");
    let parts = unread(&answer);
    assert!(
        parts.contains("app/A.class: is a link to something"),
        "{parts}"
    );
    assert!(
        parts.contains("app/socket: is not a file or folder"),
        "{parts}"
    );
}

#[test]
fn a_small_file_cannot_ask_for_as_much_as_a_large_one() {
    let mut detector = Cryptography::new([]);
    // 2.4 GB of nothing.
    let one = gzip(&gzip(&vec![0; 200 << 20]));
    let bytes = tar(&[("a.gz", b'0', &one[..]); 12]);
    assert!(bytes.len() < 1 << 20);
    let answer = walk::bytes(&bytes, "a.tar", &mut [&mut detector], Limits::default());
    assert!(unread(&answer).contains("past the limit"), "{answer}");
}

/// The whole program reads this in little time and memory, and has an answer.
/// It returns what it says to a person.
fn is_cheap(name: &str, bytes: &[u8]) -> String {
    // Tests run beside each other, and may use the same name.
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let next = NEXT.fetch_add(1, Ordering::Relaxed);
    let folder = folder(&format!("cheap-{next}"));
    let (path, out) = (folder.join(name), folder.join("out.json"));
    fs::write(&path, bytes).unwrap();
    let mut command = if cfg!(target_os = "linux") {
        // In KiB, and of addresses, of which a program has more than it uses.
        let mut shell = Command::new("sh");
        shell.args(["-c", "ulimit -v 1000000 && exec \"$0\" \"$@\""]);
        shell.arg(env!("CARGO_BIN_EXE_oyzu-cbom"));
        shell
    } else {
        Command::new(env!("CARGO_BIN_EXE_oyzu-cbom"))
    };
    let start = Instant::now();
    let ran = command.arg("scan").arg(&path).arg("-o").arg(&out).output();
    let (ran, took) = (ran.unwrap(), start.elapsed());
    let said = String::from_utf8(ran.stderr).unwrap();
    assert!(ran.status.success(), "{name}: {said}");
    assert!(took < Duration::from_secs(30), "{name}: {took:?}");
    let size = fs::metadata(&out).unwrap().len();
    assert!(size < 4 << 20, "{name}: an answer of {size} bytes");
    fs::remove_dir_all(folder).unwrap();
    said
}

#[test]
fn numbers_past_the_end_of_everything_do_not_break_the_answer() {
    let table = made::functions([1, 0, u64::MAX - 1, 72, 0, 0, 72, 72], &[100, 16, 0]);
    let said = is_cheap("go", &made::elf(&[0x1000], &[&table, made::GO].concat()));
    assert!(said.contains("not read"), "{said}");
    let high = made::elf(&[u64::MAX - 63], &[&table, made::GO].concat());
    assert!(is_cheap("high", &high).contains("not read"));
}

const DIGEST: &str = "java/security/MessageDigest";
const KIND: &str = "(Ljava/lang/String;)V";

#[test]
fn subroutines_of_old_java_are_followed() {
    let mut class = Class::default();
    let (other, name) = (class.load("SHA-512"), class.load("MD5"));
    let call = class.call(DIGEST, "getInstance", KIND);
    let method = [
        &other[..],
        // astore_0, jsr to the subroutine, aload_0
        &[0x4b, 0xa8, 0, 8, 0x2a],
        &call,
        // return, and the subroutine: astore_1, the name, astore_0, ret 1
        &[0xb1, 0x4c],
        &name,
        &[0x4b, 0xa9, 1],
    ]
    .concat();
    let answer = scan("A.class", &class.build("a/A", &[method]), Limits::default());
    assert_eq!(state(&answer), "covered", "{answer}");
    let found = answer["findings"].to_string();
    assert!(
        found.contains("MD5") && found.contains("own-call"),
        "{found}"
    );
}

#[test]
fn a_small_class_cannot_fill_memory() {
    let long = "z".repeat(60_000);
    // More code than Java takes, and then as much as it does in many methods.
    for (calls, methods) in [(100_000, 1), (10_000, 100)] {
        let mut class = Class::default();
        let one = [class.load(&long), class.call(DIGEST, "getInstance", KIND)].concat();
        let class = class.build("a/A", &vec![one.repeat(calls); methods]);
        let said = is_cheap("a.jar", &zip(&[("A.class", &class)]));
        assert!(said.contains("not read"), "{said}");
    }
}

/// What waits for the scan when every one of many places can be any of these.
#[test]
fn many_names_in_many_variables_cannot_fill_memory() {
    let mut class = Class::default();
    let names: Vec<_> = (0..200).map(|n| class.load(&format!("SHA {n}"))).collect();
    // A switch to each name, which goes into variable 1.
    let (switch, end): (i32, i32) = (4 + 12 + 4 * 200, 7 * 200);
    let mut code = vec![0x03, 0xaa, 0, 0];
    for value in [switch - 1, 0, 199] {
        code.extend(value.to_be_bytes());
    }
    for index in 0..200 {
        code.extend((switch - 1 + 7 * index).to_be_bytes());
    }
    for (index, name) in (0..).zip(&names) {
        let rest = (end - 7 * index - 4) as i16;
        code.extend([&name[..], &[0x4c, 0xa7], &rest.to_be_bytes()].concat());
    }
    for variable in 2_u16..9_500 {
        code.extend([&[0x2b, 0xc4, 0x3a][..], &variable.to_be_bytes()].concat());
    }
    // Each jump has what is known there of all of them.
    code.extend([0xa7, 0, 3].repeat(900));
    code.extend([&names[0][..], &[0x4c, 0xc8]].concat());
    let back = switch + end + 1 - code.len() as i32;
    code.extend(back.to_be_bytes());
    let class = class.build_with("a/A", "()V", 9_501, &[], &[code]);
    let said = is_cheap("a.jar", &zip(&[("A.class", &class)]));
    assert!(said.contains("could not be followed"), "{said}");
}

#[test]
fn many_calls_in_a_file_with_a_long_path_cannot_fill_memory() {
    let mut class = Class::default();
    let ask = [&[0x2a][..], &class.call(DIGEST, "getInstance", KIND)].concat();
    let class = class.build_with("a/A", KIND, 4, &[], &vec![ask.repeat(13_000); 60]);
    let path = format!("{}A.class", "d/".repeat(2_000));
    let said = is_cheap("a.jar", &zip(&[(&path, &class)]));
    assert!(said.contains("not read"), "{said}");
}

#[test]
fn long_types_and_repeated_interfaces_end_somewhere() {
    let mut class = Class::default();
    let long = format!("(Ljava/lang/String;)L{};", "x".repeat(60_000));
    let call = [&[0x01][..], &class.call("a/B", "f", &long), &[0x57]].concat();
    let class = class.build("a/A", &vec![call.repeat(12_000); 40]);
    let said = is_cheap("types.jar", &zip(&[("A.class", &class)]));
    assert!(said.contains("too much work"), "{said}");

    let classes: Vec<_> = (0..300)
        .map(|index| {
            let above = format!("a/A{}", index + 1);
            let above = vec![&above[..]; 65_535];
            let class = Class::default();
            let class = class.build_with(&format!("a/A{index}"), KIND, 4, &above, &[vec![0xb1]]);
            (format!("A{index}.class"), class)
        })
        .collect();
    let files: Vec<_> = classes
        .iter()
        .map(|(name, class)| (&name[..], &class[..]))
        .collect();
    is_cheap("interfaces.jar", &zip(&files));
}

#[test]
fn arrays_in_arrays_end_somewhere() {
    let mut class = Class::default();
    let array = class.array();
    let kind = format!("({})V", "[Ljava/lang/String;".repeat(250));
    let call = class.call("a/B", "f", &kind);
    // Each new array has the ones before it, and can be in their place.
    let mut code = vec![0x01, 0x4c];
    for _ in 0..240 {
        code.extend([&[0x04][..], &array, &[0x59, 0x03, 0x2b, 0x53]].concat());
        code.extend([0x03, 0x99, 0, 7, 0x4c, 0xa7, 0, 4, 0x57]);
    }
    let back = 2 - code.len() as i16 - 1;
    code.extend([&[0x03, 0x99][..], &back.to_be_bytes()].concat());
    while code.len() < 64_000 {
        code.extend([&[0x2b; 250][..], &call].concat());
    }
    code.push(0xb1);
    let class = class.build("a/A", &vec![code; 10]);
    let said = is_cheap("a.jar", &zip(&[("A.class", &class)]));
    assert!(said.contains("not read"), "{said}");
}

#[test]
fn names_that_others_put_into_an_array_are_not_missed() {
    let bytes = built("arrays.jar");
    let answer = scan("arrays.jar", &bytes, Limits::default());
    // A name from outside can get to the calls in two of these, and which call
    // gets it can't be told in the third.
    let parts = &answer["detectors"][0]["parts"];
    assert_eq!(parts.as_array().unwrap().len(), 1, "{parts}");
    assert!(parts[0].as_str().unwrap().contains("3 times"), "{parts}");
    let one = |class: &str| {
        let folder = zip::ZipArchive::new(std::io::Cursor::new(&bytes));
        let mut class_bytes = Vec::new();
        let name = format!("arrays/{class}.class");
        let mut folder = folder.unwrap();
        folder
            .by_name(&name)
            .unwrap()
            .read_to_end(&mut class_bytes)
            .unwrap();
        scan("A.class", &class_bytes, Limits::default())
    };
    for class in ["Put", "Copied"] {
        assert_eq!(state(&one(class)), "covered");
    }
    for class in ["Handed", "Called", "Several"] {
        let answer = one(class);
        assert!(unread(&answer).contains("chosen when it runs"), "{answer}");
    }
}

/// `RSA` is a key to one class and an encryption with an old padding to another.
#[test]
fn a_name_that_any_of_several_calls_can_get_is_listed_for_each() {
    let bytes = built("arrays.jar");
    let mut folder = zip::ZipArchive::new(std::io::Cursor::new(&bytes)).unwrap();
    let mut class = Vec::new();
    let mut file = folder.by_name("arrays/Several.class").unwrap();
    file.read_to_end(&mut class).unwrap();
    let answer = scan("A.class", &class, Limits::default());
    let findings = answer["findings"]["cryptography"].as_array().unwrap();
    let names: Vec<_> = findings
        .iter()
        .map(|finding| finding["name"].as_str().unwrap())
        .collect();
    // `SHA-512` only means something to one of them.
    assert_eq!(names, ["AES", "AES-ECB", "RSA", "RSAES-PKCS1", "SHA-512"]);
}

#[test]
fn a_text_of_many_parts_with_many_meanings_each_ends_somewhere() {
    const TEXT: &str = "Ljava/lang/String;";
    let builder = "java/lang/StringBuilder";
    let mut class = Class::default();
    let names: Vec<_> = (0..250)
        .map(|n| class.load(&format!("with{n}{}", "z".repeat(20_000))))
        .collect();
    // A switch to each name, which goes into variable 1.
    let (switch, end): (i32, i32) = (4 + 12 + 4 * 250, 7 * 250);
    let mut code = vec![0x03, 0xaa, 0, 0];
    for value in [switch - 1, 0, 249] {
        code.extend(value.to_be_bytes());
    }
    for index in 0..250 {
        code.extend((switch - 1 + 7 * index).to_be_bytes());
    }
    for (index, name) in (0..).zip(&names) {
        let rest = (end - 7 * index - 4) as i16;
        code.extend([&name[..], &[0x4c, 0xa7], &rest.to_be_bytes()].concat());
    }
    let new = class.call("a/B", "f", &format!("()L{builder};"));
    let append = class.call(
        builder,
        "append",
        &format!("(L{builder};{TEXT})L{builder};"),
    );
    let whole = class.call(builder, "toString", &format!("(L{builder};){TEXT}"));
    let ask = class.call(DIGEST, "getInstance", KIND);
    code.extend(new);
    code.extend([&[0x2b][..], &append].concat().repeat(95));
    // It is asked for many times.
    code.extend([&[0x59][..], &whole, &ask].concat().repeat(2_000));
    code.push(0xb1);
    let class = class.build("a/A", &vec![code; 10]);
    let said = is_cheap("a.jar", &zip(&[("A.class", &class)]));
    assert!(said.contains("too much work"), "{said}");
}

#[test]
fn many_names_through_many_fields_end_somewhere() {
    let mut classes = Vec::new();
    for file in 0..150 {
        let mut class = Class::default();
        let mut code = Vec::new();
        let fields: Vec<_> = (0..5000)
            .map(|index| {
                class.field(
                    &format!("a/A{}", (file + index) % 150),
                    &format!("f{index}"),
                )
            })
            .collect();
        for index in 0..5000 {
            // Each gives to the one before it, so they are gone through again and again.
            let to = &fields[(index + 4999) % 5000][1];
            code.extend([&fields[index][0][..], to].concat());
        }
        for (index, field) in fields.iter().enumerate().take(200) {
            let name = class.load(&format!("AES/{file}/{index}"));
            code.extend([&name[..], &field[1]].concat());
        }
        let ask = class.call(DIGEST, "getInstance", KIND);
        code.extend([&fields[4000][0][..], &ask].concat());
        code.push(0xb1);
        classes.push((
            format!("A{file}.class"),
            class.build(&format!("a/A{file}"), &[code]),
        ));
    }
    let files: Vec<_> = classes
        .iter()
        .map(|(name, class)| (&name[..], &class[..]))
        .collect();
    let said = is_cheap("fields.jar", &zip(&files));
    assert!(said.contains("not read"), "{said}");
}

#[test]
fn long_names_in_many_files_cannot_fill_memory() {
    let long = "p".repeat(1_000_000);
    let class = asks("a/A", DIGEST, "MD5");
    let mut bytes = Vec::new();
    for index in 0..400 {
        let name = line("path", &format!("{index}/{long}.class"));
        bytes.extend(entry("x", b'x', &name));
        bytes.extend(entry("A.class", b'0', &class));
    }
    bytes.extend(END);
    let said = is_cheap("paths.tar.gz", &gzip(&bytes));
    assert!(said.contains("1 findings"), "{said}");
}

#[test]
fn many_methods_with_the_same_code_end_somewhere() {
    let shared = Assembly {
        methods: 400_000,
        code: &vec![0; 4_000_000],
        ..Assembly::default()
    };
    let long = Assembly {
        methods: 20_000,
        method: &"n".repeat(4_000_000),
        ..Assembly::default()
    };
    for (name, assembly) in [("code", shared), ("names", long)] {
        let said = is_cheap(name, &zip(&[("a.dll", &assembly.build())]));
        assert!(said.contains("too much work"), "{said}");
    }
}

#[test]
fn many_generators_before_many_sizes_end_somewhere() {
    let mut class = Class::default();
    let ask = [
        class.load("RSA"),
        class.call("java/security/KeyPairGenerator", "getInstance", KIND),
    ];
    let size = class.call("a/KeyX", "init", "(I)V");
    let code = [ask.concat().repeat(5_400), size.repeat(10_900)].concat();
    let class = class.build("a/A", &vec![code; 1_000]);
    let said = is_cheap("a.jar", &zip(&[("A.class", &class)]));
    assert!(said.contains("not read"), "{said}");
}

#[test]
fn what_a_checkout_has_is_not_said_to_be_used() {
    let mut detector = Cryptography::of_source([]);
    for _ in 0..2 {
        let answer = walk::bytes(&md5(), "A.class", &mut [&mut detector], Limits::default());
        let found = answer["findings"].to_string();
        assert!(found.contains(r#""evidence":"source""#), "{found}");
        assert!(!found.contains("own-call"), "{found}");
    }
}

#[test]
fn many_segments_of_the_same_bytes_end_somewhere() {
    let bytes = [made::GO, &vec![0; 8 << 20]].concat();
    let said = is_cheap("same.gz", &gzip(&made::elf(&vec![0x1000; 60_000], &bytes)));
    assert!(said.contains("could not be told"), "{said}");
}

#[test]
fn many_reasons_make_a_short_answer() {
    let mut bytes = Vec::new();
    for index in 0..200_000 {
        let block = format!("-----BEGIN X{index}-----\nAAAA\n-----END X-----\n");
        bytes.extend(block.into_bytes());
    }
    let said = is_cheap("labels.txt", &bytes);
    assert!(said.lines().count() < 1_100);
    assert!(said.contains("yet other reasons"));
}

#[test]
fn a_name_cannot_act_on_the_terminal() {
    let name = "a\x1b[2K\nfake.jar: read completely, 0 findings\u{202e}.py";
    let said = is_cheap("odd.zip", &zip(&[(name, b"x")]));
    assert_eq!(said.lines().count(), 2, "{said}");
    assert!(!said.contains(['\x1b', '\u{202e}']), "{said:?}");
}

#[test]
fn names_stay_plain_text_in_sarif() {
    let name = "../../../a [b](https://example.com) {0}.py";
    let answer = scan("odd.zip", &zip(&[(name, b"x")]), Limits::default());
    let class = asks("a/A[b](https://example.com){0}", DIGEST, "MD5");
    let found = scan(
        "../a.jar",
        &zip(&[("../A.class", &class)]),
        Limits::default(),
    );
    let artifact = |name, answer| Artifact {
        name,
        sha256: None,
        answer,
    };
    let log = sarif::log(&[artifact("odd.zip", &answer), artifact("../a.jar", &found)]);
    let text = log["runs"].to_string();
    assert!(text.contains(r"\\[b\\](https://example.com)"), "{text}");
    assert!(text.contains("{{0}}"), "{text}");
    let results = log["runs"][0]["results"].as_array().unwrap();
    assert!(!results.is_empty());
    for result in results {
        let place = &result["locations"][0]["physicalLocation"]["artifactLocation"]["uri"];
        let place = place.as_str().unwrap();
        assert!(place.split('/').all(|part| part != ".."), "{place}");
    }
}

const TEXT: (u32, u64) = (1, 6);
const DATA: (u32, u64) = (1, 2);

#[test]
fn a_small_program_cannot_ask_for_much_work() {
    // Many functions, all with the same long name.
    let mut names = vec![b'a'; 1 << 20];
    (names[0], names[(1 << 20) - 1]) = (0, 0);
    let row: Vec<u8> = [&[1, 0, 0, 0, 0x12, 0, 0, 0][..], &[0; 16]].concat();
    let rows = row.repeat(400_000);
    let bytes = library(62, &[(3, 0, &names, 0, 0), (11, 2, &rows, 1, 24)]);
    let said = is_cheap("liblong.so", &bytes);
    assert!(said.contains("too much work"), "{said}");

    // The same code and the same data, over and over, on each processor.
    let start = b"SHA256\0aes-256-gcm\0";
    let calls = [0xe8, 0, 0, 0, 0].repeat(1 << 18);
    let branches = [0, 0, 0, 0x94].repeat(1 << 18);
    for (machine, code) in [(62, &calls), (183, &branches)] {
        let data = start.repeat(1 << 16);
        let mut parts = vec![(TEXT.0, TEXT.1, &code[..], 0, 0); 20_000];
        parts.extend(vec![(DATA.0, DATA.1, &data[..], 0, 0); 20_000]);
        is_cheap("libsame.so", &library(machine, &parts));
    }
}

#[test]
fn what_a_program_brings_itself_is_found_or_said_to_be_unknown() {
    let nameless = "has code of its own";
    // Nothing but code.
    let empty = library(62, &[(TEXT.0, TEXT.1, &[0xc3; 64], 0, 0)]);
    let answer = scan("program", &empty, Limits::default());
    assert!(unread(&answer).contains(nameless), "{answer}");
    // The instruction that makes keys for AES, in both of its forms.
    for code in [
        &[0x66, 0x0f, 0x3a, 0xdf, 0xc8, 1][..],
        &[0xc4, 0xe3, 0x79, 0xdf, 0xc8, 1],
    ] {
        let code = [&[0x90; 32][..], code, &[0x90; 32]].concat();
        let bytes = library(62, &[(TEXT.0, TEXT.1, &code, 0, 0)]);
        let answer = scan("program", &bytes, Limits::default());
        assert_eq!(answer["findings"]["cryptography"][0]["name"], "AES");
        assert!(unread(&answer).contains(nameless), "{answer}");
    }
    // Those that encrypt also make hash tables fast.
    let round = [0x66, 0x0f, 0x38, 0xdc, 0xc1].repeat(4);
    let code = [&[0x90; 32][..], &round, &[0x90; 32]].concat();
    let bytes = library(62, &[(TEXT.0, TEXT.1, &code, 0, 0)]);
    let answer = scan("program", &bytes, Limits::default());
    assert!(unread(&answer).contains("AES instructions"), "{answer}");
    // A packed program is one that nothing is known of.
    let packed = [&empty[..], b"UPX!$Info: This file is packed with UPX"].concat();
    let answer = scan("program", &packed, Limits::default());
    assert_eq!(state(&answer), "not-covered", "{answer}");
    // And OpenSSL can be built in, without any of its names.
    let version = b"\0OpenSSL 3.5.4 30 Sep 2025\0";
    let parts = [
        (TEXT.0, TEXT.1, &[0xc3; 64][..], 0, 0),
        (DATA.0, DATA.1, &version[..], 0, 0),
    ];
    let answer = scan("program", &library(62, &parts), Limits::default());
    assert!(
        unread(&answer).contains("OpenSSL 3.5.4 built in"),
        "{answer}"
    );
}

/// An image of `docker save` with these layers.
fn image(layers: &[(&str, &[u8])], names: &[&str]) -> Vec<u8> {
    let manifest = json!([{"Config": "none.json", "Layers": names}]).to_string();
    let mut entries: Vec<_> = layers
        .iter()
        .map(|(name, layer)| (*name, b'0', *layer))
        .collect();
    entries.push(("manifest.json", b'0', manifest.as_bytes()));
    tar(&entries)
}

#[test]
fn a_layer_that_is_not_there_is_named() {
    let class = md5();
    let layer = tar(&[("app/A.class", b'0', &class)]);
    let bytes = image(&[("a/layer.tar", &layer)], &["a/layer.tar", "b/layer.tar"]);
    is_reported(
        "image.tar",
        &bytes,
        "b/layer.tar: is a layer of an image and is not in it",
    );
    // One that isn't an archive is not a layer that was read, either.
    let bytes = image(
        &[
            ("a/layer.tar", &layer),
            ("b/layer.tar", b"\0\x01\x02nothing"),
        ],
        &["a/layer.tar", "b/layer.tar"],
    );
    is_reported("image.tar", &bytes, "b/layer.tar");
}

#[test]
fn an_index_that_leads_to_itself_ends_somewhere() {
    // Each of a few documents names the next a thousand times.
    let digest = |number: usize| format!("{number:064x}");
    let mut files = Vec::new();
    for number in 0..5 {
        let next = json!({"digest": format!("sha256:{}", digest(number + 1))});
        let text = json!({"manifests": vec![next; 1000]}).to_string();
        files.push((format!("blobs/sha256/{}", digest(number)), text));
    }
    files.push(("index.json".to_owned(), files[0].1.clone()));
    let entries = files
        .iter()
        .map(|(name, text)| (&**name, b'0', text.as_bytes()));
    let said = is_cheap("image.tar", &tar(&entries.collect::<Vec<_>>()));
    assert!(said.contains("image"), "{said}");
}

#[test]
fn many_layers_over_many_deep_files_end_somewhere() {
    let class = md5();
    let deep = "a/".repeat(1900);
    let names: Vec<_> = (0..2000)
        .map(|file| format!("{deep}{file}.class"))
        .collect();
    let entries: Vec<_> = names
        .iter()
        .map(|name| (&**name, b'0', &class[..]))
        .collect();
    let mut long = Vec::new();
    for (name, kind, contents) in entries {
        long.extend(entry("long", b'x', &line("path", name)));
        long.extend(entry("short", kind, contents));
    }
    long.extend(END);
    let small = tar(&[("b", b'0', b"b")]);
    let layers: Vec<_> = (0..900).map(|layer| format!("{layer}/layer.tar")).collect();
    let mut all = vec![(&*layers[0], &long[..])];
    all.extend(layers[1..].iter().map(|name| (&**name, &small[..])));
    let names: Vec<_> = layers.iter().map(|name| &**name).collect();
    is_cheap("image.tar", &image(&all, &names));
}

/// A static library with these members. Each name is as the format has it.
fn members(members: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = b"!<arch>\n".to_vec();
    for (name, contents) in members {
        let size = contents.len();
        out.extend(format!("{name:<16}{:<32}{size:<10}`\n", "0").bytes());
        out.extend(*contents);
        out.resize(out.len().next_multiple_of(2), b'\n');
    }
    out
}

#[test]
fn members_of_a_library_have_their_whole_names() {
    let class = md5();
    let gnu = members(&[("//", b"a_name_that_is_long.class/\n"), ("/0", &class)]);
    let bsd = members(&[(
        "#1/28",
        &[b"a_name_that_is_long.class\0\0\0", &class[..]].concat(),
    )]);
    for bytes in [gnu, bsd] {
        let answer = scan("lib.a", &bytes, Limits::default());
        let place = "lib.a!/a_name_that_is_long.class\"";
        assert!(answer["findings"].to_string().contains(place), "{answer}");
    }
    // Names that lead nowhere.
    is_found("lib.a", &members(&[("//", b"x"), ("/99", &class)]));
    is_reported("lib.a", &members(&[("#1/9999", &class)]), "damaged");
}

#[test]
fn data_of_a_system_is_known_by_more_than_its_name() {
    let terminal = [0x1a, 1, 0x30, 0, 0xff, 0, 1, 2];
    for (path, bytes, inert) in [
        ("zoneinfo/UTC", &b"TZif2\0\0\0"[..], true),
        ("zoneinfo/UTC", b"\0\x01\x02\x03", false),
        ("terminfo/x/xterm", &terminal, true),
        ("other/x/xterm", &terminal, false),
        (
            "locale/C/LC_TIME",
            b"\x17\x11\x03\x20\x01\0\0\0\x0c\0\0\0Mon\0",
            true,
        ),
        (
            "locale/C/LC_CTYPE",
            b"\x17\x11\x03\x20\x7fELF\x02\x01\x01\0",
            false,
        ),
        (
            "lib/libc.so",
            b"/* GNU ld script\n*/\nGROUP ( libc.so.6 )",
            true,
        ),
        ("lib/libc.so", b"GROUP ( libc.so.6 )", false),
    ] {
        let bytes = tar(&[(&format!("usr/share/{path}"), b'0', bytes)]);
        let answer = scan("root.tar", &bytes, Limits::default());
        assert_eq!(state(&answer) == "covered", inert, "{path}: {answer}");
    }
}

/// The names of what a source file asks for, with the function that does.
fn asked(name: &str, source: &str) -> Vec<String> {
    let answer = scan(name, source.as_bytes(), Limits::default());
    let mut out = Vec::new();
    for finding in answer["findings"]["cryptography"].as_array().unwrap() {
        for place in finding["occurrences"].as_array().unwrap() {
            if place["evidence"] == "source" {
                let caller = place["caller"].as_str().unwrap_or("-");
                let name = finding["name"].as_str().unwrap();
                out.push(format!("{name} {caller} {}", place["line"]));
            }
        }
    }
    out
}

#[test]
fn source_of_c_is_read_as_a_compiler_would() {
    for (source, expected) in [
        ("int f() { return EVP_md5() != 0; }", &["MD5 f 1"][..]),
        // Not code.
        ("// EVP_md5()\n/* EVP_md5()\n */ char *a = \"EVP_md5()\";", &[]),
        ("const EVP_MD *EVP_md5(void);", &[]),
        ("#if 0\nint f() { EVP_md5(); }\n#endif\nint x;", &[]),
        ("#if 0\n#else\nint f() { EVP_md5(); }\n#endif", &["MD5 f 3"]),
        // A type, a size and a name of the project's own.
        ("int f() { MD5_CTX c; use(MD5_DIGEST_LENGTH, sha256sum); }", &[]),
        // Handed on, and in a table.
        ("int f() { return use(EVP_md5); }", &["MD5 f 1"]),
        ("struct a b[] = {\n{ 1, EVP_md5 } };", &["MD5 - 2"]),
        // Both sides of a choice, whose braces only fit one at a time.
        (
            "void f() {\n#ifdef A\nif (a) { EVP_md5();\n#else\nif (b) { EVP_sha1();\n#endif\n} }\nvoid g() { EVP_sha256(); }",
            &["MD5 f 3", "SHA-1 f 5", "SHA-256 g 8"],
        ),
        // Names and values that come from elsewhere in the file.
        (
            "#define NAME \\\n \"aes-128\" /* */ \"-cbc\"\nint f() { EVP_get_cipherbyname(NAME); }",
            &["AES-CBC-128 f 3"],
        ),
        (
            "static const char name[] = \"sha256\";\nint f() { EVP_get_digestbyname(name); }",
            &["SHA-256 f 2"],
        ),
        (
            "int f(int a) { EVP_get_digestbyname(a ? \"md5\" : \"sha1\"); }",
            &["MD5 f 1", "SHA-1 f 1"],
        ),
        ("int f() { gcry_md_open(&h, GCRY_MD_SHA256, 0); }", &["SHA-256 f 1"]),
        ("int f() { EVP_PKEY_Q_keygen(0, 0, \"EC\", \"P-256\"); }", &["EC-P-256 f 1"]),
        ("int f() { EC_KEY_new_by_curve_name(NID_X9_62_prime256v1); }", &["EC-P-256 f 1"]),
        ("#include <nettle/sha2.h>\nint f() { sha256_init(&c); }", &["SHA-256 f 2"]),
        // Names of functions, however they are declared.
        (
            "namespace a { struct B { int c() { EVP_md5(); } }; }",
            &["MD5 a::B::c 1"],
        ),
        (
            "a::B::~B() noexcept(true) { EVP_md5(); }",
            &["MD5 a::B::~B 1"],
        ),
        (
            "extern \"C\" { __attribute__((used)) API(int) f(int a) { EVP_md5(); } }",
            &["MD5 f 1"],
        ),
        // The project's own.
        (
            "void sha256_transform(int *a) {\n}",
            &["SHA-256 sha256_transform 1"],
        ),
        (
            "int k[] = {\n0x428a2f98, 0x71374491,\n0xb5c0fbcf, 0xe9b5dba5 };",
            &["SHA-256 - 2"],
        ),
        ("auto a = R\"x(\" EVP_md5() )\" )x\"; int f() { EVP_sha1(); }", &["SHA-1 f 1"]),
    ] {
        assert_eq!(asked("a.cpp", source), expected, "{source}");
    }
    for (source, reason) in [
        (
            "int f(char *a) { EVP_get_digestbyname(a); }",
            "when it runs",
        ),
        ("int f() { /* EVP_md5(); }", "ends in the middle"),
        ("CryptoPP::SHA256 hash;", "Crypto++"),
    ] {
        let answer = scan("a.cpp", source.as_bytes(), Limits::default());
        assert!(unread(&answer).contains(reason), "{answer}");
    }
    // Another language with the same ending.
    let answer = scan("a.m", b"x = md5('a');", Limits::default());
    assert_eq!(state(&answer), "not-covered", "{answer}");
}

#[test]
fn source_that_never_ends_ends_somewhere() {
    let many = 300_000;
    for text in [
        "EVP_get_digestbyname(".repeat(many),
        "{".repeat(many),
        "void f() {".repeat(many),
        "#if 1\n{".repeat(many),
        "#if 0\n".repeat(many),
        "a(".repeat(many) + "{",
        "API(a) ".repeat(many) + "{",
        "#define A B B B B B B B B\n#define B A A A A A A A A\n".to_owned()
            + &"void f() { EVP_get_digestbyname(A); }\n".repeat(many / 4),
        "0x428a2f98,".repeat(many),
        "x = ".repeat(many),
    ] {
        is_cheap("a.c", text.as_bytes());
    }
}

fn finds(answer: &Value, name: &str) -> bool {
    answer["findings"].to_string().contains(name)
}

/// A library for Linux with these texts in its data, that calls these functions
/// and has these of its own.
fn with_names(calls: &[&str], own: &[&str], texts: &[u8]) -> Vec<u8> {
    let mut names = vec![0];
    let mut rows = |all: &[&str], kind: u8, part: u8| {
        let mut rows = vec![0; 24];
        for name in all {
            rows.extend((names.len() as u32).to_le_bytes());
            rows.extend([kind, 0, part, 0]);
            rows.extend([0; 16]);
            names.extend(name.bytes().chain([0]));
        }
        rows
    };
    let (called, had) = (rows(calls, 0x10, 0), rows(own, 0x02, 4));
    let parts = [
        (3, 0, &names[..], 0, 0),
        (11, 2, &called, 1, 24),
        (2, 0, &had, 1, 24),
        (TEXT.0, TEXT.1, &[0xc3; 64], 0, 0),
        (DATA.0, DATA.1, texts, 0, 0),
    ];
    library(62, &parts)
}

#[test]
fn code_of_its_own_is_never_said_to_be_read_completely() {
    for (own, found) in [
        ("rc4", true),
        ("arcfour_stream", true),
        ("crypt_buffer", false),
    ] {
        let answer = scan(
            "tool",
            &with_names(&[], &[own], b"text\0"),
            Limits::default(),
        );
        assert_eq!(finds(&answer, "RC4"), found, "{own}: {answer}");
        assert!(unread(&answer).contains("has code of its own"), "{answer}");
    }
}

#[test]
fn libraries_that_a_program_loads_itself_are_named() {
    let texts = b"/usr/lib/libcrypto.so.3\0EVP_md5\0EVP_Digest\0MD5\0";
    let answer = scan(
        "tool",
        &with_names(&["dlopen", "dlsym"], &[], texts),
        Limits::default(),
    );
    assert!(finds(&answer, "MD5"), "{answer}");
    assert!(
        unread(&answer).contains("can load libcrypto.so.3 when it runs"),
        "{answer}"
    );
    // The same texts in one that can't load anything say nothing.
    let answer = scan(
        "tool",
        &with_names(&["puts"], &[], texts),
        Limits::default(),
    );
    assert!(!finds(&answer, "MD5"), "{answer}");
    // And one that loads something else is like any other.
    let answer = scan(
        "tool",
        &with_names(&["dlopen"], &[], b"libfoo.so\0"),
        Limits::default(),
    );
    assert!(!unread(&answer).contains("when it runs"), "{answer}");
}

fn word(bytes: &[u8], at: usize) -> usize {
    u32::from_le_bytes(*bytes[at..].first_chunk().unwrap()) as usize
}

/// Where the list of sections of a program for Windows is, and where in the file
/// an address of it is.
fn windows(bytes: &[u8]) -> (usize, impl Fn(usize) -> usize + use<>) {
    let start = word(bytes, 60);
    let short = |at: usize| word(bytes, at) & 0xffff;
    let list = start + 24 + short(start + 20);
    let all: Vec<_> = (0..short(start + 6))
        .map(|index| {
            let at = list + 40 * index;
            (
                word(bytes, at + 12),
                word(bytes, at + 16),
                word(bytes, at + 20),
            )
        })
        .collect();
    let place = move |address: usize| {
        let part = all
            .iter()
            .find(|(from, size, _)| (*from..from + size).contains(&address));
        address - part.unwrap().0 + part.unwrap().2
    };
    (list, place)
}

#[test]
fn a_program_without_its_code_still_tells_what_it_calls() {
    let mut bytes = built("c-windows-amd64.exe.zst");
    let (list, _) = windows(&bytes);
    assert!(bytes[list..].starts_with(b".text\0"));
    bytes[list + 16..list + 20].fill(0);
    let answer = scan("tool.exe", &bytes, Limits::default());
    assert!(finds(&answer, "AES"), "{answer}");
    assert!(
        unread(&answer).contains("code that is not in the file"),
        "{answer}"
    );
}

#[test]
fn functions_called_by_their_numbers_are_reported() {
    let mut bytes = built("c-windows-amd64.exe.zst");
    let (_, place) = windows(&bytes);
    let start = word(&bytes, 60);
    let mut at = place(word(&bytes, start + 24 + 112 + 8));
    while word(&bytes, at + 12) != 0 {
        if bytes[place(word(&bytes, at + 12))..]
            .to_ascii_lowercase()
            .starts_with(b"bcrypt.dll")
        {
            for list in [at, at + 16] {
                let mut row = place(word(&bytes, list));
                while word(&bytes, row) != 0 {
                    bytes[row..row + 8].copy_from_slice(&(1_u64 << 63 | 1).to_le_bytes());
                    row += 8;
                }
            }
        }
        at += 20;
    }
    let answer = scan("tool.exe", &bytes, Limits::default());
    assert!(
        unread(&answer).contains("functions of bcrypt.dll by their numbers"),
        "{answer}"
    );
}

#[test]
fn a_program_without_a_list_of_sections_still_tells_what_it_calls() {
    let mut bytes = built("c-linux-amd64.zst");
    bytes[0x28..0x30].fill(0);
    bytes[0x3c..0x40].fill(0);
    let answer = scan("tool", &bytes, Limits::default());
    assert!(finds(&answer, "MD5"), "{answer}");
    // A damaged one says so.
    let dynamic = (0..13)
        .map(|index| 64 + 56 * index)
        .find(|at| word(&bytes, *at) == 2);
    let at = word(&bytes, dynamic.unwrap() + 8);
    bytes[at + 8..at + 16].fill(0xff);
    is_reported("tool", &bytes, "could not be read");
}

#[test]
fn addresses_at_the_end_of_everything_do_not_lose_a_program() {
    // adrp x16, the last page of all; ldr x17, [x16, as far as it goes]
    let code: Vec<u8> = [0xf0ff_fff0_u32, 0xf97f_fe11]
        .iter()
        .flat_map(|word| word.to_le_bytes())
        .collect();
    let answer = scan(
        "tool",
        &library(183, &[(TEXT.0, TEXT.1, &code.repeat(8), 0, 0)]),
        Limits::default(),
    );
    assert_eq!(state(&answer), "partial", "{answer}");
    assert!(!unread(&answer).contains("broke"), "{answer}");
}

#[test]
fn a_program_in_the_list_of_a_library_is_read() {
    let own = {
        let library = built("libown.a");
        let start = library
            .windows(4)
            .position(|four| four == b"\x7fELF")
            .unwrap();
        library[start..].to_vec()
    };
    for name in ["__.SYMDEF_a_mem/", "__.SYMDEF", "/SYM64/", "/", "//"] {
        for bytes in [
            members(&[(name, &own)]),
            members(&[("a/", b"text"), (name, &own)]),
            members(&[("/", &[0; 4]), (name, &own)]),
        ] {
            let answer = scan("lib.a", &bytes, Limits::default());
            assert!(finds(&answer, "SHA-256"), "{name}: {answer}");
        }
    }
}

fn digest(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// An image as OCI has it, for these processors, each with its layers. All have
/// this history.
fn layout(images: &[(&str, &[&[u8]])], history: &Value) -> Vec<(String, Vec<u8>)> {
    let mut parts = Vec::new();
    let mut put = |bytes: Vec<u8>| {
        let name = digest(&bytes);
        let part = (format!("blobs/sha256/{name}"), bytes);
        if !parts.contains(&part) {
            parts.push(part);
        }
        json!({"digest": format!("sha256:{name}")})
    };
    let mut all = Vec::new();
    for (processor, layers) in images {
        let config = json!({"os": "linux", "architecture": processor, "history": history,
            "config": {"Env": ["KEY=hunter2"], "Labels": {"key": "hunter2"}}});
        let config = put(config.to_string().into());
        let layers: Vec<_> = layers.iter().map(|layer| put(layer.to_vec())).collect();
        let mut image = put(json!({"config": config, "layers": layers})
            .to_string()
            .into());
        image["platform"] = json!({"os": "linux", "architecture": processor});
        all.push(image);
    }
    parts.push((
        "index.json".to_owned(),
        json!({"manifests": all}).to_string().into(),
    ));
    parts
}

fn packed(parts: &[(String, Vec<u8>)]) -> Vec<u8> {
    let entries: Vec<_> = parts
        .iter()
        .map(|(name, bytes)| (&**name, b'0', &**bytes))
        .collect();
    tar(&entries)
}

/// The document that people get about this image.
fn told(bytes: &[u8]) -> String {
    let answer = scan("image.tar", bytes, Limits::default());
    let artifact = Artifact {
        name: "image.tar",
        sha256: None,
        answer: &answer,
    };
    let artifacts = [artifact];
    format!("{}{}", cyclonedx::bill(&artifacts), sarif::log(&artifacts))
}

#[test]
fn a_layer_is_told_as_every_image_has_it() {
    let app = tar(&[("app/A.class", b'0', &md5())]);
    let other = tar(&[("etc/name", b'0', b"name")]);
    let gone = tar(&[("app/A.class", b'0', b"")]);
    let image = |images: &[(&str, &[&[u8]])]| told(&packed(&layout(images, &json!([]))));

    // The same layer again puts back what it has.
    let text = image(&[("amd64", &[&other, &app, &gone, &app])]);
    assert!(text.contains("in layers 2 and 4 of 4"), "{text}");
    assert!(!text.contains("replaced"), "{text}");

    // One image replaces the file, and the other has it.
    let hides: (&str, &[&[u8]]) = ("amd64", &[&other, &app, &gone]);
    let shows: (&str, &[&[u8]]) = ("arm64", &[&other, &app]);
    for images in [[hides, shows], [shows, hides]] {
        let text = image(&images);
        let expected =
            "in layer 2 of 2 for linux/arm64; in layer 2 of 3, replaced in layer 3 for linux/amd64";
        assert!(text.contains(expected), "{text}");
    }
}

#[test]
fn a_part_of_an_image_is_what_its_digest_says_or_is_reported() {
    let app = tar(&[("app/A.class", b'0', &md5())]);
    let history = json!([{"created_by": "COPY a /etc/a"}]);
    let whole = layout(&[("amd64", &[&app])], &history);
    let changed = "digest is not the one that the image gives";
    let layer = format!("sha256:{}", digest(&app));
    let answer = scan("image.tar", &packed(&whole), Limits::default());
    assert!(!unread(&answer).contains(changed), "{answer}");
    assert!(answer["images"].to_string().contains(&layer), "{answer}");
    assert!(
        answer["images"].to_string().contains("COPY a /etc/a"),
        "{answer}"
    );
    // The settings, the layer and the list of layers, each with something more.
    for part in 0..3 {
        let mut parts = whole.clone();
        let bytes = &mut parts[part].1;
        if part == 1 {
            *bytes = tar(&[("app/A.class", b'0', &md5()), ("b", b'0', b"b")]);
        } else {
            bytes.push(b' ');
        }
        let bytes = packed(&parts);
        is_reported("image.tar", &bytes, changed);
        let images = scan("image.tar", &bytes, Limits::default())["images"].to_string();
        assert_eq!(images.contains(&layer), part != 1, "{images}");
        assert_eq!(images.contains("COPY a /etc/a"), part != 0, "{images}");
    }
    // The same part twice, and not the same.
    let mut parts = whole.clone();
    parts.insert(0, (whole[1].0.clone(), b"other".to_vec()));
    is_reported("image.tar", &packed(&parts), "digest could not be checked");
    // `docker save` has the digests of its layers in the settings.
    for (given, right) in [
        (layer.clone(), true),
        (format!("sha256:{}", "0".repeat(64)), false),
    ] {
        let config = json!({"rootfs": {"diff_ids": [given]}}).to_string();
        let name = format!("{}.json", digest(config.as_bytes()));
        let manifest = json!([{"Config": name, "Layers": ["a/layer.tar"]}]).to_string();
        let bytes = tar(&[
            ("a/layer.tar", b'0', &app),
            (&name, b'0', config.as_bytes()),
            ("manifest.json", b'0', manifest.as_bytes()),
        ]);
        let answer = scan("image.tar", &bytes, Limits::default());
        assert_eq!(unread(&answer).contains(changed), !right, "{answer}");
        assert_eq!(
            answer["images"].to_string().contains(&layer),
            right,
            "{answer}"
        );
    }
}

#[test]
fn documents_of_an_image_that_say_nothing_or_other_things_are_reported() {
    let app = tar(&[("app/A.class", b'0', &md5())]);
    let other = tar(&[("b", b'0', b"b")]);
    let whole = layout(&[("amd64", &[&app, &other])], &json!([]));
    let last = whole.len() - 1;
    let mut parts = whole.clone();
    parts[last].1 = b"{not json".to_vec();
    is_reported(
        "image.tar",
        &packed(&parts),
        "index.json: describes an image",
    );
    parts[last].1 = [&b"{"[..], &vec![b' '; 5 << 20], b"}"].concat();
    is_reported(
        "image.tar",
        &packed(&parts),
        "index.json: describes images in more",
    );
    // The layers the other way round.
    let path = |layer: &[u8]| format!("blobs/sha256/{}", digest(layer));
    for (layers, agrees) in [
        ([path(&app), path(&other)], true),
        ([path(&other), path(&app)], false),
    ] {
        let mut parts = whole.clone();
        let manifest = json!([{"Layers": layers}]).to_string();
        parts.push(("manifest.json".to_owned(), manifest.into()));
        let answer = scan("image.tar", &packed(&parts), Limits::default());
        assert_eq!(
            unread(&answer).contains("describes other layers"),
            !agrees,
            "{answer}"
        );
    }
}

#[test]
fn what_an_image_was_made_with_stays_out_of_reports() {
    let app = tar(&[("app/A.class", b'0', &md5())]);
    let history: Vec<_> = [
        "RUN echo correcthorse | login admin",
        "RUN login admin hunter2",
        "RUN |1 KEY=hunter2 /bin/sh -c make",
        "ADD https://host/download/ghp_hunter2/file.tgz /x",
        "COPY [x](https://evil.example/) \u{202e}{0}\u{1b}[2J /x",
    ]
    .map(|by| json!({"created_by": by}))
    .into();
    let layers: Vec<_> = (0..history.len() - 1)
        .map(|layer| tar(&[("name", b'0', format!("{layer}").as_bytes())]))
        .collect();
    let mut layers: Vec<&[u8]> = layers.iter().map(|layer| &**layer).collect();
    layers.push(&app);
    let images = [("am\u{202e}\u{1b}[2Jd64](https://evil.example)", &layers[..])];
    let text = told(&packed(&layout(&images, &json!(history))));
    assert!(text.contains("RUN login (cut)"), "{text}");
    for secret in [
        "hunter2",
        "correcthorse",
        "evil.example/",
        "](",
        "\u{202e}",
        "\\u001b",
    ] {
        assert!(!text.contains(secret), "{secret}: {text}");
    }
    // What `docker save` calls a layer is text of the image, too.
    let name = "a/1](evil.example){0}/layer.tar";
    let text = told(&image(&[(name, &app)], &[name]));
    let layer = text.split("oyzu-cbom:layer").nth(1).unwrap();
    assert!(!layer[..80].contains("evil"), "{layer}");
}

#[test]
fn many_images_with_many_layers_make_a_short_answer() {
    let names: Vec<_> = (0..1000).map(|layer| layer.to_string()).collect();
    let folder = "r".repeat(3_800);
    let one = json!([{"Config": "c", "Layers": names}]).to_string();
    let all = json!(vec![json!({"Config": "c", "Layers": names}); 256]).to_string();
    let mut files: Vec<_> = (0..1000)
        .map(|index| (format!("{index}{folder}"), &one))
        .collect();
    files.push((folder.clone(), &all));
    let mut bytes = Vec::new();
    for (folder, text) in &files {
        let path = format!("{folder}/manifest.json");
        bytes.extend(entry("long", b'x', &line("path", &path)));
        bytes.extend(entry("short", b'0', text.as_bytes()));
    }
    bytes.extend(END);
    let start = Instant::now();
    is_cheap("image.tar.gz", &gzip(&bytes));
    assert!(start.elapsed() < Duration::from_secs(10));
}
