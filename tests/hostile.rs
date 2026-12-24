//! Artifacts that are broken, or made to break what reads them.

use flate2::{write::GzEncoder, Compression};
use oyzu_cbom::{
    crypto::Cryptography,
    cyclonedx::{self, Artifact},
    walk::{self, Limits},
};
use serde_json::Value;
use std::{
    fs,
    io::{Cursor, Read, Write},
    path::Path,
    time::{Duration, Instant},
};
use zip::{write::SimpleFileOptions, ZipWriter};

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

fn zip(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = ZipWriter::new(Cursor::new(Vec::new()));
    for (name, bytes) in files {
        out.start_file(*name, SimpleFileOptions::default()).unwrap();
        out.write_all(bytes).unwrap();
    }
    out.finish().unwrap().into_inner()
}

fn gzip(bytes: &[u8]) -> Vec<u8> {
    let mut out = GzEncoder::new(Vec::new(), Compression::best());
    out.write_all(bytes).unwrap();
    out.finish().unwrap()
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
