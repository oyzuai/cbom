//! What the tests of packages and images have in common.

#[path = "../limit/mod.rs"]
mod limit;

use oyzu_cbom::{
    crypto::Cryptography,
    walk::{self, Limits},
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Read,
    path::Path,
    process::Command,
    sync::atomic::{AtomicUsize, Ordering},
    time::Instant,
};

pub fn scan(name: &str, bytes: &[u8]) -> Value {
    let mut detector = Cryptography::new([]);
    walk::bytes(bytes, name, &mut [&mut detector], Limits::default())
}

pub fn unread(answer: &Value) -> String {
    answer["detectors"][0]["parts"].to_string()
}

pub fn is_covered(name: &str, bytes: &[u8]) {
    let answer = scan(name, bytes);
    assert_eq!(answer["detectors"][0]["state"], "covered", "{answer}");
}

/// The class that asks for MD5 was read.
pub fn is_found(name: &str, bytes: &[u8]) {
    let answer = scan(name, bytes);
    assert!(answer["findings"].to_string().contains("MD5"), "{answer}");
}

pub fn is_reported(name: &str, bytes: &[u8], reason: &str) {
    let answer = scan(name, bytes);
    assert_ne!(answer["detectors"][0]["state"], "covered", "{answer}");
    assert!(unread(&answer).contains(reason), "{name}: {answer}");
}

pub fn built(name: &str) -> Vec<u8> {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/built");
    fs::read(folder.join(name)).unwrap()
}

/// One of those that `images.sh` and `windows.sh` in `tests/corpus` write.
pub fn image(name: &str) -> Vec<u8> {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/images");
    let packed = fs::read(folder.join(format!("{name}.zst"))).unwrap();
    let mut bytes = Vec::new();
    let mut decoder = ruzstd::decoding::StreamingDecoder::new(&packed[..]).unwrap();
    decoder.read_to_end(&mut bytes).unwrap();
    bytes
}

/// The jar has the digest that its own build gave it.
pub fn knows_what_is_inside(answer: &Value) {
    let digest = Sha256::digest(built("planted.jar"));
    let digest: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
    let mut inside = answer["containers"].as_array().unwrap().iter();
    assert!(
        inside.any(|one| one["sha256"] == digest.as_str()
            && one["path"].as_str().unwrap().ends_with("/app.jar")),
        "{answer}"
    );
}

/// Numbers that look random and are the same in each run.
pub struct Numbers(pub u64);

impl Numbers {
    pub fn below(&mut self, end: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % end as u64) as usize
    }
}

/// Whatever is broken, there is an answer, and soon. One cut short is never
/// called complete.
pub fn survives(name: &str, whole: &[u8], rounds: usize) {
    let mut numbers = Numbers(0x9e37_79b9_7f4a_7c15);
    for round in 0..rounds {
        let mut bytes = whole.to_vec();
        if round % 4 == 0 {
            bytes.truncate(numbers.below(whole.len()));
        } else {
            let reach = if round % 2 == 0 { 4096 } else { whole.len() };
            for _ in 0..=numbers.below(32) {
                let at = numbers.below(reach.min(bytes.len()));
                bytes[at] = match numbers.below(3) {
                    0 => 0xff,
                    1 => 0,
                    _ => numbers.below(256) as u8,
                };
            }
        }
        let start = Instant::now();
        let answer = scan(name, &bytes);
        let took = start.elapsed();
        assert!(took < limit::seconds(20), "{name} {round}: {took:?}");
        // Between two archives there can be zeros, and one cut there is whole.
        let is_whole = round % 4 != 0 || bytes.ends_with(&[0]) && whole[bytes.len()] == 0;
        assert!(
            is_whole || answer["detectors"][0]["state"] != "covered",
            "{name} cut to {} bytes: {answer}",
            bytes.len()
        );
    }
}

/// The whole program reads this in little time and memory, and has an answer. It
/// returns what it says to a person.
pub fn is_cheap(name: &str, bytes: &[u8]) -> String {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let next = NEXT.fetch_add(1, Ordering::Relaxed);
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR"));
    let folder = folder.join(format!("packs-{}-{next}", std::process::id()));
    fs::create_dir_all(&folder).unwrap();
    let path = folder.join(name);
    fs::write(&path, bytes).unwrap();
    let mut command = if cfg!(target_os = "linux") {
        // In KiB, and of addresses, of which a program has more than it uses.
        let mut shell = Command::new("sh");
        shell.args(["-c", "ulimit -v 1300000 && exec \"$0\" \"$@\""]);
        shell.arg(env!("CARGO_BIN_EXE_oyzu-cbom"));
        shell
    } else {
        Command::new(env!("CARGO_BIN_EXE_oyzu-cbom"))
    };
    let start = Instant::now();
    let ran = command.arg("scan").arg(&path).output().unwrap();
    let took = start.elapsed();
    let said = String::from_utf8(ran.stderr).unwrap();
    eprintln!("{name}: {} bytes, {took:?}", bytes.len());
    assert!(ran.status.success(), "{name}: {said}");
    assert!(took < limit::seconds(30), "{name}: {took:?}");
    assert!(ran.stdout.len() < 4 << 20, "{name}: a long answer");
    fs::remove_dir_all(folder).unwrap();
    said
}

/// The one in `corpus/cert.pem` is found at this place.
pub fn has_certificate(name: &str, bytes: &[u8], place: &str) {
    let answer = scan(name, bytes);
    let mut found = answer["findings"]["cryptography"]
        .as_array()
        .unwrap()
        .iter();
    let is_there = |one: &serde_json::Value| {
        let text = one.to_string();
        text.contains("rsa.example") && text.contains(place)
    };
    assert!(found.any(is_there), "{name} {place}: {answer}");
}
