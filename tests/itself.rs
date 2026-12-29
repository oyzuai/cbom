//! This program looks for the marks of others, so it has all of them in it. It must
//! not take itself for one of those, and has to find what it does use.

use serde_json::Value;
use std::process::Command;

#[test]
fn finds_in_itself_what_it_uses_and_nothing_else() {
    let program = env!("CARGO_BIN_EXE_oyzu-cbom");
    let made = Command::new(program).args(["scan", program]).output();
    let made = made.expect("it runs");
    let said = String::from_utf8_lossy(&made.stderr);
    for other in [
        "packed",
        "Node",
        "Deno",
        "Bun",
        "single-file",
        "Go program",
        "built in,",
    ] {
        assert!(!said.contains(other), "{said}");
    }
    let bill: Value = serde_json::from_slice(&made.stdout).expect("a list");
    let all = bill["components"].as_array().expect("components");
    let found: Vec<&str> = all
        .iter()
        .filter(|one| one["type"] == "cryptographic-asset")
        .filter_map(|one| one["name"].as_str())
        .collect();
    // Without optimization, what opens zip files still has the code for a password.
    let used = |name: &&str| ["SHA-1", "SHA-256", "SHA-512", "ZipCrypto"].contains(name);
    // An installer for a Mac says in one of these what is in it.
    for name in ["SHA-1", "SHA-256", "SHA-512"] {
        assert!(found.contains(&name), "{found:?} {said}");
    }
    if found.contains(&"scrypt") {
        use object::{Object, ObjectSection};

        let bytes = std::fs::read(program).unwrap();
        let object = object::File::parse(bytes.as_slice()).unwrap();
        for (index, pattern) in [b"\0$7$\0".as_slice(), b"$scrypt$"].into_iter().enumerate() {
            for (at, _) in bytes
                .windows(pattern.len())
                .enumerate()
                .filter(|(_, b)| *b == pattern)
            {
                let name = object
                    .sections()
                    .find(|section| {
                        section
                            .file_range()
                            .is_some_and(|(start, len)| (start..start + len).contains(&(at as u64)))
                    })
                    .and_then(|section| section.name().ok())
                    .unwrap_or("outside sections");
                eprintln!("scrypt marker {index} in {name} at {at:#x}");
            }
        }
    }
    assert!(found.iter().all(used), "{found:?} {said}\n{bill}");
}

/// The Windows runtime looks up functions by name. Other strings in the executable
/// are not necessarily the names that it looks up.
#[cfg(windows)]
#[test]
fn a_native_program_can_contain_a_name_as_text() {
    let text = std::hint::black_box(b"\0EVP_PBE_scrypt\0");
    let sample = std::env::current_exe().unwrap();
    let made = Command::new(env!("CARGO_BIN_EXE_oyzu-cbom"))
        .arg("scan")
        .arg(sample)
        .output()
        .unwrap();
    assert!(made.status.success());
    let bill = String::from_utf8(made.stdout).unwrap();
    let name = std::str::from_utf8(&text[1..text.len() - 1]).unwrap();
    assert!(!bill.contains(name), "{bill}");
}

/// A release has the licences of its libraries beside it, and those name what they do.
#[test]
fn takes_a_list_of_licences_for_no_setting() {
    let folder = std::env::temp_dir().join(format!("oyzu-cbom-itself-{}", std::process::id()));
    let of = |name: &str| {
        std::fs::create_dir_all(&folder).expect("a folder");
        std::fs::write(
            folder.join(name),
            "sha2 0.11.3: MIT\nThe code for AES-256-GCM is that of its authors.\n",
        )
        .expect("a file");
        let program = env!("CARGO_BIN_EXE_oyzu-cbom");
        let made = Command::new(program).arg("scan").arg(&folder).output();
        std::fs::remove_dir_all(&folder).expect("it is there");
        String::from_utf8_lossy(&made.expect("it runs").stderr).into_owned()
    };
    let kept = of("THIRD-PARTY-LICENSES.txt");
    assert!(!kept.contains("names cryptography"), "{kept}");
    let other = of("settings.txt");
    assert!(other.contains("names cryptography"), "{other}");
}
