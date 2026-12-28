use oyzu_cbom::{
    crypto::Cryptography,
    walk::{self, Limits},
};
use serde_json::Value;

fn scan(bytes: &[u8], name: &str) -> Value {
    let mut detector = Cryptography::new([]);
    walk::bytes(bytes, name, &mut [&mut detector], Limits::default())
}

fn tls(answer: &Value) -> &Value {
    answer["findings"]["cryptography"]
        .as_array()
        .unwrap()
        .iter()
        .find(|finding| finding["name"] == "TLS")
        .unwrap()
}

#[test]
fn go_defaults_name_the_release_and_its_evidence() {
    let answer = scan(include_bytes!("corpus/built/go-tls.zst"), "go-tls.zst");
    let offered = &tls(&answer)["key_exchange_defaults"][0];
    assert_eq!(offered["status"], "offers by default", "{answer}");
    assert_eq!(offered["library"], "crypto/tls");
    assert_eq!(offered["version"], "1.27.5");
    assert_eq!(offered["version-source"], "Go build information");
    assert_eq!(offered["x25519mlkem768"], true);
    assert_eq!(
        offered["protocols"],
        serde_json::json!(["TLS 1.2", "TLS 1.3"])
    );
    assert!(offered["source"].as_str().unwrap().contains("go1.27.5"));
    assert!(offered["groups"]
        .as_array()
        .unwrap()
        .contains(&Value::from("X25519MLKEM768")));
}

#[test]
fn go_versions_inherit_only_an_older_release_of_the_same_line() {
    let program = go_program();
    let marker = b"\xff Go buildinf:";
    let info = program
        .windows(marker.len())
        .position(|word| word == marker)
        .unwrap();
    let start = info + 33;
    assert_eq!(&program[start..start + 8], b"go1.27.5");
    for version in [b"go1.27.6", b"go1.99.5"] {
        let mut bytes = program.clone();
        bytes[start..start + version.len()].copy_from_slice(version);
        let answer = scan(&bytes, "go-tls");
        let finding = tls(&answer);
        let offered = &finding["key_exchange_defaults"][0];
        if version == b"go1.27.6" {
            assert_eq!(offered["checked-release"], "1.27.5", "{answer}");
            assert_eq!(offered["groups"].as_array().unwrap().len(), 7);
            assert!(offered["status"]
                .as_str()
                .unwrap()
                .contains("wasn't checked"));
        } else {
            assert_eq!(offered["status"], "default isn't known", "{answer}");
            assert!(offered["groups"].is_null(), "{offered}");
            assert!(finding["groups"].is_null(), "{finding}");
        }
    }
}

#[test]
fn go_build_information_survives_an_absent_elf_section_table() {
    let mut bytes = go_program();
    assert_eq!(&bytes[..5], b"\x7fELF\x02");
    bytes[40..48].fill(0); // e_shoff
    bytes[60..64].fill(0); // e_shnum and e_shstrndx
    let answer = scan(&bytes, "go-tls");
    let offered = &tls(&answer)["key_exchange_defaults"][0];
    assert_eq!(offered["version"], "1.27.5", "{answer}");
    assert_eq!(offered["groups"].as_array().unwrap().len(), 7);
}

#[test]
fn go_build_information_is_read_in_a_program_for_several_processors() {
    let program = go_program();
    let size = u32::try_from(program.len()).unwrap();
    let start = 4096_u32;
    let mut bytes = vec![0xca, 0xfe, 0xba, 0xbe, 0, 0, 0, 2];
    // The first has no build information, and the second is the program.
    for (processor, at, size) in [(0x0100_000c, 1024, 16), (0x0100_0007, start, size)] {
        for field in [processor, 3_u32, at, size, 4] {
            bytes.extend(field.to_be_bytes());
        }
    }
    bytes.resize(start as usize, 0);
    bytes.extend(&program);
    let answer = scan(&bytes, "go-tls");
    let offered = &tls(&answer)["key_exchange_defaults"][0];
    assert_eq!(offered["version"], "1.27.5", "{answer}");
    assert_eq!(offered["groups"].as_array().unwrap().len(), 7);
    assert!(!answer.to_string().contains("doesn't say which Go built it"));
}

#[test]
fn go_tls_without_a_readable_version_reports_the_earlier_groups() {
    let mut bytes = go_program();
    let marker = b"\xff Go buildinf:";
    let info = bytes
        .windows(marker.len())
        .position(|word| word == marker)
        .unwrap();
    let version = &mut bytes[info + 33..info + 41];
    assert_eq!(version, b"go1.27.5");
    version.copy_from_slice(b"unknown!");
    let answer = scan(&bytes, "go-tls");
    let offer = &tls(&answer)["key_exchange_defaults"][0];
    assert_eq!(offer["version-status"], "version isn't known", "{answer}");
    assert_eq!(
        offer["groups"],
        serde_json::json!(["X25519", "P-256", "P-384", "P-521"])
    );
    assert!(answer.to_string().contains("doesn't say which Go built it"));
}

#[test]
fn each_bundled_java_runtime_has_its_own_offer() {
    let folder = std::env::temp_dir().join(format!("cbom-jdk-offers-{}", std::process::id()));
    std::fs::create_dir_all(folder.join("jdk-a")).unwrap();
    std::fs::create_dir_all(folder.join("jdk-b")).unwrap();
    std::fs::write(
        folder.join("Client.class"),
        include_bytes!("made/Client.class"),
    )
    .unwrap();
    std::fs::write(folder.join("jdk-a/release"), b"JAVA_VERSION=\"11.0.34\"\n").unwrap();
    std::fs::write(folder.join("jdk-b/release"), b"JAVA_VERSION=\"25.0.5\"\n").unwrap();
    let mut detector = Cryptography::new([]);
    let answer = walk::artifact(&folder, "app", &mut [&mut detector], Limits::default());
    std::fs::remove_dir_all(folder).unwrap();
    let offers = tls(&answer)["key_exchange_defaults"].as_array().unwrap();
    assert_eq!(offers.len(), 2, "{answer}");
    assert_eq!(offers[0]["checked-release"], "11.0.33.1", "{answer}");
    assert_eq!(offers[0]["x25519mlkem768"], false);
    assert_eq!(offers[1]["x25519mlkem768"], true);
    for (offer, runtime) in offers.iter().zip(["jdk-a", "jdk-b"]) {
        let path = offer["location"].as_str().unwrap();
        assert!(path.ends_with(&format!("{runtime}/release")), "{offer}");
    }
    assert!(answer
        .to_string()
        .contains("which of the bundled Java runtimes"));
}

#[test]
fn a_verified_earlier_go_patch_has_its_own_defaults() {
    let mut bytes = go_program();
    let marker = b"\xff Go buildinf:";
    let info = bytes
        .windows(marker.len())
        .position(|word| word == marker)
        .unwrap();
    let version = &mut bytes[info + 33..info + 41];
    assert_eq!(version, b"go1.27.5");
    version.copy_from_slice(b"go1.27.4");
    let answer = scan(&bytes, "go-tls");
    let finding = &tls(&answer)["key_exchange_defaults"][0];
    assert_eq!(finding["version"], "1.27.4");
    assert_eq!(finding["status"], "offers by default");
    assert_eq!(finding["groups"].as_array().unwrap().len(), 7);
}

#[test]
fn a_partial_java_release_file_keeps_its_first_version() {
    let folder = std::env::temp_dir().join(format!("cbom-jdk-partial-{}", std::process::id()));
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::write(
        folder.join("Client.class"),
        include_bytes!("made/Client.class"),
    )
    .unwrap();
    for padding in [0, 65_536] {
        let mut release = b"JAVA_VERSION=\"11.0.8\"\n".to_vec();
        if padding == 0 {
            release.extend_from_slice(b"JAVA_VERSION=\"25.0.5\"\n");
        }
        release.resize(release.len() + padding, b' ');
        std::fs::write(folder.join("release"), release).unwrap();
        let mut detector = Cryptography::new([]);
        let answer = walk::artifact(&folder, "app", &mut [&mut detector], Limits::default());
        let offer = &tls(&answer)["key_exchange_defaults"][0];
        assert_eq!(offer["version"], "11.0.8", "{answer}");
        assert_eq!(offer["x25519mlkem768"], false);
        assert!(answer
            .to_string()
            .contains("does not give one complete JDK release version"));
    }
    std::fs::remove_dir_all(folder).unwrap();
}

fn go_program() -> Vec<u8> {
    use std::io::Read as _;
    let built = include_bytes!("corpus/built/go-tls.zst");
    let mut program = Vec::new();
    ruzstd::decoding::StreamingDecoder::new(&built[..])
        .unwrap()
        .read_to_end(&mut program)
        .unwrap();
    program
}

fn go_with_a_build_setting() -> Vec<u8> {
    use object::{Object, ObjectSection};

    let mut program = go_program();
    let old = b"build\t-trimpath=true";
    let new = b"build\tDefaultGODEBUG=tlsmlkem=0";
    // The compiler also emits runtime module text. Change the build-info copy.
    let object = object::File::parse(&*program).unwrap();
    let section = object.section_by_name(".go.buildinfo").unwrap();
    let (offset, _) = section.file_range().unwrap();
    let start = section
        .data()
        .unwrap()
        .windows(old.len())
        .position(|word| word == old)
        .unwrap()
        + usize::try_from(offset).unwrap();
    let end = start + new.len();
    program[start..end].copy_from_slice(new);
    program[end] = b'\n';
    program
}

#[test]
fn a_build_setting_takes_precedence_over_go_defaults() {
    let program = go_with_a_build_setting();
    let answer = scan(&program, "go-tls");
    let offered = &tls(&answer)["key_exchange_defaults"][0];
    assert_eq!(offered["status"], "offers with build settings", "{answer}");
    assert_eq!(offered["settings"], serde_json::json!(["tlsmlkem=0"]));
    assert_eq!(offered["x25519mlkem768"], false);
    assert_eq!(offered["groups"].as_array().unwrap().len(), 4, "{offered}");
    assert_eq!(
        tls(&answer)["groups"].as_array().unwrap().len(),
        4,
        "{answer}"
    );
}

#[test]
fn a_build_setting_keeps_the_disclaimer_for_an_unread_processor() {
    let mut program = go_with_a_build_setting();
    // Exercise the incomplete-code branch while keeping the compiler's build information.
    program[18..20].copy_from_slice(&243_u16.to_le_bytes()); // ELF e_machine, RISC-V
    let answer = scan(&program, "go-tls");
    let offer = &tls(&answer)["key_exchange_defaults"][0];
    assert_eq!(
        offer["status"], "offers with build settings (a program choice couldn't be ruled out)",
        "{answer}"
    );
    assert_eq!(offer["settings"], serde_json::json!(["tlsmlkem=0"]));
    assert_eq!(offer["groups"].as_array().unwrap().len(), 4);
}

#[test]
fn a_clean_go_program_has_no_crypto_findings() {
    let answer = scan(include_bytes!("corpus/built/go-clean.zst"), "go-clean.zst");
    assert!(
        answer["findings"]["cryptography"]
            .as_array()
            .unwrap()
            .is_empty(),
        "{answer}"
    );
}

#[test]
fn openssl_import_without_a_library_names_the_machine() {
    let answer = scan(
        include_bytes!("corpus/built/c-linux-amd64.zst"),
        "c-linux-amd64.zst",
    );
    let finding = tls(&answer);
    let offered = &finding["key_exchange_defaults"][0];
    assert_eq!(offered["library"], "OpenSSL", "{answer}");
    assert_eq!(
        offered["status"], "that of the machine it runs on",
        "{answer}"
    );
    assert!(offered["groups"].is_null(), "{offered}");
    assert!(offered["version"].is_null(), "{offered}");
}

#[test]
fn rustls_recognizes_a_named_default_provider_passed_to_the_builder() {
    let answer = scan(include_bytes!("corpus/built/rust-tls.zst"), "rust-tls.zst");
    let finding = tls(&answer);
    let offered = &finding["key_exchange_defaults"][0];
    assert_eq!(offered["library"], "rustls", "{answer}");
    assert_eq!(offered["version"], "0.23.49", "{offered}");
    assert_eq!(offered["version-source"], "Rust crate source path");
    assert_eq!(offered["status"], "offers by default", "{offered}");
    assert_eq!(offered["provider"], "ring", "{offered}");
    assert_eq!(
        offered["groups"],
        serde_json::json!(["P-384", "X25519", "P-256"])
    );
}
