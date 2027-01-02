//! Artifacts that are broken, or made to break what reads them.

#[test]
fn scan_json_bounds_escaped_paths_and_preserves_unread_reasons() {
    let root = folder("json-pages");
    let nested = root.join("雪".repeat(70)).join("山".repeat(70));
    fs::create_dir_all(&nested).unwrap();
    fs::write(
        nested.join("ignore\u{202e} me.sh"),
        "sha256sum x\n".repeat(80),
    )
    .unwrap();
    fs::write(root.join("bad\u{202e}.jar"), b"PK\x03\x04").unwrap();
    let out = Command::new(env!("CARGO_BIN_EXE_oyzu-cbom"))
        .args(["scan", "--format", "json"])
        .arg(&root)
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(out.stdout.len() <= 16384);
    assert!(!String::from_utf8_lossy(&out.stdout).contains('\u{202e}'));
    let value: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert!(value["next"].is_number());
    let rows = value["records"].as_array().unwrap();
    assert!(rows.iter().any(|r| r["shortened"] == true));
    assert!(rows.iter().any(|r| r["unread"].is_string()));
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn validate_cyclonedx_bounds_work_and_diagnostics() {
    let folder = folder("validate-limits");
    let path = folder.join("bill.json");
    let run = || {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_oyzu-cbom"))
            .arg("validate")
            .arg(&path)
            .args(["--format", "json"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(1));
        assert!(out.stdout.len() < 65536);
        String::from_utf8(out.stdout).unwrap()
    };
    std::fs::File::create(&path)
        .unwrap()
        .set_len(1 << 30)
        .unwrap();
    assert!(run().contains("byte limit"));
    std::fs::write(
        &path,
        format!(
            r#"{{"specVersion":"1.7","components":[{}null]}}"#,
            "{},".repeat(2000)
        ),
    )
    .unwrap();
    assert!(run().contains("error limit"));
    std::fs::write(&path, format!("{}0{}", "[".repeat(60), "]".repeat(60))).unwrap();
    assert!(run().contains("depth limit"));
    fs::remove_dir_all(folder).unwrap();
}

#[test]
fn compare_rejects_oversized_and_deep_documents() {
    use std::process::Command;

    let folder = folder("compare-limits");
    let path = folder.join("compare-input-limits.cdx.json");
    let input = std::fs::File::create(&path).unwrap();
    input.set_len(1 << 30).unwrap();
    drop(input);
    let compare = || {
        let output = Command::new(env!("CARGO_BIN_EXE_oyzu-cbom"))
            .arg("diff")
            .arg(&path)
            .arg(&path)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        String::from_utf8_lossy(&output.stderr).into_owned()
    };
    assert!(compare().contains("byte limit"));
    std::fs::write(&path, "[".repeat(100_000)).unwrap();
    assert!(compare().contains("recursion limit"));
    std::fs::remove_dir_all(folder).unwrap();
}

#[test]
fn merge_rejects_oversized_and_deep_documents() {
    use std::process::Command;

    let folder = folder("merge-limits");
    let path = folder.join("merge-input-limits.cdx.json");
    let input = std::fs::File::create(&path).unwrap();
    input.set_len(1 << 30).unwrap();
    drop(input);
    let merge = || {
        let output = Command::new(env!("CARGO_BIN_EXE_oyzu-cbom"))
            .arg("merge")
            .arg(&path)
            .arg(&path)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(1));
        String::from_utf8_lossy(&output.stderr).into_owned()
    };
    assert!(merge().contains("byte limit"));
    std::fs::write(&path, "[".repeat(100_000)).unwrap();
    assert!(merge().contains("recursion limit"));
    std::fs::remove_dir_all(folder).unwrap();
}

mod limit;
mod made;
#[path = "hostile/native.rs"]
mod native;
#[path = "hostile/policy.rs"]
mod policy;
#[path = "hostile/portable.rs"]
mod portable;

#[test]
fn check_rejects_large_deep_and_high_work_inputs() {
    let dir = folder("rule-limits");
    let input = dir.join("bill.json");
    let rules = dir.join("rules.jsonl");
    let check = || {
        Command::new(env!("CARGO_BIN_EXE_oyzu-cbom"))
            .arg("check")
            .arg(&input)
            .arg("--rules")
            .arg(&rules)
            .output()
            .unwrap()
    };
    fs::write(
        &rules,
        r#"{"id":"a","because":"example","algorithm":"MD5"}"#,
    )
    .unwrap();
    fs::File::create(&input)
        .unwrap()
        .set_len((256 << 20) + 1)
        .unwrap();
    let ran = check();
    assert_eq!(ran.status.code(), Some(1), "{ran:?}");
    assert!(
        String::from_utf8_lossy(&ran.stderr).contains("too large"),
        "{ran:?}"
    );
    for (content, reason) in [
        (format!("{}0{}", "[".repeat(150), "]".repeat(150)), "depth"),
        (
            format!(
                r#"{{"bomFormat":"CycloneDX","components":[{}null]}}"#,
                "{},".repeat(1_100_000)
            ),
            "too much work",
        ),
    ] {
        fs::write(&input, content).unwrap();
        let ran = check();
        assert_eq!(ran.status.code(), Some(1), "{ran:?}");
        assert!(
            String::from_utf8_lossy(&ran.stderr).contains(reason),
            "{ran:?}"
        );
    }
    fs::write(
        &input,
        r#"{"bomFormat":"CycloneDX","specVersion":"1.7","components":[]}"#,
    )
    .unwrap();
    fs::write(&rules, " ".repeat(256 * 1024 + 1)).unwrap();
    let ran = check();
    assert_eq!(ran.status.code(), Some(1), "{ran:?}");
    assert!(
        String::from_utf8_lossy(&ran.stderr).contains("too large"),
        "{ran:?}"
    );
    fs::remove_dir_all(dir).unwrap();
}

#[test]
fn dated_and_largest_rule_sets_accept_a_bill_at_the_size_limit() {
    let dir = folder(&format!("dated-rule-limits-{}", std::process::id()));
    let input = dir.join("bill.json");
    let mut file = fs::File::create(&input).unwrap();
    file.write_all(br#"{"bomFormat":"CycloneDX","specVersion":"1.7","components":[{"type":"cryptographic-asset","name":"RSA-2048","cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"classicalSecurityLevel":112}},"evidence":{"occurrences":["#).unwrap();
    let places = br#"{"location":"sample","additionalContext":"own-call"},"#.repeat(1000);
    for _ in 0..399 {
        file.write_all(&places).unwrap();
    }
    file.write_all(br#"{"location":"last","additionalContext":"own-call"}]}}],"compositions":[{"aggregate":"complete"}]}"#).unwrap();
    let block = vec![b' '; 1 << 20];
    let mut padding = (256 << 20) - file.metadata().unwrap().len() as usize;
    while padding != 0 {
        let count = padding.min(block.len());
        file.write_all(&block[..count]).unwrap();
        padding -= count;
    }
    drop(file);
    let answers: Vec<_> = ["broken-today", "nist-ir-8547"]
        .into_iter()
        .map(|set| {
            Command::new(env!("CARGO_BIN_EXE_oyzu-cbom"))
                .arg("check")
                .arg(&input)
                .args(["--rules", set, "--as-of", "2036-01-01", "--format", "json"])
                .output()
                .unwrap()
        })
        .collect();
    fs::remove_dir_all(dir).unwrap();
    assert_eq!(answers[0].status.code(), Some(0), "{:?}", answers[0]);
    assert_eq!(answers[1].status.code(), Some(3), "{:?}", answers[1]);
    let report: Value = serde_json::from_slice(&answers[1].stdout).unwrap();
    let rsa = report["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == "rsa-transition")
        .unwrap();
    assert_eq!(rsa["broken"], 399_001);
    assert_eq!(rsa["broken_at"].as_array().unwrap().len(), 5);
}

#[test]
fn check_cleans_place_names_and_preserves_missing_coverage() {
    let dir = folder("rule-text");
    let file = dir.join("bill.json");
    fs::write(&file, json!({
        "bomFormat":"CycloneDX",
        "specVersion":"1.7",
        "components":[{"type":"cryptographic-asset","name":"RC4",
            "evidence":{"occurrences":[{"location":"odd\x1b[2J\n\u{202e}.py","additionalContext":"own-call"}]}}]
    }).to_string()).unwrap();
    let ran = Command::new(env!("CARGO_BIN_EXE_oyzu-cbom"))
        .arg("check")
        .arg(file)
        .args(["--rules", "broken-today"])
        .output()
        .unwrap();
    fs::remove_dir_all(dir).unwrap();
    assert_eq!(ran.status.code(), Some(3), "{ran:?}");
    let text = String::from_utf8(ran.stdout).unwrap();
    assert!(text.contains(r"odd\u{1b}[2J\u{a}\u{202e}.py"), "{text}");
    assert!(text.contains("1 part was not read"), "{text}");
}

use made::{
    asks, entry, frame, gzip, leb, library, line, md5, signed, zip, Assembly, Class, Dex, END,
};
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
    collections::BTreeSet,
    fs,
    io::{Cursor, Read, Write},
    path::{Path, PathBuf},
    process::Command,
    sync::atomic::{AtomicUsize, Ordering},
    time::Instant,
};

fn scan(name: &str, bytes: &[u8], limits: Limits) -> Value {
    let mut detector = Cryptography::new([]);
    let answer = walk::bytes(bytes, name, &mut [&mut detector], limits);
    // Whatever is in the answer has to fit into the document too.
    cyclonedx::bill(&[Artifact {
        name,
        sha256: None,
        is_source: false,
        answer: &answer,
    }]);
    answer
}

fn state(answer: &Value) -> &str {
    answer["detectors"][0]["state"].as_str().unwrap()
}

#[test]
fn linux_kernel_module_requires_first_argument() {
    let mut bytes = include_bytes!("corpus/built/kernel-module.ko").to_vec();
    // Preserve the instruction boundary with two NOPs and mov $literal,%edi.
    let pos = bytes
        .windows(8)
        .position(|b| b == [0x48, 0xc7, 0xc7, 0, 0, 0, 0, 0xe9])
        .unwrap();
    bytes[pos..pos + 3].copy_from_slice(&[0x90, 0x90, 0xbf]);
    let at = bytes
        .windows(16)
        .position(|r| r[..8] == 7u64.to_le_bytes() && r[8..12] == 11u32.to_le_bytes())
        .unwrap();
    bytes[at + 8..at + 12].copy_from_slice(&10u32.to_le_bytes()); // R_X86_64_32
    let answer = scan("kernel-module.ko", &bytes, Limits::default());
    assert!(answer.to_string().contains("AES-CBC"), "{answer}");

    // REX.B selects r15d. REX.W and operand size overrides change the width.
    for prefix in [0x41, 0x48, 0x66] {
        bytes[pos + 1] = prefix;
        let answer = scan("kernel-module.ko", &bytes, Limits::default());
        assert!(
            unread(&answer).contains("Linux kernel algorithm"),
            "{answer}"
        );
        assert!(!answer.to_string().contains("AES-CBC"), "{answer}");
        assert!(answer.to_string().contains("HMAC-SHA-256"), "{answer}");
    }
}

#[test]
fn linux_kernel_module_requires_supported_architecture() {
    let mut bytes = include_bytes!("corpus/built/kernel-module.ko").to_vec();
    bytes[18..20].copy_from_slice(&183u16.to_le_bytes()); // EM_AARCH64
    let answer = scan("kernel-module.ko", &bytes, Limits::default());
    assert!(
        unread(&answer).contains("Linux kernel algorithm"),
        "{answer}"
    );
    assert!(!answer.to_string().contains("AES-CBC"));
    assert!(!answer.to_string().contains("HMAC-SHA-256"));
}

#[test]
fn split_immediates_need_the_whole_set_in_code() {
    for bytes in [
        include_bytes!("made/immediates/ARM.o").as_slice(),
        include_bytes!("made/immediates/Mips.o").as_slice(),
        include_bytes!("made/immediates/PowerPC.o").as_slice(),
        include_bytes!("made/immediates/RISCV.o").as_slice(),
    ] {
        let answer = scan("sample.o", bytes, Limits::default());
        assert_eq!(names(&answer), ["SHA-256"], "{answer}");
        assert_eq!(state(&answer), "partial");
        let limited = scan(
            "sample.o",
            bytes,
            Limits {
                work: 1,
                ..Limits::default()
            },
        );
        assert_ne!(state(&limited), "covered");
        assert!(!unread(&limited).is_empty());
    }
}

#[test]
fn linux_kernel_module_invalid_argument_relocation() {
    let mut object = include_bytes!("corpus/built/kernel-module.ko").to_vec();
    // ELF64 RELA addend for the first literal. Its section has no such byte.
    let at = object
        .windows(16)
        .position(|r| r[..8] == 7u64.to_le_bytes() && r[8..12] == 11u32.to_le_bytes())
        .unwrap();
    object[at + 16..at + 24].copy_from_slice(&i64::MAX.to_le_bytes());
    let answer = scan("kernel-module.ko", &object, Limits::default());
    assert!(
        unread(&answer).contains("Linux kernel algorithm"),
        "{answer}"
    );
    assert!(!answer.to_string().contains("AES-CBC"));
    assert!(answer.to_string().contains("HMAC-SHA-256"));
}

#[test]
fn linux_kernel_algorithm_names_have_a_limit() {
    let name = "a".repeat(64 * 1024);
    let source = format!(
        "#include <linux/if_alg.h>\nstruct sockaddr_alg addr = {{ .salg_name = \"{name}\" }};"
    );
    let answer = scan("kernel.c", source.as_bytes(), Limits::default());
    assert_eq!(state(&answer), "partial", "{answer}");
    assert!(unread(&answer).contains("names a Linux kernel algorithm that could not be read"));
    assert_eq!(answer["findings"]["cryptography"], json!([]));
}

fn unread(answer: &Value) -> String {
    answer["detectors"][0]["parts"].to_string()
}

#[test]
fn container_metadata_keeps_costs_as_numbers() {
    let mut disk = vec![0; 592];
    disk[..8].copy_from_slice(b"LUKS\xba\xbe\0\x01");
    disk[8..11].copy_from_slice(b"aes");
    disk[40..51].copy_from_slice(b"xts-plain64");
    disk[72..78].copy_from_slice(b"sha256");
    disk[108..112].copy_from_slice(&64u32.to_be_bytes());
    disk[208..212].copy_from_slice(&0xac71f3u32.to_be_bytes());
    disk[212..216].copy_from_slice(&u32::MAX.to_be_bytes());
    disk[216..224].copy_from_slice(b"not-here");
    let answer = scan("disk", &disk, Limits::default());
    assert!(unread(&answer).contains("encrypted with LUKS"), "{answer}");
    for choice in ["AES-XTS-256", "PBKDF2", "SHA-256"] {
        assert!(names(&answer).contains(&choice.to_owned()), "{answer}");
    }
    assert!(answer.to_string().contains("4294967295"));
    assert!(!answer.to_string().contains("not-here"));

    let mut v2 = vec![0; 16384];
    v2[..8].copy_from_slice(b"LUKS\xba\xbe\0\x02");
    v2[8..16].copy_from_slice(&16384u64.to_be_bytes());
    let json=br#"{"segments":{"0":{"type":"crypt","encryption":"aes-xts-plain64"}},"keyslots":{"0":{"type":"luks2","key_size":32,"kdf":{"type":"argon2id","memory":4294967295,"time":4,"cpus":2}}},"digests":{"0":{"segments":["0"],"keyslots":["0"]}}}"#;
    v2[4096..4096 + json.len()].copy_from_slice(json);
    let answer = scan("disk", &v2, Limits::default());
    assert!(names(&answer).contains(&"Argon2id".to_owned()), "{answer}");
    assert!(
        names(&answer).contains(&"AES-XTS-128".to_owned()),
        "{answer}"
    );
    assert!(answer.to_string().contains("4294967295"));
    assert!(unread(&answer).contains("encrypted with LUKS"));
}

#[test]
fn container_metadata_uses_explicit_sqlcipher_settings() {
    for (v, count) in [(1, 4000), (3, 64000), (4, 256000)] {
        let sql = format!("PRAGMA cipher='aes-256-cbc';PRAGMA cipher_compatibility={v};");
        let answer = scan("settings.sql", sql.as_bytes(), Limits::default());
        assert!(
            names(&answer).contains(&"AES-CBC-256".to_owned()),
            "{answer}"
        );
        assert!(answer.to_string().contains(&count.to_string()), "{answer}");
    }
    let answer = scan(
        "settings.sql",
        b"PRAGMA cipher_kdf_algorithm = PBKDF2_HMAC_SHA512; PRAGMA kdf_iter = 256000;",
        Limits::default(),
    );
    assert!(names(&answer).contains(&"PBKDF2".to_owned()), "{answer}");
    assert!(
        names(&answer).contains(&"HMAC-SHA-512".to_owned()),
        "{answer}"
    );
    assert!(answer.to_string().contains("256000"));
    let unrelated = scan(
        "plain.sql",
        b"-- PRAGMA cipher_kdf_algorithm = PBKDF2_HMAC_SHA1;\nSELECT 1;",
        Limits::default(),
    );
    assert!(names(&unrelated).is_empty());
}

#[test]
fn container_metadata_reads_kdbx_office_and_pdf_headers() {
    let mut vault = b"\x03\xd9\xa2\x9a\x67\xfb\x4b\xb5\x01\0\x03\0\x02\x10\0".to_vec();
    vault.extend(0x31c1f2e6bf714350be5805216afc5affu128.to_be_bytes());
    vault.extend([6, 8, 0]);
    vault.extend(98765u64.to_le_bytes());
    vault.extend([0, 0, 0]);
    let answer = scan("vault.kdbx", &vault, Limits::default());
    assert!(
        names(&answer).contains(&"AES-CBC-256".to_owned()),
        "{answer}"
    );
    assert!(answer.to_string().contains("98765"));
    assert!(unread(&answer).contains("KeePass"));

    let office=[b"\x04\0\x04\0\x40\0\0\0".as_slice(),br#"<encryption><keyData cipherAlgorithm="AES" cipherChaining="ChainingModeCBC" keyBits="256"/><p:encryptedKey hashAlgorithm="SHA512" spinCount="100000" encryptedKeyValue="not-here"/></encryption>"#].concat();
    let answer = scan("EncryptionInfo", &office, Limits::default());
    assert!(names(&answer).contains(&"SHA-512".to_owned()), "{answer}");
    assert!(answer.to_string().contains("100000"));
    assert!(!answer.to_string().contains("not-here"));
    assert!(unread(&answer).contains("Office"));

    let body="%PDF-1.7\n2 0 obj\n<< /Filter /Standard /V 5 /R 6 /CF << /StdCF << /CFM /AESV3 >> >> >>\nendobj\n";
    for (id, encrypted) in [(2, true), (3, false)] {
        let pdf = format!(
            "{body}xref\ntrailer\n<< /Encrypt {id} 0 R >>\nstartxref\n{}\n%%EOF",
            body.len()
        );
        let answer = scan("test.pdf", pdf.as_bytes(), Limits::default());
        assert_eq!(
            names(&answer).contains(&"AES-CBC-256".to_owned()),
            encrypted,
            "{answer}"
        );
        assert!(unread(&answer).contains("PDF"), "{answer}");
    }
}

#[test]
fn container_metadata_reports_encrypted_archives() {
    let list = [
        23, 6, 0, 1, 9, 16, 0, 7, 11, 1, 0, 1, 0x24, 6, 0xf1, 7, 1, 1, 19, 12, 16, 0, 0,
    ];
    let mut seven = b"7z\xbc\xaf\x27\x1c\0\x04\0\0\0\0".to_vec();
    seven.extend(16u64.to_le_bytes());
    seven.extend((list.len() as u64).to_le_bytes());
    seven.extend([0; 20]);
    seven.extend(list);
    let answer = scan("archive.7z", &seven, Limits::default());
    assert!(
        names(&answer).contains(&"AES-CBC-256".to_owned()),
        "{answer}"
    );
    assert!(answer.to_string().contains("524288"));
    assert!(unread(&answer).contains("behind a password"));

    for (method, extra, algorithm) in [
        (0, &[][..], "ZipCrypto"),
        (
            99,
            &[1, 0x99, 7, 0, 2, 0, b'A', b'E', 3, 0, 0][..],
            "AES-CTR-256",
        ),
    ] {
        let mut local = b"PK\x03\x04\x14\0\x01\0".to_vec();
        local.extend([method, 0]);
        local.extend([0; 8]);
        local.extend(32u32.to_le_bytes());
        local.extend(2u32.to_le_bytes());
        local.extend([1, 0, extra.len() as u8, 0]);
        let mut directory = b"PK\x01\x02\x14\0".to_vec();
        directory.extend(&local[4..]);
        directory.extend([0; 14]);
        directory.push(b'x');
        directory.extend(extra);
        local.push(b'x');
        local.extend(extra);
        local.extend([0; 32]);
        let start = local.len();
        local.extend(&directory);
        local.extend(b"PK\x05\x06\0\0\0\0\x01\0\x01\0");
        local.extend((directory.len() as u32).to_le_bytes());
        local.extend((start as u32).to_le_bytes());
        local.extend([0; 2]);
        let answer = scan("archive.zip", &local, Limits::default());
        assert!(names(&answer).contains(&algorithm.to_owned()), "{answer}");
        assert!(unread(&answer).contains("encrypted"));
    }
}

#[test]
fn container_metadata_refuses_ambiguous_headers() {
    let mut v2 = vec![0; 16384];
    v2[..8].copy_from_slice(b"LUKS\xba\xbe\0\x02");
    v2[8..16].copy_from_slice(&16384u64.to_be_bytes());
    let json=br#"{"keyslots":{},"keyslots":{"0":{"type":"luks2","key_size":32,"kdf":{"type":"pbkdf2","hash":"sha1","iterations":20}}}}"#;
    v2[4096..4096 + json.len()].copy_from_slice(json);
    let answer = scan("vault.img", &v2, Limits::default());
    assert!(names(&answer).is_empty(), "{answer}");
    assert!(unread(&answer).contains("encryption metadata"), "{answer}");
    for (marker, extra, copies) in [("obj", "", 2), ("object", "", 1), ("obj", "/CFM /V2", 1)] {
        let obj = format!(
            "1 0 {marker}\n<< /Filter /Standard /V 4 /R 4 /CFM /AESV2 {extra} >>\nendobj\n"
        );
        let body = format!("%PDF-1.7\n{}", obj.repeat(copies));
        let pdf = format!(
            "{body}xref\ntrailer\n<< /Encrypt 1 0 R >>\nstartxref\n{}\n%%EOF",
            body.len()
        );
        let answer = scan("test.pdf", pdf.as_bytes(), Limits::default());
        assert!(names(&answer).is_empty(), "{answer}");
        assert!(unread(&answer).contains("PDF"), "{answer}");
    }
}

#[test]
fn mozilla_cose_manifest_is_signing_metadata() {
    let metadata = b"Manifest-Version: 1.0\n\nName: rules.json\nDigest-Algorithms: SHA1 SHA256\nSHA1-Digest: AAAAAAAAAAAAAAAAAAAAAAAAAAA=\nSHA256-Digest: AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=\n\n";
    let metadata = std::str::from_utf8(metadata).unwrap();
    for row in [
        "Name: rules.json",
        "Name: rules\n .json",
        "Name: ru\n les.\n json",
    ] {
        let manifest = metadata.replace("Name: rules.json", row);
        let signed_layout = zip(&[
            ("META-INF/cose.manifest", manifest.as_bytes()),
            ("rules.json", b"{}"),
        ]);
        let answer = scan("extension.xpi", &signed_layout, Limits::default());
        assert_eq!(state(&answer), "covered", "{}", unread(&answer));
    }

    let settings = zip(&[("META-INF/tls-settings.txt", b"cipher = AES-256-GCM\n")]);
    let answer = scan("extension.xpi", &settings, Limits::default());
    assert!(unread(&answer).contains("tls-settings.txt"));
    assert!(unread(&answer).contains("names cryptography"));
}

#[test]
fn tls_settings_report_allowed_groups_on_tls_and_on_their_own() {
    for (file, text, group, algorithm) in [
        (
            "nginx.conf",
            "server { ssl_ecdh_curve X25519MLKEM768; }\n",
            "X25519MLKEM768",
            "X25519 + ML-KEM-768",
        ),
        (
            "httpd.conf",
            "SSLOpenSSLConfCmd Groups SecP256r1MLKEM768\n",
            "SecP256r1MLKEM768",
            "secp256r1 + ML-KEM-768",
        ),
        (
            "haproxy.cfg",
            "global\n ssl-default-bind-curves SecP384r1MLKEM1024\nfrontend example\n bind :443 ssl\n",
            "SecP384r1MLKEM1024",
            "secp384r1 + ML-KEM-1024",
        ),
        (
            "openssl.cnf",
            "Groups = ffdhe2048\n",
            "ffdhe2048",
            "DH-ffdhe2048",
        ),
        (
            "stunnel.conf",
            "[service]\naccept = 443\nconnect = 80\ncurves = ffdhe3072\n",
            "ffdhe3072",
            "DH-ffdhe3072",
        ),
        (
            "envoy.yaml",
            "tls_params:\n  ecdh_curves: [P-384]\n",
            "P-384",
            "ECDH-P-384",
        ),
        (
            "postfix/main.cf",
            "tls_ffdhe_auto_groups = ffdhe6144,\n    ffdhe8192\n",
            "ffdhe8192",
            "DH-ffdhe8192",
        ),
        (
            "Caddyfile",
            "example.test {\n tls {\n  curves x25519mlkem768\n }\n}\n",
            "X25519MLKEM768",
            "X25519 + ML-KEM-768",
        ),
        (
            "jvm.options",
            "17-:-Djdk.tls.namedGroups=X25519MLKEM768\n-Djdk.tls.client.protocols=TLSv1.3\n",
            "X25519MLKEM768",
            "X25519 + ML-KEM-768",
        ),
        (
            "app.vmoptions",
            "-Djdk.tls.namedGroups=ffdhe2048\n",
            "ffdhe2048",
            "DH-ffdhe2048",
        ),
        (
            ".env",
            "JAVA_TOOL_OPTIONS=-Djdk.tls.namedGroups=ffdhe2048\n",
            "ffdhe2048",
            "DH-ffdhe2048",
        ),
        (
            "start.sh",
            "java -Djdk.tls.namedGroups=ffdhe2048 -jar app.jar\n",
            "ffdhe2048",
            "DH-ffdhe2048",
        ),
    ] {
        let answer = scan(file, text.as_bytes(), Limits::default());
        let findings = answer["findings"]["cryptography"]
            .as_array()
            .unwrap_or_else(|| panic!("{file}: {answer}"));
        let tls = findings
            .iter()
            .find(|finding| finding["name"] == "TLS")
            .unwrap_or_else(|| panic!("{file}: {answer}"));
        assert_eq!(tls["groups_from"], "config", "{file}: {answer}");
        assert_eq!(tls["groups_usage"], "allowed", "{file}: {answer}");
        let expected = if file == "postfix/main.cf" {
            json!(["ffdhe6144", group])
        } else {
            json!([group])
        };
        assert_eq!(tls["groups"], expected, "{file}: {answer}");
        let agreement = findings
            .iter()
            .find(|finding| finding["name"] == algorithm)
            .unwrap_or_else(|| panic!("{file}: {answer}"));
        let places = tls["occurrences"].as_array().unwrap();
        assert!(
            agreement["occurrences"]
                .as_array()
                .unwrap()
                .iter()
                .all(|place| {
                    place["evidence"] == "config" && places.iter().any(|tls| {
                        ["location", "line", "symbol", "caller", "source", "evidence"]
                            .into_iter()
                            .all(|field| tls[field] == place[field])
                    })
                }),
            "{file}: {answer}"
        );
        let bill = cyclonedx::bill(&[Artifact {
            name: file,
            sha256: None,
            is_source: false,
            answer: &answer,
        }]);
        let component = bill["components"]
            .as_array()
            .unwrap()
            .iter()
            .find(|component| component["name"] == "TLS")
            .unwrap();
        let allowed: BTreeSet<_> = component["properties"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|property| property["name"] == "oyzu-cbom:group-allowed")
            .map(|property| property["value"].as_str().unwrap())
            .collect();
        assert_eq!(
            allowed,
            expected
                .as_array()
                .unwrap()
                .iter()
                .map(|group| group.as_str().unwrap())
                .collect(),
            "{file}: {bill}"
        );
        if file == "jvm.options" {
            assert_eq!(tls["versions"], json!(["1.3"]));
        }
    }
}

#[test]
fn a_caddyfile_tells_the_key_of_its_certificates_and_checks_that_are_off() {
    let known = [
        ("ed25519", "Ed25519"),
        ("p256", "EC-P-256"),
        ("\"p384\"", "EC-P-384"),
        ("rsa2048", "RSA-2048"),
        ("rsa4096", "RSA-4096"),
    ];
    for (kind, name) in known {
        for text in [
            format!("{{\n key_type {kind}\n}}\na.test {{\n respond hi\n}}\n"),
            format!("a.test {{\n tls {{\n  key_type {kind}\n }}\n}}\n"),
        ] {
            let answer = scan("Caddyfile", text.as_bytes(), Limits::default());
            assert_eq!(state(&answer), "covered", "{text}: {}", unread(&answer));
            let findings = answer["findings"]["cryptography"].as_array().unwrap();
            assert!(
                findings.iter().any(|finding| finding["name"] == name),
                "{text}: {answer}"
            );
        }
    }
    for kind in ["{$KEY_TYPE}", "future9", ""] {
        let text = format!("{{\n key_type {kind}\n}}\n");
        let answer = scan("Caddyfile", text.as_bytes(), Limits::default());
        assert!(unread(&answer).contains("key_type"), "{text}: {answer}");
    }

    let text = b"a.test {\n reverse_proxy https://b.test {\n  transport http {\n   tls_insecure_skip_verify\n   tls_curves secp384r1\n  }\n }\n}\n";
    let answer = scan("Caddyfile", text, Limits::default());
    assert_eq!(state(&answer), "covered", "{}", unread(&answer));
    let findings = answer["findings"]["cryptography"].as_array().unwrap();
    assert!(answer.to_string().contains("\"certificate_check\":\"off\""));
    assert!(findings
        .iter()
        .any(|finding| finding["groups"] == json!(["P-384"])));
}

#[test]
fn caddy_validates_tls_arguments_in_context() {
    for curves in ["29", "null", "\"x25519 secp256r1\"", "x25519,"] {
        let text = format!("a.test {{\n tls {{\n  curves {curves}\n }}\n}}\n");
        let answer = scan("Caddyfile", text.as_bytes(), Limits::default());
        assert!(unread(&answer).contains("Caddyfile:3 (curves)"), "{answer}");
        for finding in answer["findings"]["cryptography"]
            .as_array()
            .into_iter()
            .flatten()
        {
            assert!(finding["groups"].is_null(), "{answer}");
            assert_ne!(finding["name"], "X25519", "{answer}");
        }
    }
    let answer = scan("Caddyfile", b"a.test\n tls\n", Limits::default());
    assert!(unread(&answer).contains("Caddyfile:2 (tls)"), "{answer}");
    assert!(
        answer["findings"]["cryptography"]
            .as_array()
            .is_none_or(Vec::is_empty),
        "{answer}"
    );

    let text = b"a.test {\n reverse_proxy b.test {\n  transport http {\n   tls\n  }\n }\n}\n";
    let answer = scan("Caddyfile", text, Limits::default());
    assert_eq!(state(&answer), "covered", "{answer}");
    assert_eq!(
        answer["findings"]["cryptography"][0]["name"], "TLS",
        "{answer}"
    );
}

#[test]
fn unknown_tls_groups_are_reported_and_long_lists_are_bounded() {
    for count in [501, 4000] {
        let groups = "ffdhe2048:".repeat(count);
        let text = format!("curves = X25519MLKEM768:?future-group\nconfig = Groups:{groups}\n");
        let answer = scan("stunnel.conf", text.as_bytes(), Limits::default());
        assert!(unread(&answer).contains("not known"));
        assert!(unread(&answer).contains("more settings than are read"));
        assert!(!unread(&answer).contains("future-group"));
        let findings = answer["findings"]["cryptography"].as_array().unwrap();
        let tls = findings
            .iter()
            .find(|finding| finding["name"] == "TLS")
            .unwrap();
        assert_eq!(tls["groups"], json!(["X25519MLKEM768"]), "{answer}");
        assert!(
            findings
                .iter()
                .all(|finding| finding["name"] != "DH-ffdhe2048"),
            "{answer}"
        );
    }

    let text = b"[service]\naccept = 443\n# curves = ffdhe8192\ncurves = ffdhe2048:-ffdhe2048:ffdhe3072\nciphersuites = TLS_AES_128_GCM_SHA256\n";
    let answer = scan("stunnel.conf", text, Limits::default());
    let findings = answer["findings"]["cryptography"].as_array().unwrap();
    let tls = findings
        .iter()
        .find(|finding| finding["name"] == "TLS")
        .unwrap();
    assert_eq!(tls["groups"], json!(["ffdhe3072"]));
    assert_eq!(tls["suites"], json!(["TLS_AES_128_GCM_SHA256"]));
    assert!(!findings
        .iter()
        .any(|finding| finding["name"] == "DH-ffdhe2048" || finding["name"] == "DH-ffdhe8192"));
}

fn setting_result(file: &str, text: &str, expected: &[&str], reasons: &[String]) -> Value {
    let answer = scan(file, text.as_bytes(), Limits::default());
    let actual: BTreeSet<_> = answer["findings"]["cryptography"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|finding| finding["name"].as_str().unwrap())
        .collect();
    assert_eq!(actual, expected.iter().copied().collect(), "{file}");
    let parts = answer["detectors"][0]["parts"]
        .as_array()
        .map_or(&[][..], Vec::as_slice);
    assert_eq!(
        parts,
        reasons
            .iter()
            .map(|reason| json!(reason))
            .collect::<Vec<_>>(),
        "{file}"
    );
    answer
}

#[test]
fn upstream_pq_does_not_repeat_unchecked_version_text() {
    let bad = "1.".repeat(50_000);
    let manifest = format!("<project><dependencies><dependency><groupId>org.bouncycastle</groupId><artifactId>bcprov-jdk18on</artifactId><version>{bad}PRIVATE_MARKER</version></dependency></dependencies></project>");
    let answer = is_cheap_source("pom.xml", manifest.as_bytes());
    assert!(!answer.contains("oyzu-cbom:upstream-pq"));
    assert!(!answer.contains("PRIVATE_MARKER"));
}

#[test]
fn packages_that_a_project_needs_are_no_settings() {
    let packages = [
        (
            "pyproject.toml",
            "[project]\ndependencies = [\"bcrypt\", \"scrypt\", \"ed25519\"]\n[project.optional-dependencies]\nbcrypt = [\"bcrypt\"]\n[dependency-groups]\ndev = [\"blake3\"]\n[tool.poetry.dependencies]\nbcrypt = \"^4\"\n[tool.poetry.dependencies.ed25519]\nversion = \"1\"\n[tool.poetry.extras]\ncrypto = [\"bcrypt\"]\n",
        ),
        (
            "setup.cfg",
            "[options]\ninstall_requires =\n    bcrypt\n    ed25519\n[options.extras_require]\nbcrypt = bcrypt\nmore =\n    scrypt\n",
        ),
        (
            "tox.ini",
            "[testenv]\ndeps =\n    bcrypt\n    one,two: scrypt\n    django-wdeps: bcrypt\n",
        ),
        ("Pipfile", "[packages]\nbcrypt = \"*\"\n"),
        (
            "libs.versions.toml",
            "[versions]\nbcrypt = \"0.4\"\n[bundles]\ncrypto = [\"bcrypt\", \"blake3\"]\n",
        ),
    ];
    for (file, text) in packages {
        setting_result(file, text, &[], &[]);
    }
    for (file, text) in [
        ("pyproject.toml", "[tool.signer]\nhash = \"sha256\"\n"),
        ("setup.cfg", "[signer]\nhash = sha256\n"),
        (
            "tox.ini",
            "[testenv]\ndeps =\n    bcrypt\n[signer]\nhash = sha256\n",
        ),
        // The names mean nothing of the kind in other files.
        ("app.toml", "[dependencies]\nhash = \"sha256\"\n"),
    ] {
        setting_result(file, text, &["SHA-256"], &[]);
    }
}

#[test]
fn a_one_turns_a_setting_on() {
    for (text, found) in [
        ("use_ssl_authentication=1\nx=1\n", &["TLS"][..]),
        ("smtp_tls=1\n", &["TLS"]),
        ("use_ssl_authentication=0\n", &[]),
        ("disable_ssl=1\n", &[]),
        ("ssl_session_timeout=1\n", &[]),
    ] {
        setting_result("app.cfg", text, found, &[]);
    }
    let answer = scan("app.cfg", b"use_md5_authentication=1\n", Limits::default());
    assert!(
        unread(&answer).contains("use_md5_authentication"),
        "{answer}"
    );
}

#[test]
fn vpn_choices_are_bounded() {
    let text = format!(
        "data-ciphers {}AES-128-GCM\n",
        "AES-256-GCM:".repeat(80_000)
    );
    let answer = scan("a.ovpn", text.as_bytes(), Limits::default());
    assert_eq!(answer["detectors"][0]["state"], "partial", "{answer}");
    assert!(finds(&answer, "AES-GCM-256"), "{answer}");
    assert!(!finds(&answer, "AES-GCM-128"), "{answer}");
}

#[test]
fn credential_settings_keep_algorithm_names_without_reporting_values() {
    let algorithms = "[signing_key]\nalgorithm = \"RS256\"\n[token]\nalgorithm = \"HS256\"\n[password]\nhash = \"bcrypt\"\n";
    for file in ["credentials.toml", "credentials.ini", "credentials.conf"] {
        setting_result(
            file,
            algorithms,
            &["RSASSA-PKCS1", "SHA-256", "HMAC-SHA-256", "bcrypt"],
            &[],
        );
        setting_result(
            file,
            "signing_key = \"ed25519\"\nhost_key = \"ssh-rsa\"\n",
            &["Ed25519", "RSASSA-PKCS1", "SHA-1"],
            &[],
        );
        let secret = format!(
            "signing_key = \"hunter{}\"\npassword = \"aes-256-gcm-{}\"\ncipher = \"AES-128-GCM\"\n",
            2, "is-great"
        );
        let answer = setting_result(file, &secret, &["AES-GCM-128"], &[]);
        let artifacts = [Artifact {
            name: file,
            sha256: None,
            is_source: false,
            answer: &answer,
        }];
        for output in [
            answer.to_string(),
            cyclonedx::bill(&artifacts).to_string(),
            sarif::log(&artifacts).to_string(),
        ] {
            assert!(!output.contains("hunter"));
            assert!(!output.contains("is-great"));
        }
    }
}

#[test]
fn public_keys_in_plain_settings_are_told() {
    // Its length and name, and then the same for 32 bytes of a key.
    let key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcH";
    for (file, text) in [
        ("a.toml", format!("port = 1\nadmin = \"{key} me\"\n")),
        ("b.toml", format!("keys = [\n  '{key}',\n]\n")),
        ("a.conf", format!("port = 1\nadmin = {key} me\n")),
        ("b.conf", format!("user me {key}\n")),
        ("a.ini", format!("admin={key} me\n")),
    ] {
        let answer = scan(file, text.as_bytes(), Limits::default());
        assert!(finds(&answer, "Ed25519 public key"), "{file}: {answer}");
        assert!(!answer.to_string().contains("\"me\""), "{file}: {answer}");
    }
}

#[test]
fn what_follows_a_public_key_in_a_setting_is_not_shown() {
    let key = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcH";
    for (file, text) in [
        ("a.sh", format!("DEPLOY_KEY=\"{key}\" DB_PASS=hunter2\n")),
        ("b.sh", format!("DEPLOY_KEY='{key} hunter2'\n")),
        ("c.sh", format!("KEY=\"a \\\" {key} hunter2\"\n")),
        ("a.properties", format!("deploy.key={key} hunter2\n")),
        ("a.cnf", format!("[x]\nkey = \"{key} hunter2\"\n")),
        ("a.txt", format!("key=\"{key}\" hunter2\n")),
        ("a.yaml", format!("key: \"{key} hunter2\"\n")),
    ] {
        let answer = scan(file, text.as_bytes(), Limits::default());
        assert!(finds(&answer, "Ed25519 public key"), "{file}: {answer}");
        let artifacts = [Artifact {
            name: file,
            sha256: None,
            is_source: false,
            answer: &answer,
        }];
        for output in [
            answer.to_string(),
            cyclonedx::bill(&artifacts).to_string(),
            sarif::log(&artifacts).to_string(),
        ] {
            assert!(!output.contains("hunter2"), "{file}: {output}");
        }
    }
    // Options before a key can look like one, and its comment is still told.
    let line = format!("command=\"ssh-wrapper --x\",no-pty ssh-hop {key} me@host\n");
    let answer = scan("authorized_keys", line.as_bytes(), Limits::default());
    assert!(finds(&answer, "Ed25519 public key"), "{answer}");
    assert!(answer.to_string().contains("me@host"), "{answer}");
}

#[test]
fn lists_under_names_that_say_nothing_are_told() {
    let both = ["AES-GCM-256", "ChaCha20-Poly1305"];
    for (file, text) in [
        (
            "a.toml",
            "prefer = \"aes256-gcm@openssh.com,chacha20-poly1305@openssh.com\"\n",
        ),
        (
            "b.toml",
            "[ciphers]\nallowed = \"AES-256-GCM:CHACHA20-POLY1305\"\n",
        ),
        ("a.conf", "allowed = AES-256-GCM CHACHA20-POLY1305\n"),
    ] {
        setting_result(file, text, &both, &[]);
    }
    for (file, text) in [
        (
            "a.cfg",
            "[ssl]\nsuites = TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384\n",
        ),
        (
            "c.toml",
            "[ssl]\nsuites = \"TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384\"\n",
        ),
        (
            "b.conf",
            "kex = curve25519-sha256,diffie-hellman-group14-sha256\n",
        ),
    ] {
        let answer = scan(file, text.as_bytes(), Limits::default());
        assert_eq!(state(&answer), "covered", "{file}: {answer}");
        assert!(finds(&answer, "SHA-256") || finds(&answer, "AES-GCM-128"));
    }
    for (file, text) in [
        ("d.toml", "allowed = \"AES-256-GCM:unheard-of\"\n"),
        ("e.toml", "allowed = \"digest(HMAC-SHA256)\"\n"),
        ("f.toml", "allowed = \"HIGH:!MD5\"\n"),
        ("c.conf", "allowed = AES-256-GCM:${OTHER}\n"),
    ] {
        let answer = scan(file, text.as_bytes(), Limits::default());
        assert_ne!(state(&answer), "covered", "{file}: {answer}");
    }
}

#[test]
fn toml_escapes_hide_no_setting() {
    for text in [
        "cipher = \"AES-256-GCM\\u0000\"\n",
        "cipher = \"AES-256-GCM\\u0001\"\n",
        "prefer = \"AES-256-GCM\\U00000001\"\n",
        "[tls]\ncipher = \"AES-256-GCM\"\nmin_version = \"TLS1.0\\u0001\"\n",
    ] {
        let answer = scan("a.toml", text.as_bytes(), Limits::default());
        assert_ne!(state(&answer), "covered", "{text}: {answer}");
    }
}

#[test]
fn password_hashes_in_settings_of_any_program_are_told() {
    let hash = format!("$2y$10${}", "a".repeat(53));
    for (file, text) in [
        ("a.toml", format!("password_hash = \"{hash}\"\n")),
        ("a.conf", format!("password_hash = {hash}\n")),
        ("b.conf", format!("users = \"me:{hash}\"\n")),
    ] {
        let answer = setting_result(file, &text, &["bcrypt"], &[]);
        assert!(!answer.to_string().contains("aaaa"), "{file}: {answer}");
    }
}

#[test]
fn plain_files_say_which_checks_they_skip_and_what_they_join() {
    for (file, text) in [
        ("a.conf", "port = 1\nskip_tls_verify = true\n"),
        ("a.toml", "[a]\ninsecure_skip_verify = true\n"),
    ] {
        let answer = scan(file, text.as_bytes(), Limits::default());
        let found = answer["findings"].to_string();
        assert!(
            found.contains(r#""certificate_check":"off""#),
            "{file}: {answer}"
        );
    }
    // Names of algorithms that are joined aren't taken apart, and not left out either.
    let text = "conn = a\nike = aes256-sha2_256-modp2048\nimage = web-1.2-tls\n";
    let reason = "v.conf:2 (ike): names cryptography in a way that is not known";
    setting_result("v.conf", text, &[], &[reason.to_owned()]);
}

#[test]
fn plain_files_keep_assignments_and_only_report_unread_cryptography() {
    let service = "workers 4\ncipher = AES-256-GCM\nmac = HMAC-SHA256\nkdf pbkdf2-sha512\ntls_min_version = 1.2\n[signing]\nsignature_algorithm = Ed25519\nhash: SHA-384\n";
    let algorithms = &["AES-GCM-256", "HMAC-SHA-256", "TLS", "Ed25519", "SHA-384"];
    let a = format!("# my service\nlisten = 0.0.0.0:8443\n{service}");
    let a3 = format!("# my service\n{service}");
    let b = "listen 0.0.0.0 8443 ssl\ncipher = AES-256-GCM\nallow 10.0.0.0/8 192.168.0.0/16\nhash = md5\n";
    let reason = |file, line| format!("{file}:{line}: uses a settings format that is not read yet");
    setting_result("a.conf", &a, algorithms, &[reason("a.conf", 6)]);
    setting_result("a3.conf", &a3, algorithms, &[reason("a3.conf", 5)]);
    setting_result("b.conf", b, &["AES-GCM-256", "MD5"], &[reason("b.conf", 1)]);
    setting_result(
        "q7.conf",
        "enabled=yes\nregex=[a-z]{3}\nhash=sha1\n",
        &["SHA-1"],
        &[],
    );
    setting_result(
        "q1.conf",
        "listen = 0.0.0.0:8443\ncipher = AES-256-GCM\n",
        &["AES-GCM-256"],
        &[],
    );
    for file in ["q4.conf", "q4.cfg", "q6.ini"] {
        setting_result(
            file,
            "port = 1\ncipher = AES-256-GCM\nlog a b\n",
            &["AES-GCM-256"],
            &[],
        );
        setting_result(
            file,
            "log a b\nmessage a b # AES\ninclude /etc/plain.conf\n",
            &[],
            &[],
        );
        setting_result(
            file,
            "log a b\ninclude /etc/tls.conf\n{ hash = 'md5'; }\ncipher = AES-256-GCM\n",
            &["AES-GCM-256"],
            &[reason(file, 2)],
        );
    }
    setting_result(
        "block.conf",
        "a { hash = 'md5'; }\n",
        &[],
        &[reason("block.conf", 1)],
    );
    setting_result(
        "block.conf",
        "a {\n hash = 'md5';\n}\n",
        &[],
        &[reason("block.conf", 2)],
    );
    setting_result("block.conf", "a {\n port = 1;\n}\n", &[], &[]);
}

#[test]
fn newer_signature_names_need_full_names_or_signature_context() {
    for hash in ["SHA2", "SHAKE"] {
        for strength in [128, 192, 256] {
            for shape in ['s', 'f'] {
                let canonical = format!("SLH-DSA-{hash}-{strength}{shape}");
                let alias = canonical.replace('-', "_").to_ascii_lowercase();
                setting_result(
                    "signing.yaml",
                    &format!("choice: {alias}\n"),
                    &[&canonical],
                    &[],
                );
                setting_result(
                    "signing.json",
                    &json!({"signature": canonical}).to_string(),
                    &[&canonical],
                    &[],
                );
                setting_result(
                    "signing.properties",
                    &format!("signature.algorithm={canonical}\n"),
                    &[&canonical],
                    &[],
                );
            }
        }
    }
    for (name, finding) in [
        ("id-slh-dsa-sha2-128f", "SLH-DSA-SHA2-128f"),
        (
            "id-hash-slh-dsa-sha2-128s-with-sha256",
            "HashSLH-DSA-SHA2-128s",
        ),
        ("SPHINCS+", "SPHINCS+"),
        ("sphincsplus", "SPHINCS+"),
        ("sphincs-sha2-128f-simple", "SPHINCS+-SHA2-128f-simple"),
        ("SPHINCS+_SHAKE_256s_robust", "SPHINCS+-SHAKE-256s-robust"),
        (
            "sphincsplus-haraka-192f-robust",
            "SPHINCS+-Haraka-192f-robust",
        ),
        ("XMSS-SHA2_10_256", "XMSS-SHA2_10_256"),
        ("xmssmt-shake_60/12_512", "XMSSMT-SHAKE_60/12_512"),
        ("xmssmt-shake256_40/8_192", "XMSSMT-SHAKE256_40/8_192"),
        ("LMS_SHA256_M32_H10", "LMS-SHA256_M32_H10"),
        ("lms-shake-m24-h25", "LMS-SHAKE_M24_H25"),
        ("Falcon-512", "Falcon-512"),
        ("falcon-padded-1024", "Falcon-padded-1024"),
        ("fn_dsa", "FN-DSA"),
    ] {
        setting_result(
            "signing.json",
            &json!({"choice": name}).to_string(),
            &[finding],
            &[],
        );
    }
    setting_result(
        "providers.yaml",
        "slh_dsa:\n  parameter_set: SHAKE_128S\nsphincsplus:\n  variant: sha2-192f\n",
        &["SLH-DSA-SHAKE-128s", "SPHINCS+-SHA2-192f-simple"],
        &[],
    );
    for name in ["LMS", "HSS", "Falcon"] {
        setting_result(
            "ordinary.properties",
            &format!("service={name}\nalgorithm={name}\n"),
            &[],
            &[],
        );
        setting_result(
            "signing.yaml",
            &format!("signature: {name}\n"),
            &[name],
            &[],
        );
        setting_result(
            "signing.json",
            &json!({"key_algorithm": name}).to_string(),
            &[name],
            &[],
        );
    }
    let clean = "learning_management_system: LMS\nhome_subscriber_server: HSS\npython_web_framework: Falcon\n# signature: Falcon-512\n";
    setting_result("ordinary.yaml", clean, &[], &[]);
    // Other things have these names too: a language model, a shared database, a label.
    let names = "model: falcon-7b\nrocket: Falcon-9\ndatabase: lms_shared\nshard: lms-shard-1\n";
    setting_result("names.yaml", names, &[], &[]);
    let labels = "matchExpressions:\n  - key: lms\n  - key: falcon\n  - key: hss\n";
    setting_result("labels.yaml", labels, &[], &[]);
    for value in [
        "SLH-DSA-SHA2-128x",
        "SPHINCS",
        "sPhInCs",
        "SPHINCS+-SHAKE-128s-unknown",
        "XMSS-unknown",
        "LMS_SHA256_M32_H8",
        "HSS-unknown",
        "Falcon-768",
        "FN-DSA-unknown",
    ] {
        for (file, text) in [
            ("unknown.yaml", format!("signature: {value}\n")),
            ("unknown.json", json!({"signature": value}).to_string()),
            (
                "unknown.properties",
                format!("signature.algorithm={value}\n"),
            ),
        ] {
            let answer = scan(file, text.as_bytes(), Limits::default());
            assert!(
                unread(&answer).contains("not known"),
                "{file} {value}: {answer}"
            );
            assert!(!unread(&answer).contains(value), "{file}: {answer}");
            assert!(
                answer["findings"]["cryptography"]
                    .as_array()
                    .is_none_or(Vec::is_empty),
                "{file}: {answer}"
            );
        }
    }
    let long = format!("signature: SLH-DSA-{}\n", "SHA2_".repeat(12_000));
    let answer = scan("long.yaml", long.as_bytes(), Limits::default());
    assert!(unread(&answer).contains("more settings than are read"));
}

#[test]
fn android_text_pins_report_the_tls_public_key_digest() {
    let name = "res/xml/network_security_config.xml";
    let pin = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    let before = "<network-security-config><domain-config><domain>example.test</domain><pin-set>";
    let after = "</pin-set></domain-config></network-security-config>";
    let text = format!("{before}<pin digest='SHA&#45;256'>{pin}</pin>{after}");
    let answer = setting_result(name, &text, &["SHA-256", "TLS"], &[]);
    assert!(!answer.to_string().contains(pin));
    for attribute in ["digest='SHA-512'", "digest='&unknown;'", ""] {
        let text = format!("{before}<pin {attribute}>{pin}</pin>{after}");
        let answer = scan(name, text.as_bytes(), Limits::default());
        assert_ne!(state(&answer), "covered", "{answer}");
        assert!(!answer.to_string().contains(pin));
    }
    let clean = format!("<network-security-config><base-config cleartextTrafficPermitted='true'><trust-anchors><certificates src='system'/></trust-anchors></base-config><!-- <pin digest='SHA-256'>{pin}</pin> --></network-security-config>");
    setting_result(name, &clean, &[], &[]);
    let broken = format!("{before}<pin digest='SHA-256'>{pin}</pin>");
    assert!(
        unread(&scan(name, broken.as_bytes(), Limits::default())).contains("not written correctly")
    );
    let nested = format!(
        "<network-security-config>{}</network-security-config>",
        "<domain-config>".repeat(25_000)
    );
    assert!(unread(&scan(name, nested.as_bytes(), Limits::default()))
        .contains("more settings than are read"));
}

#[test]
fn signature_lists_keep_newer_and_classical_names() {
    for (key, value, expected) in [
        (
            "sigalgs",
            "Falcon-1024:rsa_pkcs1_sha1:ed25519",
            &["Falcon-1024", "RSASSA-PKCS1", "SHA-1", "Ed25519"][..],
        ),
        (
            "signature_algorithms",
            "HSS,md5WithRSA,sha1WithRSA",
            &["HSS", "MD5", "RSASSA-PKCS1", "SHA-1"][..],
        ),
        (
            "signature_schemes",
            "XMSS ed25519 rsa_pkcs1_sha1",
            &["XMSS", "Ed25519", "RSASSA-PKCS1", "SHA-1"][..],
        ),
        (
            "signature",
            "LMS:md5WithRSA",
            &["LMS", "RSASSA-PKCS1", "MD5"][..],
        ),
        ("choice", "XMSS,ed25519", &["XMSS", "Ed25519"][..]),
    ] {
        setting_result(
            "choices.yaml",
            &format!("{key}: '{value}'\n"),
            expected,
            &[],
        );
    }
}

#[test]
fn android_pin_policy_reports_trust_and_the_recorded_date() {
    let file = "network_security_config.xml";
    for (attributes, reason) in [
        (
            "src='system' overridePins='true'",
            "can override public-key pins",
        ),
        (
            "src='user' overridePins='false'",
            "trusts user certificates",
        ),
    ] {
        let text = format!("<network-security-config><base-config><trust-anchors><certificates {attributes}/></trust-anchors></base-config></network-security-config>");
        let answer = scan(file, text.as_bytes(), Limits::default());
        assert!(unread(&answer).contains(reason), "{answer}");
    }
    for date in ["1999-12-31", "2099-12-31"] {
        let text = format!("<network-security-config><domain-config><domain>example.test</domain><pin-set expiration='{date}'><pin digest='sHa-256'>AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</pin></pin-set></domain-config></network-security-config>");
        let answer = setting_result(file, &text, &["SHA-256", "TLS"], &[]);
        assert!(
            answer
                .to_string()
                .contains(&format!("pin-set expiration is {date}")),
            "{answer}"
        );
    }
}

#[test]
fn toml_lists_need_a_setting_that_selects_algorithms() {
    let n1 = concat!(
        "[package]\nname = \"md5\"\ndescription = \"SHA-256 for you\"\nkeywords = [\"aes\", \"sha1\", \"rsa\"]\n",
        "[dependencies]\nsha2 = \"0.10\"\naes = \"0.8\"\nrsa = { version = \"0.9\", features = [\"sha2\"] }\n",
        "[[file]]\npath = \"x\"\nsha256 = \"9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08\"\n",
        "hash = \"sha256:9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08\"\n",
        "[lint]\nignore = [\"DES\", \"MD5\"]\nselect = [\"RSA\"]\n",
    );
    setting_result("n1.toml", n1, &[], &[]);
    setting_result("words.toml", concat!(
        "features = [\"rsa\", \"sha2\"]\nkeywords = [\"AES-256-GCM\"]\nexample = \"AES-256-GCM\"\n",
        "exclude = [\"AES-256-GCM\"]\nskip = [\"AES-256-GCM\"]\ndeny = [\"AES-256-GCM\"]\n",
        "disallow = [\"AES-256-GCM\"]\nbanned_algorithms = [\"AES-256-GCM\"]\ndisabled_ciphers = [\"AES-256-GCM\"]\n",
        "one = \"DES\"\ntwo = \"RSA\"\nthree = \"AES\"\n",
    ), &[], &[]);
    // A list says no less than one value does.
    for (text, names, named) in [
        ("ordinary = [\"HMAC-SHA256\"]\n", &["HMAC-SHA-256"][..], ""),
        (
            "[tls]\ncurvePreferences = [\"X25519\", \"CurveP256\"]\n",
            &["ECDH-P-256", "X25519"],
            "",
        ),
        (
            "[server]\nkex = [\"X25519\"]\nsuites = [\"AES-256-GCM\"]\n",
            &["AES-GCM-256", "X25519"],
            "",
        ),
        (
            "[ssh]\nkeys = [\"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5\"]\n",
            &[],
            "keys",
        ),
    ] {
        let answer = scan("list.toml", text.as_bytes(), Limits::default());
        assert!(unread(&answer).contains(named), "{text}: {answer}");
        assert_eq!(
            named.is_empty(),
            state(&answer) == "covered",
            "{text}: {answer}"
        );
        let findings = answer["findings"]["cryptography"].as_array().unwrap();
        for name in names {
            assert!(
                findings.iter().any(|finding| finding["name"] == *name),
                "{text}: {answer}"
            );
        }
    }
    let project = concat!(
        "[tool.pytest]\nfilterwarnings = [\"default:PROTOCOL_TLSv1 is old\"]\n",
        "[tool.ruff.lint.per-file-ignores]\n\"crypto/aes.py\" = [\"E741\"]\n",
        "[tool.hatch.metadata.hooks.custom.optional-dependencies]\ntls = [\"bcrypt >= 3.2.1\"]\n",
        "[tool.deptry.per_rule_ignores]\nDEP001 = [\"scrypt\"]\n[tool.tox.test]\nextras = [\"bcrypt\"]\n[tool.tox.env.old]\ndeps = [\"bcrypt<5\"]\n",
    );
    setting_result("pyproject.toml", project, &[], &[]);
    setting_result(
        "choices.toml",
        "ciphers = [\"AES-256-GCM\"]\nvalue = \"HMAC-SHA256\"\n",
        &["AES-GCM-256", "HMAC-SHA-256"],
        &[],
    );
    let c = concat!(
        "[server]\nport = 8443\n[server.tls]\nmin_version = \"1.2\"\n",
        "cipher_suites = [\"TLS_AES_128_GCM_SHA256\", \"ECDHE-RSA-AES256-GCM-SHA384\"]\ncurves = [\"X25519\", \"P-256\"]\n",
        "[crypto]\nencryption = { algorithm = \"aes-256-gcm\", key_size = 256 }\nsigning.algorithm = \"RS256\"\n",
        "password_hash = \"argon2id\"\nkem = \"ML-KEM-768\"\n[[jwt]]\nalg = \"ES256\"\n",
    );
    setting_result(
        "c.toml",
        c,
        &[
            "TLS",
            "AES-GCM-128",
            "AES-GCM-256",
            "ECDH",
            "ECDH-P-256",
            "RSA",
            "SHA-256",
            "SHA-384",
            "RSASSA-PKCS1",
            "Argon2",
            "ML-KEM-768",
            "ECDSA-P-256",
            "X25519",
        ],
        &[],
    );
    setting_result(
        "dotted.toml",
        "'odd.key' . \"ci\\u0070her\" = 'AES-128-GCM'\n",
        &["AES-GCM-128"],
        &[],
    );
}

#[test]
fn ini_occurrences_and_space_delimited_protocol_versions_are_preserved() {
    let e = "[security]\nencryption=3des\ndigest=sha1\nkey_exchange=diffie-hellman-group14-sha256\npassword_encryption = scram-sha-256\n";
    setting_result(
        "e.ini",
        e,
        &[
            "3DES",
            "SHA-1",
            "DH-2048",
            "SHA-256",
            "PBKDF2-SHA-256",
            "HMAC-SHA-256",
        ],
        &[],
    );
    let answer = setting_result(
        "pgbouncer.ini",
        "[pgbouncer]\nauth_type = md5\n",
        &["MD5"],
        &[],
    );
    assert_eq!(
        answer["findings"]["cryptography"][0]["occurrences"][0]["symbol"],
        "auth_type"
    );
    setting_result(
        "checksum.toml",
        "checksum = \"sha256\"\n",
        &["SHA-256"],
        &[],
    );
    let answer = setting_result(
        "space.conf",
        "workers 4\ntls_min_version 1.2\n",
        &["TLS"],
        &[],
    );
    assert_eq!(
        answer["findings"]["cryptography"][0]["versions"],
        json!(["1.2"])
    );
    for (text, name) in [("aes = true\n", "aes"), ("sha256 = \"yes\"\n", "sha256")] {
        setting_result(
            "switch.toml",
            text,
            &[],
            &[format!(
                "switch.toml:1 ({name}): names cryptography in a way that is not known"
            )],
        );
    }
}

#[test]
fn dotenv_and_ini_keep_settings_found_by_the_original_line_reader() {
    let original = [
        (
            "DATABASE_URL=postgres://db.example/app?sslmode=verify-full\n",
            "TLS",
        ),
        ("CACHE_URL=rediss://cache.example/0\n", "TLS"),
        ("JAVA_OPTS=-Dhttps.protocols=TLSv1.1\n", "TLS"),
        ("cipher = AES-\\\n256-GCM\n", "AES-GCM-256"),
        ("retries 2\ncipher = AES-256-GCM\n", "AES-GCM-256"),
    ];
    let synthetic = format!("{}CbomSample", "x".repeat(43));
    let login = format!("ADMIN=name:$2y$10${synthetic}\n");
    let extra = [
        (login.as_str(), "bcrypt"),
        ("cipher: AES-256-GCM\n", "AES-GCM-256"),
        ("[tls]\nmin_version: 1.2\n", "TLS"),
    ];
    for (file, cases) in [
        ("a.cnf", &original[..]),
        ("a.ini", &original[..]),
        (".env", &original[..]),
        ("a.ini", &extra[..]),
        (".env", &extra[..]),
    ] {
        for (index, (text, expected)) in cases.iter().enumerate() {
            let answer = scan(file, text.as_bytes(), Limits::default());
            let findings = answer["findings"]["cryptography"]
                .as_array()
                .map_or(&[][..], Vec::as_slice);
            assert!(
                findings.iter().any(|finding| finding["name"] == *expected),
                "{file}, case {index}: missing {expected}"
            );
            let artifact = [Artifact {
                name: file,
                sha256: None,
                is_source: false,
                answer: &answer,
            }];
            for output in [
                answer.to_string(),
                cyclonedx::bill(&artifact).to_string(),
                sarif::log(&artifact).to_string(),
            ] {
                assert!(!output.contains("CbomSample"));
            }
            if text.starts_with("JAVA_OPTS=") {
                assert!(findings.iter().any(|finding| finding["versions"]
                    .as_array()
                    .is_some_and(|versions| versions.contains(&json!("1.1")))));
            }
        }
    }
}

#[test]
fn dotenv_export_is_an_assignment_and_words_cannot_wrap_assignments() {
    for file in [".env", ".env.local", "service.env"] {
        let text = b"export CIPHER=AES-256-GCM\nexport HASH=SHA-256\n";
        let answer = scan(file, text, Limits::default());
        let findings = answer["findings"]["cryptography"].as_array().unwrap();
        for expected in ["AES-GCM-256", "SHA-256"] {
            assert!(
                findings.iter().any(|finding| finding["name"] == expected),
                "{file}: missing {expected}"
            );
        }
        assert_eq!(state(&answer), "covered");
    }
    for file in ["a.conf", "a.cfg", "a.ini", ".env"] {
        for text in [
            "set cipher=AES-256-GCM\n",
            "option tls: on\n",
            "option tls:on\n",
        ] {
            let answer = scan(file, text.as_bytes(), Limits::default());
            assert!(unread(&answer).contains("not read yet"), "{file}: {text}");
            assert!(answer["findings"]["cryptography"]
                .as_array()
                .is_none_or(Vec::is_empty));
        }
    }
}

#[test]
fn cloud_tls_front_door_does_not_echo_unrecognized_values() {
    let text = format!(
        "resource a 'Microsoft.Cdn/profiles/customDomains@2025-04-15' = {{\n properties: {{\n tlsSettings: {{\n cipherSuiteSetType: 'TLS12_2023_REDACT_ME{}'\n }}\n }}\n}}",
        "x".repeat(1024)
    );
    let answer = scan("domain.bicep", text.as_bytes(), Limits::default());
    assert!(unread(&answer).contains("not known"), "{answer}");
    assert!(!answer.to_string().contains("REDACT_ME"));
    assert!(!finds(&answer, "TLS_AES_256_GCM_SHA384"));
}

#[test]
fn cloud_tls_policy_lookups_are_bounded() {
    let text = "sslPolicy: ELBSecurityPolicy-2016-08\n".repeat(256);
    let answer = scan(
        "a.yaml",
        text.as_bytes(),
        Limits {
            work: 4 << 20,
            ..Limits::default()
        },
    );
    assert!(finds(&answer, "TLS"));
    assert_eq!(answer["detectors"][0]["state"], "partial", "{answer}");
}

#[test]
fn generic_settings_report_limits_before_emitting_any_settings() {
    for tail in [
        format!("deep = {}0{}\n", "[".repeat(80), "]".repeat(80)),
        (0..70_000).map(|i| format!("key{i} = 0\n")).collect(),
        format!("\"{}\" = 0\n", "k".repeat(1_025)),
        format!("text = '''{}'''\n", "x".repeat(5 << 20)),
    ] {
        let text = format!("cipher = 'AES-256-GCM'\n{tail}");
        let answer = scan("a.toml", text.as_bytes(), Limits::default());
        assert!(unread(&answer).contains("more settings than are read"));
        assert!(!answer.to_string().contains("AES-GCM-256"));
    }
    let text = format!("cipher = AES-256-GCM\n{}\n", "x=1\n".repeat(70_000));
    let answer = scan("a.cfg", text.as_bytes(), Limits::default());
    assert!(unread(&answer).contains("more settings than are read"));
    assert!(!answer.to_string().contains("AES-GCM-256"));
}

#[test]
fn spring_password_parameters_leave_unfamiliar_shapes_unread() {
    let source = br"
import org.springframework.security.crypto.password.Pbkdf2PasswordEncoder;
class FutureEncoders {
    Object create() {
        return Pbkdf2PasswordEncoder.defaultsForSpringSecurity_v99_0();
    }
}";
    let answer = walk::bytes(
        source,
        "FutureEncoders.java",
        &mut [&mut Cryptography::of_source([])],
        Limits::default(),
    );
    assert_eq!(state(&answer), "partial", "{answer}");
    assert!(unread(&answer).contains("unknown form"), "{answer}");
}

#[test]
fn repeated_framework_calls_with_large_arguments_spend_the_file_budget() {
    let mut source = String::from("import org.springframework.security.crypto.password.Pbkdf2PasswordEncoder; class Encoders { void make() {\n");
    let call = format!(
        "new Pbkdf2PasswordEncoder(\"{}\", 16, 310000, 256);\n",
        "x".repeat(1024)
    );
    source.push_str(&call.repeat(4000));
    source.push_str("} }");
    let start = Instant::now();
    let answer = walk::bytes(
        source.as_bytes(),
        "Encoders.java",
        &mut [&mut Cryptography::of_source([])],
        Limits::default(),
    );
    assert!(start.elapsed() < limit::seconds(20));
    assert!(!unread(&answer).contains("source code is not read yet"));
    assert!(!answer.to_string().contains(&"x".repeat(100)), "{answer}");
}

#[test]
fn chrome_p256_rejects_bad_extension_shapes() {
    for (file, extension, inner_tag) in [
        ("root.der", 19, 0x30),      // basicConstraints
        ("root.der", 14, 0x04),      // subjectKeyIdentifier
        ("alternate.der", 35, 0x30), // authorityKeyIdentifier
        ("site.der", 37, 0x30),      // extendedKeyUsage
    ] {
        let original = built(&format!("chrome-p256/{file}"));
        let oid = [0x06, 3, 0x55, 0x1d, extension];
        let mut octets = original
            .windows(oid.len())
            .position(|at| at == oid)
            .unwrap()
            + oid.len();
        if original[octets] == 0x01 {
            octets += 3;
        }
        assert_eq!(original[octets], 0x04);
        assert_eq!(original[octets + 2], inner_tag);
        let mut changes = vec![
            (octets, 0x30),
            (octets + 1, 0x7f),
            (octets + 2, inner_tag ^ 0x20),
            (octets + 3, 0x7f),
        ];
        if inner_tag == 0x30 {
            changes.push((octets + 4, 0x30));
        }
        if extension == 35 {
            let key_id = octets + 4;
            assert_eq!(original[key_id], 0x80);
            let names = key_id + 2 + usize::from(original[key_id + 1]);
            assert_eq!(original[names], 0xa1);
            assert_eq!(original[names + 2], 0xa4);
            assert_eq!(original[names + 4], 0x30);
            let serial = names + 2 + usize::from(original[names + 1]);
            assert_eq!(original[serial], 0x82);
            changes.extend([
                (names + 1, 0x7f),
                (names + 3, 0x7f),
                (names + 5, 0x7f),
                (names + 7, 0x7f),
                (serial + 1, 0x7f),
            ]);
        }
        for (offset, byte) in changes {
            let mut bytes = original.clone();
            bytes[offset] = byte;
            let answer = scan("a.der", &bytes, Limits::default());
            assert_ne!(state(&answer), "covered", "{file} {offset}: {answer}");
            assert!(
                !answer.to_string().contains("\"chrome_p256_plan\""),
                "{answer}"
            );
        }
    }
}

#[test]
fn chrome_p256_rejects_bad_signature_shapes() {
    let original = built("chrome-p256/site.der");
    let oid = [0x06, 8, 0x2a, 0x86, 0x48, 0xce, 0x3d, 4, 3, 2];
    let bits = original
        .windows(oid.len())
        .rposition(|at| at == oid)
        .unwrap()
        + oid.len();
    assert_eq!(original[bits], 0x03);
    assert_eq!(original[bits + 3], 0x30);
    for (offset, byte) in [
        (bits + 1, 0x7f),
        (bits + 2, 1),
        (bits + 3, 0x31),
        (bits + 4, 0x7f),
        (bits + 5, 0x04),
        (bits + 6, 0x7f),
    ] {
        let mut bytes = original.clone();
        bytes[offset] = byte;
        let answer = scan("a.der", &bytes, Limits::default());
        assert_ne!(state(&answer), "covered", "{offset}: {answer}");
        assert!(
            !answer.to_string().contains("\"chrome_p256_plan\""),
            "{answer}"
        );
    }
}

#[test]
fn chrome_p256_reads_repeated_certificates_once_per_place() {
    let one = built("chrome-p256/root.der");
    let bytes = one.repeat(2_000);
    let start = Instant::now();
    let answer = scan("bundle.der", &bytes, Limits::default());
    assert!(start.elapsed() < limit::seconds(20));
    assert_eq!(state(&answer), "covered", "{answer}");
    let certificates: Vec<_> = answer["findings"]["cryptography"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|finding| finding["kind"] == "certificate")
        .collect();
    assert_eq!(certificates.len(), 1);
    assert_eq!(certificates[0]["seen"], 1);
    assert_eq!(certificates[0]["chrome_p256_plan"], json!(["authority"]));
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

fn jvm_fixture(
    name: &str,
    expected_state: &str,
    expected_findings: &[&str],
    evidence: &str,
) -> Value {
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/made/jvm");
    let bytes = fs::read(folder.join(name)).unwrap();
    let answer = scan(name, &bytes, Limits::default());
    assert_eq!(state(&answer), expected_state, "{name}: {answer}");
    let findings: BTreeSet<_> = answer["findings"]["cryptography"]
        .as_array()
        .unwrap()
        .iter()
        .map(|finding| {
            let found = finding["occurrences"]
                .as_array()
                .unwrap()
                .iter()
                .any(|place| place["evidence"] == evidence);
            assert!(found, "{name}: {answer}");
            finding["name"].as_str().unwrap()
        })
        .collect();
    assert_eq!(
        findings,
        expected_findings.iter().copied().collect(),
        "{name}: {answer}"
    );
    answer
}

#[test]
fn clojure_source_bounds_and_dynamic_calls() {
    assert!(
        is_cheap_source("demo.clj", "(".repeat(20000).as_bytes()).contains("more Clojure source")
    );
    for code in [
        "(defmacro demo [] privateMarker)",
        "(javax.crypto.Cipher/getInstance (str privateMarker))",
        "#=(privateMarker)",
    ] {
        let why = is_cheap_source("project.clj", code.as_bytes());
        assert!(!why.is_empty() && !why.contains("privateMarker"), "{why}");
    }
}

#[test]
fn scala_source_rejects_deep_inputs_and_dynamic_choices() {
    let nested = "(".repeat(20000);
    assert!(is_cheap_source("build.sbt", nested.as_bytes()).contains("more Scala source"));
    let code=br#"object T { def f(n:Int) = java.security.MessageDigest.getInstance(s"SHA-$privateMarker") }"#;
    let reason = is_cheap_source("T.scala", code);
    assert!(
        reason.contains("chosen") && !reason.contains("privateMarker"),
        "{reason}"
    );
}

#[test]
fn groovy_source_limits_and_computed_methods() {
    let nested = "(".repeat(20000);
    assert!(is_cheap_source("build.gradle", nested.as_bytes()).contains("more Groovy source"));
    for kind in ["dyn", "ref", "with", "propuntyped"] {
        let code = fs::read(format!("tests/corpus/src/jvm/groovy/{kind}.groovy")).unwrap();
        assert!(is_cheap_source("step.groovy", &code).contains("could not be read"));
    }
}

#[test]
fn a_groovy_call_is_tied_to_its_bootstrap_and_receiver() {
    let name = "groovy40-digest.jar";
    let answer = scan(name, &built(name), Limits::default());
    let findings = answer["findings"]["cryptography"].as_array().unwrap();
    assert_eq!(findings.len(), 1, "{answer}");
    assert_eq!(findings[0]["name"], "MD5");
    assert!(findings[0]["occurrences"]
        .as_array()
        .unwrap()
        .iter()
        .any(|place| place["symbol"] == "MessageDigest.getInstance"));

    jvm_fixture("groovy4-clean.jar", "partial", &[], "own-call");
}

#[test]
fn reachability_trial_never_hides_a_call() {
    let bytes = include_bytes!("made/jvm/reachability.class");
    let answer = scan("Trial.class", bytes, Limits::default());
    let sites = answer["findings"]["cryptography"][0]["occurrences"].to_string();
    assert!(
        sites.contains("Trial.used") && sites.contains("Trial.spare"),
        "{answer}"
    );
    let calls = vec![("Trial.class", bytes.as_slice())];
    let answer = scan(
        "Trial.jar",
        &zip(&calls),
        Limits {
            work: 1,
            ..Limits::default()
        },
    );
    assert_ne!(state(&answer), "covered");
    assert!(unread(&answer).contains("too much work"), "{answer}");
}

#[test]
fn repeated_jvm_dispatch_respects_the_scan_budget() {
    let bytes = built("groovy40-digest.jar");
    let names: Vec<_> = (0..128).map(|index| format!("{index}.jar")).collect();
    let entries: Vec<_> = names
        .iter()
        .map(|name| (name.as_str(), &bytes[..]))
        .collect();
    let jar = zip(&entries);
    let limits = Limits {
        work: 8_192,
        ..Limits::default()
    };
    let answer = scan("many.zip", &jar, limits);
    assert_ne!(state(&answer), "covered");
    assert!(unread(&answer).contains("too much work"), "{answer}");
    assert_eq!(answer, scan("many.zip", &jar, limits));
}

#[test]
fn a_named_groovy_method_with_no_known_receiver_is_reported() {
    let answer = jvm_fixture(
        "groovy4-unknown.jar",
        "partial",
        &["SHA-512"],
        "library-name",
    );
    let places = answer["findings"]["cryptography"][0]["occurrences"]
        .as_array()
        .unwrap();
    assert!(
        places
            .iter()
            .all(|place| place["evidence"] == "library-name"),
        "{answer}"
    );
    assert!(
        unread(&answer).contains("an algorithm is chosen"),
        "{answer}"
    );
    assert_eq!(answer["detectors"][0]["parts"].as_array().unwrap().len(), 1);
}

#[test]
fn groovy_runtime_arguments_leave_three_distinct_gaps() {
    let answer = jvm_fixture("groovy4-open.jar", "partial", &[], "own-call");
    let parts = unread(&answer);
    for reason in [
        "an algorithm is chosen when it runs",
        "connects to an address that is only known when it runs",
        "runs a command that is only known when it runs",
    ] {
        assert!(parts.contains(reason), "{answer}");
    }
    assert_eq!(answer["detectors"][0]["parts"].as_array().unwrap().len(), 3);
}

#[test]
fn groovy_constructors_static_methods_and_extensions_follow_values() {
    let answer = jvm_fixture(
        "groovy4-dispatch-planted.jar",
        "covered",
        &["EC-P-256", "MD5", "SHA-256", "SHA-384", "SHA-512", "TLS"],
        "own-call",
    );
    assert!(answer["detectors"][0]["reason"]
        .as_str()
        .is_some_and(|reason| reason.contains("uses the TLS of the Java that runs it")));
    jvm_fixture("groovy4-dispatch-clean.jar", "covered", &[], "own-call");
}

#[test]
fn jvm_concat_recovers_an_algorithm_name() {
    jvm_fixture("scala3-planted.jar", "covered", &["SHA-256"], "own-call");
    jvm_fixture("scala3-clean.jar", "covered", &[], "own-call");
}

#[test]
fn clojure_reflection_follows_a_class_name_through_class_for_name() {
    jvm_fixture(
        "clojure12-constructor-planted.jar",
        "covered",
        &["EC-P-384"],
        "own-call",
    );
    jvm_fixture(
        "clojure12-constructor-clean.jar",
        "covered",
        &[],
        "own-call",
    );
}

#[test]
fn a_legacy_groovy_url_text_property_is_reported_as_unread() {
    let name = "groovy25-url.jar";
    let answer = scan(name, &built(name), Limits::default());
    assert_eq!(state(&answer), "partial", "{answer}");
    assert!(
        unread(&answer).contains("Groovy call-site arrays"),
        "{answer}"
    );
}

#[test]
fn unusual_groovy_property_names_do_not_leave_a_gap() {
    for property in ["", "öl", "größe"] {
        let mut class = Class::default();
        let mut code = vec![0x01, 0x01, 0x01];
        code.extend(class.load(property));
        code.extend(class.call(
            "org/codehaus/groovy/runtime/ScriptBytecodeAdapter",
            "setProperty",
            "(Ljava/lang/Object;Ljava/lang/Class;Ljava/lang/Object;Ljava/lang/String;)V",
        ));
        code.push(0xb1);
        let bytes = class.build("GroovyProperty", &[code]);
        let answer = scan("GroovyProperty.class", &bytes, Limits::default());
        assert_eq!(state(&answer), "covered", "{property:?}: {answer}");
        assert_eq!(answer["findings"]["cryptography"], json!([]));
    }
}

#[test]
fn compiled_dynamic_calls_and_ordinary_groovy_are_told_apart() {
    for name in ["groovy25-get.jar", "groovy30-get.jar"] {
        let answer = scan(name, &built(name), Limits::default());
        assert_eq!(state(&answer), "partial", "{answer}");
        assert!(
            unread(&answer).contains("Groovy call-site arrays"),
            "{answer}"
        );
    }
    let name = "groovy40-noise.zip";
    let answer = scan(name, &built(name), Limits::default());
    assert_eq!(answer["findings"]["cryptography"], json!([]));
    let parts = unread(&answer);
    assert!(parts.contains("n_getInstance.jar"), "{parts}");
    assert!(!parts.contains("times, such as"), "{parts}");
}

fn identity_fixture(name: &str) -> Vec<u8> {
    let mut archive = ::zip::ZipArchive::new(Cursor::new(built("key-identity.zip"))).unwrap();
    let mut bytes = Vec::new();
    archive
        .by_name(name)
        .unwrap()
        .read_to_end(&mut bytes)
        .unwrap();
    bytes
}

#[test]
fn a_key_is_known_across_its_public_encodings_and_places() {
    let bytes = built("key-identity.zip");
    let answer = scan("keys.zip", &bytes, Limits::default());
    let artifact = Artifact {
        name: "keys.zip",
        sha256: None,
        is_source: false,
        answer: &answer,
    };
    let bill = cyclonedx::bill(&[artifact]);
    let components = bill["components"].as_array().unwrap();
    let keys = |name: &str| {
        let name = name.to_owned();
        components.iter().filter(move |one| one["name"] == name)
    };
    let rsa: Vec<_> = keys("RSA-2048 private key").collect();
    assert_eq!(rsa.len(), 2, "{rsa:?}");
    let material = |key: &Value| key["cryptoProperties"]["relatedCryptoMaterialProperties"].clone();
    for (name, file) in [
        ("RSA-2048", "a"),
        ("EC-P-256", "ec"),
        ("DSA-2048", "dsa"),
        ("DH-2048", "dh"),
    ] {
        let digest: String = Sha256::digest(identity_fixture(&format!("{file}.spki.der")))
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let public = keys(&format!("{name} public key"))
            .find(|one| material(one)["fingerprint"]["content"] == digest)
            .unwrap();
        let private = keys(&format!("{name} private key"))
            .find(|one| material(one)["fingerprint"]["content"] == digest)
            .unwrap();
        let related = material(private)["relatedCryptographicAssets"].clone();
        assert!(related
            .as_array()
            .unwrap()
            .iter()
            .any(|asset| asset["ref"] == public["bom-ref"]));
        if file == "a" {
            assert_eq!(
                private["evidence"]["occurrences"].as_array().unwrap().len(),
                3
            );
            let locations: Vec<_> = public["evidence"]["occurrences"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|one| one["location"].as_str())
                .collect();
            assert!(
                locations.iter().any(|one| one.ends_with("a.pub")),
                "{locations:?}"
            );
            assert!(
                locations.iter().any(|one| one.ends_with("a.spki.der")),
                "{locations:?}"
            );
            let cert = keys("CN=Key identity fixture").next().unwrap();
            let related =
                &cert["cryptoProperties"]["certificateProperties"]["relatedCryptographicAssets"];
            assert!(related
                .as_array()
                .unwrap()
                .iter()
                .any(|asset| asset["ref"] == public["bom-ref"]));
            assert!(bill
                .to_string()
                .contains("private key and matching certificate"));
        }
    }
    let ed: Vec<_> = keys("Ed25519 private key").collect();
    assert_eq!(ed.len(), 3);
    assert_eq!(
        ed.iter()
            .filter(|one| material(one)["fingerprint"].is_null())
            .count(),
        2
    );
    let ssh = ed
        .iter()
        .find(|one| !material(one)["fingerprint"].is_null())
        .unwrap();
    let public = keys("Ed25519 public key").next().unwrap();
    assert_eq!(
        material(ssh)["fingerprint"],
        material(public)["fingerprint"]
    );
    assert_ne!(ed[0]["bom-ref"], ed[1]["bom-ref"]);
    let clean = scan(
        "keys-clean.zip",
        &built("key-identity-clean.zip"),
        Limits::default(),
    );
    assert_eq!(state(&clean), "covered");
    assert_eq!(clean["findings"]["cryptography"], json!([]));
}

#[test]
fn openpgp_public_standard_examples_and_bad_envelopes() {
    let key = include_str!("public-packets/key.asc");
    let cases = [
        (key, &["Ed25519 public key"][..]),
        (
            include_str!("public-packets/signature.asc"),
            &["Ed25519", "SHA-256"][..],
        ),
        (
            include_str!("public-packets/certificate.asc"),
            &["X25519 public key", "Ed25519 public key", "SHA-512"][..],
        ),
    ];
    for (text, choices) in cases {
        let answer = scan("public.asc", text.as_bytes(), Limits::default());
        assert_eq!(state(&answer), "covered", "{answer}");
        for choice in choices {
            assert!(names(&answer).iter().any(|v| v == choice), "{answer}")
        }
    }
    let wrong = key.replace("END PGP PUBLIC KEY BLOCK", "END PGP MESSAGE");
    let short = [0xc2, 11, 4, 0, 1, 8, 0, 0, 0, 0, 0, 0, 0];
    for (name, data) in [
        ("wrong.asc", wrong.as_bytes()),
        ("short.sig", &short[..]),
        (
            "bad.age",
            b"age-encryption.org/v1\n-> X25519 invalid\nAA\n--- invalid\n",
        ),
    ] {
        let answer = scan(name, data, Limits::default());
        assert!(
            names(&answer).is_empty() && state(&answer) != "covered",
            "{answer}"
        );
    }
    let mut elgamal = vec![0xce, 142, 4, 0, 0, 0, 0, 16, 4, 0];
    elgamal.extend([0xb1; 128]);
    elgamal.extend([0, 2, 2, 0, 3, 5]);
    let answer = scan("subkey.gpg", &elgamal, Limits::default());
    assert!(
        names(&answer).contains(&"ElGamal-1024 public key".to_owned()),
        "{answer}"
    );
}

#[test]
fn openpgp_public_inventory_excludes_user_ids() {
    // The first magnitude byte has its high bit set. It is unsigned here.
    let mut rsa = vec![0xc6, 141, 4, 0, 0, 0, 0, 1, 4, 0];
    rsa.extend([0xa5; 128]);
    rsa.extend([0, 17, 1, 0, 1]);
    let result = scan("public.gpg", &rsa, Limits::default());
    assert!(
        names(&result).contains(&"RSA-1024 public key".to_owned()),
        "{result}"
    );
    assert!(result["findings"]["cryptography"]
        .as_array()
        .unwrap()
        .iter()
        .any(|v| v["public_fingerprint"].is_string()));
    // Fixed, public Ed25519 bytes, the same in a v6 packet and a DER SPKI.
    let mut stream = vec![0xc6, 42, 6, 0, 0, 0, 0, 27, 0, 0, 0, 32];
    stream.extend([0x42; 32]);
    let uid = b"Unpublished Reader <user@example.invalid>";
    stream.extend([0xcd, uid.len() as u8]);
    stream.extend(uid);
    let mut spki = vec![0x30, 42, 0x30, 5, 6, 3, 0x2b, 0x65, 0x70, 3, 33, 0];
    spki.extend([0x42; 32]);
    let fingerprint = |answer: &Value| {
        answer["findings"]["cryptography"]
            .as_array()
            .unwrap()
            .iter()
            .find(|v| v["type"] == "public-key")
            .unwrap()["public_fingerprint"]
            .clone()
    };
    let public = scan("same.der", &spki, Limits::default());
    let answer = scan("keys.gpg", &stream, Limits::default());
    assert!(names(&answer).contains(&"Ed25519".to_owned()), "{answer}");
    assert!(fingerprint(&answer).is_string());
    assert_eq!(fingerprint(&answer), fingerprint(&public));
    for marker in ["Unpublished", "example.invalid"] {
        assert!(!answer.to_string().contains(marker))
    }
    let mut keybox = vec![0, 0, 0, 12, 1, 1, 0, 0, b'K', b'B', b'X', b'f'];
    keybox.extend(((stream.len() + 16) as u32).to_be_bytes());
    keybox.extend([2, 1, 0, 0, 0, 0, 0, 16]);
    keybox.extend((stream.len() as u32).to_be_bytes());
    keybox.extend(stream);
    assert_eq!(
        fingerprint(&scan("pubring.kbx", &keybox, Limits::default())),
        fingerprint(&public)
    );
}

#[test]
fn openpgp_packets_and_age_recipients_are_bounded() {
    for bytes in [
        &[0xc6, 255, 255, 255, 255, 255][..],
        &[0xc6, 254, 42],
        &[0xc8, 224, 0, 224, 0],
        &[0xc5, 8, 0, 0, 0, 0, 0, 0, 0, 0],
    ] {
        let answer = scan("invalid.pgp", bytes, Limits::default());
        assert!(unread(&answer).contains("OpenPGP"), "{answer}");
        assert!(names(&answer).is_empty(), "{answer}");
    }
    let mut nested = vec![0xcd, 1, 42];
    for _ in 0..12 {
        nested = [&[0xc8, nested.len() as u8 + 1, 0][..], &nested].concat();
    }
    let answer = scan("nested.pgp", &nested, Limits::default());
    assert!(unread(&answer).contains("OpenPGP"), "{answer}");
    let age=b"age-encryption.org/v1\n-> X25519 AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\nAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n-> opaque hidden-recipient\nAA\n--- AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n";
    let answer = scan("file.age", age, Limits::default());
    assert!(names(&answer).contains(&"X25519".to_owned()), "{answer}");
    assert!(!answer.to_string().contains("hidden-recipient"));
    assert!(unread(&answer).contains("age"));
}

#[test]
fn openpgp_armored_and_compressed_signatures() {
    use base64ct::{Base64, Encoding};
    use std::io::Write;
    let signature = [0xc2, 13, 4, 0, 1, 8, 0, 0, 0, 0, 0, 0, 0, 1, 1];
    let text = format!(
        "-----BEGIN PGP SIGNATURE-----\nVersion: sample\n\n{}\n-----END PGP SIGNATURE-----\n",
        Base64::encode(&signature, &mut [0; 32]).unwrap()
    );
    let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::fast());
    encoder.write_all(&signature).unwrap();
    let compressed = encoder.finish().unwrap();
    let mut packet = vec![0xc8, (compressed.len() + 1) as u8, 2];
    packet.extend(compressed);
    let mut extra = packet.clone();
    extra[1] += 1;
    extra.push(0);
    assert!(unread(&scan("data.gpg", &extra, Limits::default()))
        .contains("behind a compressed OpenPGP"));
    for (name, bytes) in [
        ("file.asc", text.as_bytes()),
        ("file.pgp", &packet),
        ("file.sig", &signature),
    ] {
        let answer = scan(name, bytes, Limits::default());
        for choice in ["SHA-256", "RSASSA-PKCS1"] {
            assert!(names(&answer).contains(&choice.to_owned()), "{answer}");
        }
    }
    let answer = scan(
        "encrypted.pgp",
        &[0xd2, 6, 2, 9, 3, 0, 0, 0],
        Limits::default(),
    );
    assert!(
        names(&answer).contains(&"AES-GCM-256".to_owned()),
        "{answer}"
    );
    assert!(unread(&answer).contains("encrypted OpenPGP"));
}

#[test]
fn key_fingerprints_survive_a_move() {
    let bytes = identity_fixture("a.key");
    let scan_at = |name| {
        let answer = scan(name, &bytes, Limits::default());
        assert!(answer["artifact_sha256"].is_null());
        let log = sarif::log(&[Artifact {
            name,
            sha256: None,
            is_source: false,
            answer: &answer,
        }]);
        let result = log["runs"][0]["results"]
            .as_array()
            .unwrap()
            .iter()
            .find(|one| one["ruleId"] == "key/RSA-2048 private key")
            .unwrap();
        (
            result["fingerprints"].clone(),
            result["partialFingerprints"].clone(),
        )
    };
    let first = scan_at("first.pem");
    let full = first.0["spkiSha256"].as_str().unwrap();
    assert_eq!(full.len(), 64);
    assert_eq!(
        first.1["primaryLocationLineHash"],
        format!("{}:1", &full[..16])
    );
    assert_eq!(first, scan_at("moved.pem"));

    let compressed = scan("only-a-key.pem.gz", &gzip(&bytes), Limits::default());
    assert!(compressed["artifact_sha256"].is_null());
    assert!(compressed["findings"]["cryptography"]
        .as_array()
        .unwrap()
        .iter()
        .any(|one| one["kind"] == "key"));
}

/// OpenSSL reads a certificate in PEM and passes over what is behind it.
#[test]
fn a_certificate_with_more_behind_it_is_read_and_the_rest_is_reported() {
    // One more byte, where the last group of its base64 has none.
    let text = String::from_utf8(identity_fixture("a.crt")).unwrap();
    let text = text.replace("=\r\n-----END", "A\r\n-----END");
    let answer = scan("a.pem", text.as_bytes(), Limits::default());
    assert!(answer.to_string().contains(r#""kind":"certificate""#));
    assert!(unread(&answer).contains("behind a certificate"), "{answer}");
}

/// A PuTTY key with another key written into it isn't read completely.
#[test]
fn what_else_is_in_a_putty_file_is_found() {
    let mac = "Private-MAC: 00\n";
    let public = "AAAAC3NzaC1lZDI1NTE5AAAAIAABAgMEBQYHCAkKCwwNDg8QERITFBUWFxgZGhscHR4f";
    let (first, last) = public.split_at(64);
    let start = format!(
        "PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nComment: a\n\
         Public-Lines: 2\n{first}\n{last}\n"
    );
    let private = "Private-Lines: 1\nAAAAIAAA\n";
    let key = String::from_utf8(identity_fixture("a.key")).unwrap();
    let whole = scan(
        "a.ppk",
        (start.clone() + private + mac).as_bytes(),
        Limits::default(),
    );
    assert_eq!(state(&whole), "covered", "{whole}");
    assert!(whole.to_string().contains("Ed25519 private key"));
    for text in [
        format!("{start}{key}{private}{mac}"),
        format!("{start}{private}{key}{mac}"),
        format!("{start}{private}{mac}{key}"),
    ] {
        let answer = scan("a.ppk", text.as_bytes(), Limits::default());
        assert!(
            answer.to_string().contains("RSA-2048 private key"),
            "{answer}"
        );
        assert_ne!(state(&answer), "covered");
    }
}

/// What only looks like the start of a huge key doesn't hide the one behind it.
#[test]
fn a_key_behind_a_block_that_is_too_large_is_found() {
    let edge = |word: &str| format!("-----{word} PRIVATE KEY-----\n");
    let mut bytes = edge("BEGIN").into_bytes();
    bytes.resize(17 << 20, b'A');
    bytes.push(b'\n');
    bytes.extend(edge("END").bytes());
    bytes.extend(identity_fixture("a.key"));
    let answer = scan("a.pem", &bytes, Limits::default());
    assert!(answer.to_string().contains("RSA-2048 private key"));
    assert!(unread(&answer).contains("too large"), "{answer}");
}

#[test]
fn a_file_has_its_digest_unless_it_holds_a_secret_key() {
    let folder = folder("digest-of-a-file");
    let mut cut = identity_fixture("a.key");
    cut.truncate(200);
    cut.extend(b"\n-----END RSA PRIVATE KEY-----\n");
    for (name, bytes, is_given) in [
        ("a.py", b"import hashlib\nhashlib.md5(b'')\n".to_vec(), true),
        ("a.pub", identity_fixture("a.pub"), true),
        ("a.key", identity_fixture("a.key"), false),
        ("a.key.gz", gzip(&identity_fixture("a.key")), false),
        ("cut.key", cut, false),
    ] {
        let path = folder.join(name);
        fs::write(&path, &bytes).unwrap();
        let mut command = Command::new(env!("CARGO_BIN_EXE_oyzu-cbom"));
        let ran = command.arg("scan").arg(&path).output().unwrap();
        let said = String::from_utf8(ran.stdout).unwrap();
        assert_eq!(said.contains(&digest(&bytes)), is_given, "{name}: {said}");
    }
    fs::remove_dir_all(folder).unwrap();
}

#[test]
fn published_key_files_have_the_public_spki_openssl_reports() {
    let answer = scan(
        "key-identity-published.zip",
        &built("key-identity-published.zip"),
        Limits::default(),
    );
    assert_eq!(state(&answer), "covered");
    let all = answer["findings"]["cryptography"].as_array().unwrap();
    for (name, public) in [
        (
            "EC-P-384 public key",
            "e7ca91bbfbb18788057b3a8070446ea5291160194102f7dcc3b9848c63cb9cd5",
        ),
        (
            "Ed25519 private key",
            "086da12c74d0868aa156dbe588ea9e7c7408c26d70a257f4c5cb3ac66eb0b2d5",
        ),
    ] {
        assert!(all
            .iter()
            .any(|one| one["name"] == name && one["public_fingerprint"] == public));
    }
    let certificate = all
        .iter()
        .filter(|one| one["kind"] == "certificate")
        .count();
    let private = all
        .iter()
        .filter(|one| one["type"] == "private-key" && one["encrypted"] == true)
        .count();
    assert_eq!((certificate, private), (1, 1));
}

#[test]
fn missing_putty_public_lines_are_reported() {
    let bytes = b"PuTTY-User-Key-File-3: ssh-ed25519\nEncryption: none\nComment: test\nPublic-Lines: 5000\n";
    let answer = scan("short.ppk", bytes, Limits::default());
    assert!(unread(&answer).contains("PuTTY key whose public part could not be read"));
}

#[test]
fn a_key_matches_a_certificate_in_another_layer() {
    let key = tar(&[("a.key", b'0', &identity_fixture("a.key"))]);
    let public = tar(&[
        ("a.pub", b'0', &identity_fixture("a.pub")),
        ("a.crt", b'0', &identity_fixture("a.crt")),
    ]);
    let bytes = image(
        &[("key.tar", &key), ("public.tar", &public)],
        &["key.tar", "public.tar"],
    );
    let answer = scan("image.tar", &bytes, Limits::default());
    let bill = cyclonedx::bill(&[Artifact {
        name: "image.tar",
        sha256: None,
        is_source: false,
        answer: &answer,
    }]);
    let public: Vec<_> = bill["components"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|one| one["name"] == "RSA-2048 public key")
        .collect();
    assert_eq!(public.len(), 1);
    assert!(bill
        .to_string()
        .contains("private key and matching certificate"));
    let dependencies = bill["dependencies"].as_array().unwrap();
    assert!(dependencies.iter().any(|one| one["dependsOn"]
        .as_array()
        .is_some_and(|assets| assets.contains(&public[0]["bom-ref"]))));
}

#[test]
fn keys_in_kept_image_layers_give_the_same_report() {
    let files: Vec<_> = [
        "a.crt",
        "a.key",
        "a.pub",
        "ec-no-point.key",
        "ec.key",
        "ed.key",
        "a-copy.key",
        "a.spki.der",
        "b.key",
        "ec.spki.der",
        "ssh.key",
        "ssh.key.pub",
    ]
    .into_iter()
    .map(|name| (name, identity_fixture(name)))
    .collect();
    let setting = format!(
        "<configuration><system.web><machineKey validationKey=\"{0}\" decryptionKey=\"{0}\" \
         validation=\"HMACSHA256\" decryption=\"AES\" /></system.web></configuration>",
        "AB".repeat(32),
    );
    let layer = |files: &[(&str, Vec<u8>)]| {
        let mut entries: Vec<_> = files
            .iter()
            .map(|(name, bytes)| (*name, b'0', bytes.as_slice()))
            .collect();
        entries.push(("web.config", b'0', setting.as_bytes()));
        tar(&entries)
    };
    let (one, other) = (layer(&files[..6]), layer(&files[6..]));
    let folder = std::env::temp_dir().join(format!("cbom-kept-keys-{}", std::process::id()));
    std::fs::create_dir(&folder).unwrap();
    // Only a layer that is named after its digest is kept.
    let blob = |layer: &[u8]| {
        let digest = Sha256::digest(layer);
        let digest: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
        format!("blobs/sha256/{digest}")
    };
    let (first, second) = (blob(&one), blob(&other));
    for order in [[&*first, &*second], [&*second, &*first]] {
        let bytes = image(&[(&first, &one), (&second, &other)], &order);
        let old = scan("image.tar", &bytes, Limits::default());
        let mut detector = Cryptography::new([]);
        let layers = walk::bytes_layers(&bytes, "image.tar", &mut detector, Limits::default());
        assert_eq!(layers, old);

        let path = folder.join("image.tar");
        std::fs::write(&path, &bytes).unwrap();
        let report = |kept: bool| {
            let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_oyzu-cbom"));
            command.arg("scan").arg(&path);
            if kept {
                command.arg("--kept").arg(folder.join("kept"));
            }
            let output = command.output().unwrap();
            assert!(output.status.success());
            let mut report: Value = serde_json::from_slice(&output.stdout).unwrap();
            let reused = report.as_object_mut().unwrap().remove("properties");
            (report, reused.is_some())
        };
        let (fresh, _) = report(false);
        assert!(fresh.to_string().contains("crypto:key:secret-key"));
        assert_eq!(report(true).0, fresh);
        assert_eq!(report(true), (fresh, true));
    }
    std::fs::remove_dir_all(&folder).unwrap();
}

#[test]
fn many_copies_in_one_file_have_one_key_entry() {
    let bytes = identity_fixture("a.key").repeat(10_000);
    let answer = scan("bundle.pem", &bytes, Limits::default());
    let keys = answer["findings"]["cryptography"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|one| one["type"] == "private-key")
        .collect::<Vec<_>>();
    assert_eq!(keys.len(), 1);
    assert!(keys[0]["public_fingerprint"].is_string());
    assert_eq!(state(&answer), "covered");
}

#[test]
fn two_entries_without_a_public_half_in_one_bundle_have_two_places() {
    let bytes = identity_fixture("ed.key").repeat(2);
    let answer = scan("bundle.pem", &bytes, Limits::default());
    let keys = answer["findings"]["cryptography"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|one| one["type"] == "private-key")
        .collect::<Vec<_>>();
    assert_eq!(keys.len(), 2);
    assert!(keys.iter().all(|one| one["public_fingerprint"].is_null()));
}

#[test]
fn secret_generator_in_a_literal_subscript_is_reported() {
    let bytes = br#"const resetToken = Math["ran" + "dom"]();"#;
    let answer = scan("ticket.js", bytes, Limits::default());
    let findings = answer["findings"]["cryptography"].as_array().unwrap();
    let found = findings
        .iter()
        .find(|one| one["name"] == "Math.random")
        .unwrap();
    assert!(found.get("primitive").is_none(), "{found}");
    assert_eq!(found["generator_for_secrets"], false);

    let answer = scan(
        "ticket.js",
        br#"const resetToken = Math[choose()]();"#,
        Limits::default(),
    );
    let findings = answer["findings"]["cryptography"].as_array().unwrap();
    assert!(findings.iter().all(|one| one["name"] != "Math.random"));
    assert_eq!(state(&answer), "covered");
}

#[test]
fn unresolved_generators_leave_coverage_alone() {
    let cases = [
        (
            "ticket.js",
            "const value = 0;",
            "const token = Math[choose()](); Math.random.call(null); Math.random.apply(null, []); Math.random.bind(null);",
            "covered",
        ),
        (
            "ticket.py",
            "import hashlib\ngetattr(hashlib, choose())()\n",
            "import random\ntoken = getattr(random, choose())()\n",
            "partial",
        ),
        (
            "ticket.php",
            "<?php function choose_cipher() { return getenv('CIPHER'); }\nopenssl_encrypt('text', choose_cipher(), 'example');",
            "$token = call_user_func('mt_rand');",
            "partial",
        ),
        (
            "ticket.rb",
            "value = 0",
            "password = ::Kernel.send(choose); token = ::Random.send(choose)",
            "covered",
        ),
    ];
    for (path, before, extra, expected) in cases {
        let plain = scan(path, before.as_bytes(), Limits::default());
        let with = scan(
            path,
            format!("{before}\n{extra}\n").as_bytes(),
            Limits::default(),
        );
        assert_eq!(state(&plain), expected, "{path}: {plain}");
        assert_eq!(state(&with), state(&plain), "{path}: {with}");
        assert_eq!(unread(&with), unread(&plain), "{path}: {with}");
        assert_eq!(with["findings"], plain["findings"], "{path}: {with}");
    }
}

#[test]
fn repeated_secret_generator_calls_respect_the_file_budget() {
    let bytes = b"let resetToken;\n"
        .iter()
        .copied()
        .chain(b"resetToken = Math.random();\n".repeat(75_000))
        .collect::<Vec<_>>();
    let limits = Limits {
        work: 20_000,
        ..Limits::default()
    };
    let answer = scan("many-tickets.js", &bytes, limits);
    assert_eq!(state(&answer), "not-covered");
    assert!(unread(&answer).contains("too much work"), "{answer}");
}

#[test]
fn secret_generator_reaches_a_resolved_mac_key_argument() {
    let cases: [(&str, &[u8], &str); 4] = [
        ("ticket.py", b"import random\nimport hmac\nvalue = str(random.randint(1, 10)).encode()\nhmac.digest(value, b'data', 'sha256')\n", "MT19937"),
        ("ticket.js", br#"import {createHmac} from 'node:crypto'; createHmac('sha256', Math.random().toString());"#, "Math.random"),
        ("ticket.php", br#"<?php hash_hmac('sha256', 'data', (string) \rand(1, 10));"#, "MT19937"),
        ("ticket.rb", br#"require 'openssl'
OpenSSL::HMAC.hexdigest('SHA256', ::Kernel.rand(1..10).to_s, 'data')
"#, "MT19937"),
    ];
    for (path, bytes, name) in cases {
        let answer = scan(path, bytes, Limits::default());
        let findings = answer["findings"]["cryptography"].as_array().unwrap();
        assert!(
            findings.iter().any(|one| one["name"] == name),
            "{path}: {answer}"
        );
        assert_eq!(state(&answer), "covered", "{path}: {answer}");
    }
}

fn generator_examples(path: &str, setup: &str, cases: &[(&str, bool)]) {
    for &(code, expected) in cases {
        let source = format!("{setup}\n{code}\n");
        let answer = scan(path, source.as_bytes(), Limits::default());
        let found = answer["findings"]["cryptography"]
            .as_array()
            .unwrap()
            .iter()
            .any(|one| one["generator_for_secrets"] == false);
        assert_eq!(found, expected, "{path}: {code}: {answer}");
        assert_eq!(state(&answer), "covered", "{path}: {code}: {answer}");
    }
}

#[test]
fn python_follows_generator_values_through_formatting_and_join() {
    let setup = "import random as draws\nimport secrets\nfrom random import SystemRandom as Random\nletters = 'abcdef'\nn = 6\nengine = draws.Random()\nstrong = Random()";
    let expressions = [
        "draws.random()",
        "draws.randrange(100, 999)",
        "engine.getrandbits(32)",
        "draws.randbytes(12)",
        "''.join(engine.sample(letters, n))",
        "''.join(draws.choice(letters) for _ in range(n))",
        "''.join(draws.choices(letters, k=n))",
        "str(draws.randint(0, 9))",
        "f'{draws.randrange(100, 999)}'",
        "'P%s' % engine.choice(letters)",
        "'P{}'.format(engine.choice(letters))",
    ];
    for expression in expressions {
        let planted = format!("temporary_password = {expression}");
        let clean = format!("page_token = {expression}");
        generator_examples("ticket.py", setup, &[(&planted, true), (&clean, false)]);
    }
    generator_examples(
        "ticket.py",
        setup,
        &[
            ("api_key = strong.getrandbits(32)", false),
            ("new_password = draws.SystemRandom().choice(letters)", false),
            (
                "csrf_token = f'{draws.randrange(100, 999)}{secrets.token_hex(8)}'",
                false,
            ),
            (
                "otp_code = '{}{}'.format(draws.randrange(100, 999), strong.getrandbits(24))",
                false,
            ),
            (
                "token = parser.next_word()\nretry_delay = draws.random()",
                false,
            ),
        ],
    );
}

#[test]
fn python_generators_count_without_any_other_cryptography() {
    generator_examples(
        "ticket.py",
        "import random",
        &[
            ("def make():\n    password = random.randbytes(12)", true),
            (
                "def make_pin():\n    return random.randint(1000, 9999)",
                true,
            ),
            (
                "def make(letters):\n    token = ''.join(random.choice(letters) for _ in range(9))",
                true,
            ),
            ("def make():\n    password = make_it()", false),
        ],
    );
}

#[test]
fn python_draws_out_of_few_are_not_secrets() {
    generator_examples(
        "game.py",
        "import random\nWORDS = ['one', 'two']",
        &[
            ("def f(vocab):\n    token = random.choice(vocab)", false),
            ("def f():\n    token = random.choice(WORDS)", false),
            ("def f(words):\n    token = random.sample(words, 3)", false),
            (
                "def new_token(self):\n    return random.choice(self.tokens)",
                false,
            ),
            (
                "def draw(all):\n    return random.choice(all)\ntoken = draw(WORDS)",
                false,
            ),
            ("def f():\n    pin = random.randint(1, 40)", false),
            ("def f():\n    pin = random.randrange(40)", false),
            ("def f():\n    secret = random.randint(1, 100)", false),
            ("def f():\n    pin = random.randint(0, 999999)", true),
            ("def f():\n    pin = random.randrange(10**6)", true),
        ],
    );
}

#[test]
fn rounding_numbers_leaves_the_budget_to_the_rest() {
    let depth = 3000;
    let source = format!(
        "x = {}1{};\nrequire('crypto').createHash('sha256').update(x).digest();",
        "Math.floor(function () { return ".repeat(depth),
        "})".repeat(depth)
    );
    let answer = scan("page.js", source.as_bytes(), Limits::default());
    assert_eq!(state(&answer), "covered", "{answer}");
    assert_eq!(answer["findings"]["cryptography"][0]["name"], "SHA-256");
}

#[test]
fn javascript_follows_generator_values_through_text_and_numeric_operations() {
    let setup = "const letters = 'abcdef';";
    let expressions = [
        "Math.random().toString(36).slice(2)",
        "Math.random().toString(36).substring(2)",
        "Math.random().toString(36).substr(2)",
        "Math.random().toString(36).padStart(12, '0')",
        "Math.random().toString(36).padEnd(12, '0')",
        "Math.random().toString(36).toUpperCase()",
        "Math.random().toString(36).toLowerCase()",
        "Math.random().toString(36).replace(/^0\\./, '')",
        "String(Math.random())",
        "Number(Math.random())",
        "parseInt(Math.random().toString(36).slice(2), 36)",
        "`P${Math.random()}`",
        "'P' + Math.random()",
        "Math.floor(100000 + Math.random() * 900000)",
        "Math.trunc(100000 + Math.random() * 900000)",
        "letters[Math.floor(Math.random() * letters.length)]",
        "letters.charAt(Math.floor(Math.random() * letters.length))",
    ];
    for expression in expressions {
        let planted = format!("const verificationToken = {expression};");
        let clean = format!("const cacheToken = {expression};");
        generator_examples("ticket.ts", setup, &[(&planted, true), (&clean, false)]);
    }
    generator_examples("ticket.js", setup, &[
        ("let inviteToken = ''; for (let i = 0; i < 12; i++) { inviteToken += letters[Math.floor(Math.random() * letters.length)]; }", true),
        ("let cancelToken = ''; for (let i = 0; i < 12; i++) { cancelToken += letters.charAt(Math.floor(Math.random() * letters.length)); }", false),
        ("const csrftoken = `${Math.random()}${crypto.getRandomValues(new Uint32Array(1))[0]}`;", false),
        ("let apiToken = ''; apiToken += Math.random(); apiToken += crypto.randomUUID();", false),
        ("const nonce = Math.floor(1e6 * Math.random());", true),
        ("const round = Math.floor; const nonce = round(Math.random() * 1e6);", true),
        ("const maths = Math; const nonce = maths.floor(maths.random() * 1e6);", true),
        ("function generateSessionId() { return Math.random().toString().slice(2, 22); } const sessionId = Math.random();", false),
        ("const colour = Math.random().toString(16).slice(2); const requestId = String(Math.random()); const nextToken = parser.next();", false),
    ]);
}

#[test]
fn php_follows_generator_values_through_text_operations() {
    let setup = "<?php $letters = 'abcdef'; $n = 5;";
    let expressions = [
        "md5((string) mt_rand())",
        "sha1((string) mt_rand())",
        "hash('sha256', (string) rand())",
        "substr((string) rand(), 2)",
        "str_pad((string) mt_rand(), 12, '0')",
        "strval(mt_rand())",
        "dechex(mt_rand())",
        "base64_encode((string) mt_rand())",
        "uniqid((string) rand())",
        "'p' . mt_rand()",
    ];
    for expression in expressions {
        let planted = format!("$temporaryPassword = {expression};");
        let clean = format!("$requestId = {expression};");
        generator_examples("ticket.php", setup, &[(&planted, true), (&clean, false)]);
    }
    let answer = scan(
        "ticket.php",
        b"<?php $otp = md5((string) mt_rand());",
        Limits::default(),
    );
    assert!(
        answer["findings"]["cryptography"]
            .as_array()
            .unwrap()
            .iter()
            .any(|one| one["name"] == "MD5"),
        "{answer}"
    );
    generator_examples("ticket.php", setup, &[
        ("$inviteToken = ''; for ($i = 0; $i < 12; $i++) { $inviteToken .= $letters[mt_rand(0, $n)]; }", true),
        ("$nextToken = ''; for ($i = 0; $i < 12; $i++) { $nextToken .= $letters[mt_rand(0, $n)]; }", false),
        ("$api_key = base64_encode(mt_rand() . random_bytes(16));", false),
        ("$jwtSecret = ''; $jwtSecret .= rand(); $jwtSecret .= random_bytes(16);", false),
    ]);
}

#[test]
fn ruby_follows_generator_values_through_text_operations() {
    let setup = "require 'securerandom'\nletters = ['a', 'b', 'c']";
    for expression in [
        "rand(1000).to_s",
        "rand(1000).to_s(36)",
        "rand(1000).to_s(36).rjust(10, '0')",
        "\"P#{rand(1000)}\"",
    ] {
        let planted = format!("temp_password = {expression}");
        let clean = format!("cache_token = {expression}");
        generator_examples("ticket.rb", setup, &[(&planted, true), (&clean, false)]);
    }
    generator_examples(
        "ticket.rb",
        setup,
        &[
            ("api_token = letters.sample(random: SecureRandom)", false),
            (
                "new_password = letters.shuffle(random: SecureRandom).join",
                false,
            ),
            (
                "password_salt = \"#{rand(1000)}#{SecureRandom.hex(4)}\"",
                false,
            ),
            (
                "rows = letters.sample\ndeck = letters.shuffle\ntoken = parser.next_word",
                false,
            ),
        ],
    );
}

fn crx3(header: &[u8], files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut artifact = b"Cr24\x03\0\0\0".to_vec();
    artifact.extend((header.len() as u32).to_le_bytes());
    artifact.extend(header);
    artifact.extend(zip(files));
    artifact
}

#[test]
fn release_signing_short_options_do_not_repeat_arguments() {
    let script = format!(
        "gpg -ab --local-user REDACT_ME --digest-algo SHA256 {}",
        "x".repeat(4096)
    );
    let result = scan("package.sh", script.as_bytes(), Limits::default());
    assert!(unread(&result).contains("signing key"), "{result}");
    assert!(!result.to_string().contains("REDACT_ME"));
    let lookalike = format!("gpg -{}b archive", "a".repeat(4096));
    let result = scan("package.sh", lookalike.as_bytes(), Limits::default());
    assert!(!unread(&result).contains("signing key"));
}

#[test]
fn release_signing_metadata_is_bounded_and_does_not_claim_trust() {
    let unrelated = scan("theme.bundle", br#"{"theme":"light"}"#, Limits::default());
    assert!(!unrelated.to_string().contains("release signing metadata"));
    let digest = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    let mut bundle = json!({
        "mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json",
        "messageSignature":{"messageDigest":{"algorithm":"SHA2_256","digest":digest},"signature":"U0VDUkVU"},
        "verificationMaterial":{"tlogEntries":[{"logId":{"keyId":digest}}]}
    });
    let answer = scan(
        "app.sigstore.json",
        bundle.to_string().as_bytes(),
        Limits::default(),
    );
    assert!(
        finds(&answer, "SHA-256") && answer.to_string().contains("transparency log"),
        "{answer}"
    );
    assert!(!answer.to_string().contains("U0VDUkVU"));
    assert!(unread(&answer).contains("signature algorithm"), "{answer}");
    bundle["verificationMaterial"]["tlogEntries"] = json!(vec![json!({}); 1024]);
    let answer = scan("a.bundle", bundle.to_string().as_bytes(), Limits::default());
    assert!(unread(&answer).contains("too many"), "{answer}");
    let answer = scan("a.sig", b"U0VDUkVU", Limits::default());
    assert!(unread(&answer).contains("signature algorithm"), "{answer}");
    let manifest = json!({"layers":[{"mediaType":"application/vnd.dev.cosign.simplesigning.v1+json","digest":format!("sha256:{}","0".repeat(64)),"annotations":{"dev.cosignproject.cosign/signature":"U0VDUkVU"}}]});
    let answer = scan(
        &format!("blobs/sha256/{}", "a".repeat(64)),
        manifest.to_string().as_bytes(),
        Limits::default(),
    );
    assert!(
        finds(&answer, "SHA-256") && answer.to_string().contains("cosign"),
        "{answer}"
    );
    let broken =
        br#"{"mediaType":"application/vnd.dev.sigstore.bundle.v0.3+json","mediaType":"secret"}"#;
    assert_ne!(
        state(&scan("a.sigstore.json", broken, Limits::default())),
        "covered"
    );
}

#[test]
fn extension_payload_is_read_after_a_damaged_signature_header() {
    let script = br#"const c=globalThis.crypto.subtle;c["digest"]("SHA-256",new Uint8Array(1));"#;
    let bytes = crx3(&[0x12, 0x04, 0x0a], &[("background.min.js", script)]);
    let answer = scan("extension.crx", &bytes, Limits::default());
    assert_eq!(state(&answer), "partial");
    assert!(unread(&answer).contains("extension.crx!/(signature)"));
    assert!(unread(&answer).contains("CRX3"));
    let findings = answer["findings"]["cryptography"].as_array().unwrap();
    assert!(findings.iter().any(|finding| {
        finding["name"] == "SHA-256"
            && finding["occurrences"][0]["location"] == "extension.crx!/background.min.js"
    }));
}

#[test]
fn repeated_extension_header_fields_pay_for_work() {
    let planted = built("extension-v3.crx");
    let length = u32::from_le_bytes(planted[8..12].try_into().unwrap()) as usize;
    let mut header = planted[12..12 + length].to_vec();
    header.extend([0x28, 0].repeat(30_000));
    let bytes = crx3(&header, &[("manifest.json", b"{}")]);
    let limits = Limits {
        work: 10_000,
        ..Limits::default()
    };
    let answer = scan("extension.crx", &bytes, limits);
    assert_eq!(state(&answer), "partial");
    let unread = unread(&answer);
    assert!(unread.contains("extension.crx!/(signature)"));
    assert!(unread.contains(oyzu_cbom::SPENT));
}

#[test]
fn pem_at_extension_signature_paths_is_read_once() {
    let mut fixture = zip::ZipArchive::new(Cursor::new(built("extension.vsix"))).unwrap();
    let mut der = Vec::new();
    fixture
        .by_name(".signature.p7s")
        .unwrap()
        .read_to_end(&mut der)
        .unwrap();
    let pem = format!("-----BEGIN CMS-----\n{}\n-----END CMS-----\n", base64(&der));
    for (package, entry) in [
        ("extension.xpi", "META-INF/mozilla.rsa"),
        ("extension.vsix", ".signature.p7s"),
    ] {
        let artifact = zip(&[(entry, pem.as_bytes())]);
        let answer = scan(package, &artifact, Limits::default());
        let findings = answer["findings"]["cryptography"].as_array().unwrap();
        assert_eq!(findings.len(), 5, "{package}: {answer}");
        for name in [
            "CN=Extension fixture",
            "RSA-2048",
            "RSASSA-PKCS1",
            "SHA-256",
        ] {
            let finding = findings.iter().find(|found| found["name"] == name).unwrap();
            let places = finding["occurrences"].as_array().unwrap();
            assert_eq!(places.len(), 1, "{package}: {finding}");
            assert_eq!(places[0]["location"], format!("{package}!/{entry}"));
        }
        let certificate = findings
            .iter()
            .find(|one| one["kind"] == "certificate")
            .unwrap();
        let public = findings
            .iter()
            .find(|one| one["name"] == "RSA-2048 public key")
            .unwrap();
        assert!(public["public_fingerprint"].is_string());
        assert_eq!(
            certificate["public_fingerprint"],
            public["public_fingerprint"]
        );
        assert_eq!(state(&answer), "covered", "{package}: {answer}");
    }
}

#[test]
fn a_program_at_an_extension_signature_path_is_read() {
    let module = built("wasm-named.wasm");
    for (package, entry) in [
        ("extension.xpi", "META-INF/cose.sig"),
        ("extension.vsix", ".signature.p7s"),
    ] {
        let answer = scan(package, &zip(&[(entry, &module)]), Limits::default());
        assert!(
            wasm_names(&answer).contains(&"SHA-256"),
            "{package}: {answer}"
        );
    }
}

#[test]
fn an_unknown_file_at_an_extension_signature_path_is_reported() {
    let bytes = zip(&[(".signature.p7s", b"\0\x01\x02\x03\x04\xff")]);
    let answer = scan("extension.vsix", &bytes, Limits::default());
    assert_eq!(state(&answer), "not-covered");
    assert!(unread(&answer).contains("extension.vsix!/.signature.p7s"));
    assert!(unread(&answer).contains("its format is not known"));
}

#[test]
fn nested_signature_metadata_is_bounded() {
    use made::signed_data::{attribute, signed};
    let id = b"\x2b\x06\x01\x04\x01\x82\x37\x02\x04\x01";
    let mixed = signed(
        &[
            attribute(&[42, 3], &[5, 0]),
            attribute(b"\x2a\x86\x48\x86\xf7\x0d\x01\x09\x06", &[4, 0]),
            attribute(id, &signed(&[], false)),
        ]
        .concat(),
        false,
    );
    let input = zip(&[(".signature.p7s", &mixed)]);
    let report = scan("mixed.vsix", &input, Limits::default());
    assert!(
        unread(&report).contains("unsigned attributes")
            && unread(&report).contains("nested signature"),
        "{report}"
    );
    assert!(
        report["findings"]
            .to_string()
            .contains("PKCS #7 nested signer"),
        "{report}"
    );
    let mut nested = signed(&[], false);
    for _ in 0..8 {
        nested = signed(&attribute(id, &nested), false);
    }
    let wide = signed(&attribute(id, &signed(&[], false)).repeat(40), false);
    for bytes in [nested, wide] {
        let input = zip(&[(".signature.p7s", &bytes)]);
        let result = scan("large.vsix", &input, Limits::default());
        assert!(
            unread(&result).contains("signature metadata limit"),
            "{result}"
        );
        assert!(finds(&result, "SHA-256"), "{result}");
    }
}

#[test]
fn unread_extension_signatures_are_named() {
    let xpi = zip(&[
        ("META-INF/cose.sig", b"\xd8\x62\x84"),
        ("manifest.json", b"{}"),
    ]);
    let answer = scan("extension.xpi", &xpi, Limits::default());
    assert!(unread(&answer).contains("extension.xpi!/META-INF/cose.sig"));
    assert!(unread(&answer).contains("COSE"));

    let vsix = zip(&[
        (
            ".signature.p7s",
            b"\x30\x0b\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02",
        ),
        ("extension/index.js", b"0;"),
    ]);
    let answer = scan("extension.vsix", &vsix, Limits::default());
    assert!(unread(&answer).contains("extension.vsix!/.signature.p7s"));
    assert!(unread(&answer).contains("PKCS #7"));
}

#[test]
fn a_damaged_extension_signature_keeps_the_findings_read_so_far() {
    let mut cose = b"\xd8\x62\x84\x40\xa0\xf6\x82\x83\x43\xa1\x01\x26\xa0\x58\x40".to_vec();
    cose.extend([0; 64]);
    cose.push(0x80);
    let answer = scan(
        "extension.xpi",
        &zip(&[("META-INF/cose.sig", &cose)]),
        Limits::default(),
    );
    assert_eq!(state(&answer), "partial");
    assert!(unread(&answer).contains("COSE"));
    assert!(wasm_names(&answer).contains(&"ECDSA-P-256"));
}

#[test]
fn dns_reports_open_zone_forms_and_keeps_what_it_reads() {
    let data = b"$ORIGIN example.\n\
        @ IN DNSKEY 256 3 250 AQID\n\
        @ IN DNSKEY 256 3 8 ( AQAB )\n\
        $INCLUDE other.zone\n\
        $GENERATE 1-4294967295 host$ IN A 192.0.2.1\n\
        @ IN TYPE48 \\# 4 0100030F\n\
        _443._tcp IN TLSA 3 1 0 0102\n";
    let answer = scan("anything", data, Limits::default());
    assert_eq!(state(&answer), "partial", "{answer}");
    for reason in ["250", "RSA key size", "included", "generated", "generic"] {
        assert!(unread(&answer).contains(reason), "{answer}");
    }
    assert!(answer["findings"].to_string().contains("TLS"), "{answer}");
}

#[test]
fn dns_requires_records_and_does_not_read_text_or_comments_as_keys() {
    for text in [
        &b"These are notes\nexample. IN DS 1 8 99 0102\n"[..],
        b"DS 1 8 99 0102\nA picture of a KEY\n",
        b"example. IN TXT \"example. IN DS 1 8 99 0102\"\n; example. IN DS 1 8 99 0102\n",
        b"example. IN DS 1 8 99 0102\nexample. IN A this-is-not-an-address\n",
    ] {
        let answer = scan("document.txt", text, Limits::default());
        assert!(
            answer["findings"]["cryptography"]
                .as_array()
                .is_none_or(Vec::is_empty),
            "{answer}"
        );
    }
}

#[test]
fn bind_reads_algorithms_in_key_blocks_and_never_copies_values() {
    let text = b"// key fake { algorithm hmac-sha512; };\n\
        view \"external\" { key \"example\" {\n\
        secret \"private; key fake { algorithm hmac-sha384; };\";\n\
        algorithm \"hmac-sha256-128\"; }; };\n\
        key \"other\" { secret \"kept-private\"; algorithm unrecognized-secret; };\n";
    let answer = scan("named.conf", text, Limits::default());
    assert_eq!(state(&answer), "partial", "{answer}");
    let written = answer.to_string();
    assert!(written.contains("HMAC-SHA-256"), "{answer}");
    for word in [
        "kept-private",
        "unrecognized-secret",
        "SHA-384",
        "SHA-512",
        "private;",
    ] {
        assert!(!written.contains(word), "{answer}");
    }
}

#[test]
fn dns_bounds_continuations_and_repeated_records() {
    let mut text = String::from("$ORIGIN example.\n@ IN DNSKEY 256 3 15 (\n");
    text.push_str(&"AAAA \n".repeat(100_000));
    text.push_str(")\n");
    text.push_str(&"@ IN NSEC3PARAM 1 0 0 -\n".repeat(40_000));
    let start = Instant::now();
    let answer = scan("anything", text.as_bytes(), Limits::default());
    assert!(start.elapsed() < limit::seconds(15));
    assert_eq!(state(&answer), "partial", "{answer}");
    assert!(unread(&answer).contains("too large"), "{answer}");
}

#[test]
fn dns_reads_dkim_key_records() {
    let text = br#"$ORIGIN example.
selector._domainkey 3600 IN TXT (
    "v=DKIM1; k=ed25519; h=sha256; "
    "p=AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=" )
retired._domainkey 3600 IN TXT "v=DKIM1; p="
"#;
    let answer = scan("example.zone", text, Limits::default());
    assert_eq!(state(&answer), "covered", "{answer}");
    let findings = answer["findings"].to_string();
    assert!(
        findings.contains("Ed25519") && findings.contains("SHA-256"),
        "{answer}"
    );
    assert!(!findings.contains("RSA"), "{answer}");
}

#[test]
fn bind_lists_a_private_key_by_algorithm() {
    let text = b"Private-key-format: v1.3\nAlgorithm: 8 (RSASHA256)\n\
        Modulus: gYGBgYGBgYGBgYGBgYGBgQ==\nPublicExponent: AQAB\nPrivateExponent: VE9Z\n\
        Prime1: AQID\nPrime2: AQID\nExponent1: AQID\nExponent2: AQID\nCoefficient: AQID\n";
    let answer = scan("Kexample.+008+00000.private", text, Limits::default());
    let findings = answer["findings"].to_string();
    assert!(
        findings.contains("RSASSA-PKCS1-128") && findings.contains("private-key"),
        "{answer}"
    );
    let written = answer.to_string();
    assert!(
        !written.contains("gYGBgYGB") && !written.contains("VE9Z"),
        "{answer}"
    );
}

#[test]
fn dns_reads_algorithm_and_digest_mnemonics() {
    let ed25519 = format!("{}AAA=", "AQID".repeat(10));
    let ed448 = "AQID".repeat(19);
    let sha256 = "01".repeat(32);
    let sha384 = "02".repeat(48);
    let dsa = format!("AAID{}", "AQID".repeat(70));
    let p256_signature = format!("{}AA==", "AQID".repeat(21));
    let rsa_signature = format!("{}AAA=", "AQID".repeat(42));
    let text = format!(
        "$ORIGIN example.\n\
        @ IN DNSKEY 257 3 eD25519 {ed25519}\n\
        @ IN CDNSKEY 257 3 Ed448 {ed448}\n\
        child IN DS 12345 rSaShA1 ShA-256 {sha256}\n\
        child IN CDS 12345 RSASHA256 sha384 {sha384}\n\
        @ IN RRSIG SOA ECDSAP256SHA256 1 300 20300101000000 20200101000000 12345 example. {p256_signature}\n\
        @ IN SIG SOA RSAMD5 1 300 20300101000000 20200101000000 12345 example. {rsa_signature}\n\
        @ IN KEY 0 2 DsA {dsa}\n"
    );
    let answer = scan("example.zone", text.as_bytes(), Limits::default());
    assert_eq!(state(&answer), "covered", "{answer}");
    let findings = answer["findings"].to_string();
    for name in [
        "Ed25519",
        "Ed448",
        "SHA-1",
        "SHA-256",
        "SHA-384",
        "ECDSA-P-256",
        "MD5",
        "DSA",
    ] {
        assert!(findings.contains(name), "{name}: {answer}");
    }
}

#[test]
fn dns_reads_the_algorithm_names_that_bind_writes() {
    for (label, wanted) in [
        ("NSEC3DSA", "DSA"),
        ("NSEC3RSASHA1", "SHA-1"),
        ("ECCGOST", "GOST"),
        ("ECDSA256", "ECDSA-P-256"),
        ("ECDSA384", "ECDSA-P-384"),
    ] {
        let digest = "01".repeat(32);
        let text = format!("$ORIGIN example.\n@ IN DS 1 {label} 2 {digest}\n");
        let answer = scan("example.zone", text.as_bytes(), Limits::default());
        assert_eq!(state(&answer), "covered", "{answer}");
        assert!(answer["findings"].to_string().contains(wanted), "{answer}");
    }
}

#[test]
fn dns_tells_of_service_parameters_it_does_not_understand() {
    for parameter in [
        r#""ech=AAAA""#,
        r#""ech"=AAAA"#,
        r"\101ch=AAAA",
        "key05=AAAA",
    ] {
        let text = format!("$ORIGIN example.\n@ 300 IN HTTPS 1 . alpn=h2 {parameter}\n");
        let answer = scan("example.zone", text.as_bytes(), Limits::default());
        assert_eq!(state(&answer), "partial", "{answer}");
    }
}

#[test]
fn a_private_key_leaves_other_rows_to_other_readers() {
    let text = "Private-key-format: v1.3\nAlgorithm: 13\nPrivateKey: AAAA\n";
    let answer = scan(
        "Kexample.private",
        format!("{text}; hashed with md5\n").as_bytes(),
        Limits::default(),
    );
    assert_ne!(state(&answer), "covered", "{answer}");
    let answer = scan(
        "settings.yaml",
        format!("{text}key: des-ede3-cbc\nssl_ciphers: RC4-MD5\n").as_bytes(),
        Limits::default(),
    );
    assert!(
        answer["findings"].to_string().contains("RC4")
            && answer["detectors"]
                .to_string()
                .contains("settings.yaml:4 (key)"),
        "{answer}"
    );
}

#[test]
fn bind_reads_tsig_key_algorithms_by_number() {
    for (number, algorithm) in [
        (161, "HMAC-SHA-1"),
        (157, "HMAC-MD5"),
        (162, "HMAC-SHA-224"),
        (163, "HMAC-SHA-256"),
        (164, "HMAC-SHA-384"),
        (165, "HMAC-SHA-512"),
    ] {
        let text =
            format!("Private-key-format: v1.3\nAlgorithm: {number}\nKey: dGVzdA==\nBits: AAA=\n");
        let answer = scan("Kexample.private", text.as_bytes(), Limits::default());
        assert_eq!(state(&answer), "covered", "{answer}");
        assert!(
            answer["findings"].to_string().contains(algorithm),
            "{answer}"
        );
        assert!(
            answer["findings"].to_string().contains("secret-key"),
            "{answer}"
        );
        assert!(!answer.to_string().contains("dGVzdA=="), "{answer}");

        let text = format!("example. IN KEY 512 3 {number} dGVzdA==\n");
        let answer = scan("Kexample.key", text.as_bytes(), Limits::default());
        assert_eq!(
            state(&answer),
            "covered",
            "KEY algorithm {number}: {answer}"
        );
        assert!(
            answer["findings"].to_string().contains(algorithm),
            "{answer}"
        );
        assert!(!answer.to_string().contains("dGVzdA=="), "{answer}");
    }
}

#[test]
fn bind_reads_dnssec_trust_anchors() {
    let digest = "01".repeat(24);
    let ed25519 = format!("{}AAA=", "AQID".repeat(10));
    let ed448 = "BAUG".repeat(19);
    let text = format!(
        r#"
        trust-anchors {{ "example." static-ds 12345 13 4 "{digest} {digest}"; }};
        view "external" {{
            managed-keys {{ "example." initial-key 257 3 15 "{ed25519}"; }};
            trusted-keys {{ "example." 257 3 16 "{ed448}"; }};
        }};
"#
    );
    let answer = scan("named.conf", text.as_bytes(), Limits::default());
    assert_eq!(state(&answer), "covered", "{answer}");
    let findings = answer["findings"].to_string();
    for name in ["ECDSA-P-256", "SHA-256", "SHA-384", "Ed25519", "Ed448"] {
        assert!(findings.contains(name), "{name}: {answer}");
    }
}

#[test]
fn dns_leaves_lists_of_libraries_and_other_settings_alone() {
    // A list of libraries in a Debian package.
    let list = b"libexample 5 libexample5 (>= 1.0)\nlibother 1 libother1t64 (>= 2.3)\n";
    let answer = scan("shlibs", list, Limits::default());
    assert_eq!(state(&answer), "covered", "{answer}");

    for text in [
        &b"file1 in the example folder\n"[..],
        b"Look in key files\nand in the notes\n",
    ] {
        let answer = scan("notes.txt", text, Limits::default());
        assert_eq!(state(&answer), "covered", "{answer}");
    }

    let text = b"@ IN SOA ns1.example. root.example. 1 2 3 4 5\nssl_ciphers ECDHE-RSA-AES128-GCM-SHA256;\nssl_protocols TLSv1.2;\n";
    let answer = scan("example.conf", text, Limits::default());
    assert_eq!(state(&answer), "partial", "{answer}");
    assert!(answer["findings"].to_string().contains("TLS"), "{answer}");
}

#[test]
fn dns_tells_of_records_beside_other_lines() {
    for text in [
        &b"example. IN DS 1 8 2 0102\nand a note\n"[..],
        b"example. NEWTYPE some data\nexample. IN DS 1 8 2 0102\n",
    ] {
        let answer = scan("example.zone", text, Limits::default());
        assert_eq!(state(&answer), "partial", "{answer}");
    }
}

#[test]
fn bind_tells_of_repeated_fields_in_a_private_key() {
    let text = b" Private-key-format: v1.3\nAlgorithm: 15 (ED25519)\nAlgorithm: 13\n";
    let answer = scan("Kexample.+015+00000.private", text, Limits::default());
    assert_eq!(state(&answer), "partial", "{answer}");
    assert!(unread(&answer).contains("repeated"), "{answer}");
    let findings = answer["findings"].to_string();
    assert!(
        findings.contains("Ed25519") && !findings.contains("ECDSA"),
        "{answer}"
    );
}

#[test]
fn dns_reads_files_with_letters_of_older_encodings() {
    let zone =
        b"; M\xfcller\n@ IN SOA ns1.example. root.example. 1 2 3 4 5\n@ IN NSEC3PARAM 1 0 0 -\n";
    let answer = scan("anything", zone, Limits::default());
    assert_eq!(state(&answer), "covered", "{answer}");
    assert!(answer["findings"].to_string().contains("SHA-1"), "{answer}");

    let answer = scan(
        "anything",
        &[&zone[..], b"\xff IN NSEC3PARAM 1 0 0 -\n"].concat(),
        Limits::default(),
    );
    assert_eq!(state(&answer), "covered", "{answer}");

    let answer = scan(
        "anything",
        &[&zone[..], b"\xff IN \xff 1 0 0 -\n"].concat(),
        Limits::default(),
    );
    assert_eq!(state(&answer), "partial", "{answer}");

    let keys = b"// M\xfcller\nkey \"a\" { algorithm hmac-sha256; secret \"AAAA\"; };\n";
    let answer = scan("named.conf", keys, Limits::default());
    assert!(
        answer["findings"].to_string().contains("HMAC-SHA-256"),
        "{answer}"
    );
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
    survives_in(name, &built(name), rounds);
}

fn survives_in(name: &str, whole: &[u8], rounds: usize) {
    let mut numbers = Numbers(0x9e37_79b9_7f4a_7c15);
    for round in 0..rounds {
        let mut bytes = whole.to_vec();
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
        assert!(took < limit::seconds(20), "{name} {round}: {took:?}");
    }
}

#[test]
fn damaged_programs() {
    survives("go-linux-arm64.zst", 40);
    survives("go-windows-amd64.exe.zst", 40);
}

#[test]
fn an_aot_image_never_attributes_a_heap_name_to_a_call() {
    let image = include_bytes!("corpus/built/aot-layout-graal-linux");
    let answer = scan("app", image, Limits::default());
    assert_eq!(state(&answer), "partial", "{answer}");
    assert!(unread(&answer).contains("application calls"), "{answer}");
    let findings = answer["findings"]["cryptography"].as_array().unwrap();
    assert_eq!(findings.len(), 1, "{answer}");
    assert_eq!(findings[0]["name"], "SHA-256");
    let places = findings[0]["occurrences"].as_array().unwrap();
    assert!(!places.is_empty(), "{answer}");
    assert!(places
        .iter()
        .all(|place| place["evidence"] == "library-name"));
}

#[test]
fn repeated_aot_heap_names_have_bounded_work_and_output() {
    let image = include_bytes!("corpus/built/aot-layout-graal-linux");
    let data = image[120..].repeat(50_000);
    let image = made::elf(&[0x400000], &data);
    let start = Instant::now();
    let answer = scan("app", &image, Limits::default());
    assert!(start.elapsed() < limit::seconds(20));
    assert_eq!(state(&answer), "partial", "{answer}");
    let findings = answer["findings"]["cryptography"].as_array().unwrap();
    assert_eq!(findings.len(), 1, "{answer}");
    assert_eq!(findings[0]["occurrences"].as_array().unwrap().len(), 1);
}

#[test]
fn unreadable_aot_sbom_keeps_the_other_evidence() {
    let mut image = include_bytes!("corpus/built/aot-layout-graal-windows.exe").to_vec();
    let sbom = image
        .windows(2)
        .position(|bytes| bytes == [0x1f, 0x8b])
        .unwrap();
    image[sbom] = 0;
    let answer = scan("app.exe", &image, Limits::default());
    assert_eq!(state(&answer), "partial", "{answer}");
    assert!(
        unread(&answer).contains("GraalVM SBOM that could not be read"),
        "{answer}"
    );
    let findings = answer["findings"]["cryptography"].as_array().unwrap();
    assert_eq!(findings[0]["name"], "SHA-256", "{answer}");
}

#[test]
fn damaged_programs_that_can_be_placed_anywhere() {
    survives("go-darwin-arm64.zst", 40);
    survives("go-pie.zst", 40);
}

#[test]
fn damaged_rust_programs() {
    survives("rust-linux-amd64.zst", 60);
    survives("rust-darwin-arm64.zst", 60);
    survives("rust-windows-amd64.exe.zst", 60);
}

#[test]
fn beam_source_literals_attributes_and_imports() {
    let a=scan("calls.exs",br#"
defmodule Sample do
 alias Bcrypt, as: Password
 import :crypto, only: [hash: 2]
 @kind :sha384
 def choices(data, key) do
   @kind |> hash(data)
   Password.hash_pwd_salt(data)
   :crypto.mac(:hmac, :sha256, key, data)
   :crypto.crypto_one_time(:aes_128_cbc, key, key, data, true)
   :crypto.pbkdf2_hmac(:sha512, key, data, 1000, 32)
   :ssl.connect(data, verify: :verify_none, versions: [:"tlsv1.3"], ciphers: ["TLS_AES_128_GCM_SHA256"])
 end
end
"#,Limits::default());
    for name in [
        "SHA-384",
        "bcrypt",
        "HMAC-SHA-256",
        "AES-CBC-128",
        "PBKDF2",
        "HMAC-SHA-512",
        "TLS",
        "AES-GCM-128",
    ] {
        assert!(finds(&a, name), "{a}");
    }
    assert_eq!(state(&a), "covered", "{a}");
    let tls = a["findings"]["cryptography"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["name"] == "TLS")
        .unwrap();
    assert_eq!(tls["versions"], json!(["1.3"]));
    assert_eq!(tls["certificate_check"], "off");
    let a = scan(
        "calls.erl",
        br#"-module(calls).
-define(HASH, sha256).
-import(crypto, [hash/2]).
f(Data) -> hash(?HASH,Data).
"#,
        Limits::default(),
    );
    assert!(finds(&a, "SHA-256"), "{a}");
}

#[test]
fn beam_source_uses_only_known_calls() {
    let a = scan(
        "a.ex",
        br#"
 alias Plug.Crypto.KeyGenerator
 KeyGenerator.generate(secret,salt)
 Argon2.hash_pwd_salt(pass)
 Mint.HTTP.connect(:https,host,443)
 Finch.build(:get,"https://example.invalid/PRIVATE_MARKER")
 Req.get!("https://example.invalid")
 :hackney.request(:get, "https://example.invalid", [], "", [])
 Joken.Signer.create("HS256",secret)
 "#,
        Limits::default(),
    );
    for name in ["TLS", "PBKDF2", "Argon2", "HMAC-SHA-256"] {
        assert!(finds(&a, name), "{a}");
    }
    assert!(!a.to_string().contains("PRIVATE_MARKER"));
    let a = scan(
        "a.ex",
        br#"use SomeFramework
 # :crypto.hash(:md5, data)
 msg = ":crypto.hash(:md5, data)"
 Other.hash(:md5, data)
 "#,
        Limits::default(),
    );
    assert_eq!(state(&a), "covered", "{a}");
    assert!(!finds(&a, "MD5"));
    let a = scan(
        "a.ex",
        br#"use CustomCrypto, digest: :sha256"#,
        Limits::default(),
    );
    assert_ne!(state(&a), "covered", "{a}");
    let a = scan("a.ex", b":crypto.hash(chosen(),data)", Limits::default());
    assert_ne!(state(&a), "covered");
    let a = scan(
        "calls.ex",
        br#"defmodule One do
 alias Bcrypt, as: Old
 h = &:crypto.hash/2
 h = other
 h.(:md5, data)
end
Old.hash_pwd_salt(data)
"#,
        Limits::default(),
    );
    assert!(!finds(&a, "MD5") && !finds(&a, "bcrypt"), "{a}");
    let many = format!(":crypto.hash({}:md5, data)", "arg: ".repeat(25_000));
    let a = scan("wide.ex", many.as_bytes(), Limits::default());
    assert_ne!(state(&a), "covered");
    let deep = format!(":crypto.hash({}:md5, data)", "[".repeat(100_000));
    let a = scan("deep.ex", deep.as_bytes(), Limits::default());
    assert_ne!(state(&a), "covered");
}

#[test]
fn beam_source_joins_the_compiled_module() {
    let mut source = scan(
        "cbom_planted.erl",
        include_bytes!("corpus/src/beam/cbom_planted.erl"),
        Limits::default(),
    );
    let mut compiled = scan(
        "cbom_planted.beam",
        &built("cbom_planted.beam"),
        Limits::default(),
    );
    oyzu_cbom::join::join(
        &mut source,
        &mut [("cbom_planted.beam".to_owned(), &mut compiled)],
    );
    for name in ["AES-GCM-128", "SHA-256", "TLS"] {
        for a in [&source, &compiled] {
            let f = a["findings"]["cryptography"]
                .as_array()
                .unwrap()
                .iter()
                .find(|f| f["name"] == name)
                .unwrap();
            let count = f["occurrences"].as_array().unwrap().len();
            assert!(count > 0);
            assert_eq!(f["ships"], json!({"yes":count}), "{a}");
        }
    }
}

#[test]
fn beam_code_version_and_opcode_are_not_guessed() {
    let bytes = built("cbom_planted.beam");
    let header = bytes.windows(4).position(|word| word == b"Code").unwrap() + 8;
    for (at, reason) in [(header + 7, "instruction set"), (header + 20, "opcode")] {
        let mut bad = bytes.clone();
        bad[at] = 255;
        let answer = scan("module.beam", &bad, Limits::default());
        assert_ne!(state(&answer), "covered");
        assert!(unread(&answer).contains(reason), "{answer}");
    }
    let mut bad = bytes;
    bad[header + 21] |= 5;
    let answer = scan("module.beam", &bad, Limits::default());
    assert!(unread(&answer).contains("incomplete or malformed BEAM code"));
}

#[test]
fn beam_counts_cannot_request_unbounded_memory() {
    let mut bytes = built("cbom_clean.beam");
    let count = bytes.windows(4).position(|word| word == b"AtU8").unwrap() + 8;
    bytes[count..count + 4].copy_from_slice(&0x7fff_ffff_u32.to_be_bytes());
    let start = Instant::now();
    let answer = scan("module.beam", &bytes, Limits::default());
    assert_ne!(state(&answer), "covered");
    assert!(unread(&answer).contains("atom table"), "{answer}");
    assert!(start.elapsed() < limit::seconds(2));
}

#[test]
fn beam_compiler_labels_are_read_as_unsigned() {
    let bytes = built("cbom_planted.beam");
    let answer = scan("module.beam", &bytes, Limits::default());
    assert_eq!(state(&answer), "covered", "{answer}");
    let findings = answer["findings"]["cryptography"].as_array().unwrap();
    assert!(findings.iter().any(|found| found["name"] == "SHA-256"));
}

#[test]
fn beam_literal_options_are_attached_to_the_tls_call() {
    let bytes = built("cbom_planted.beam");
    let answer = scan("module.beam", &bytes, Limits::default());
    let tls = answer["findings"]["cryptography"]
        .as_array()
        .unwrap()
        .iter()
        .find(|finding| finding["name"] == "TLS")
        .unwrap();
    assert_eq!(tls["versions"], json!(["1.3"]));
    assert_eq!(tls["suites"], json!(["TLS_AES_128_GCM_SHA256"]));
    assert_eq!(tls["certificate_check"], "off");
    assert_eq!(tls["occurrences"][0]["symbol"], "ssl:connect/2");
}

#[test]
fn beam_compiled_capture_names_the_algorithm() {
    let answer = scan("cur.beam", &built("cur.beam"), Limits::default());
    let findings = answer["findings"]["cryptography"].as_array().unwrap();
    let md5 = findings
        .iter()
        .find(|found| found["name"] == "MD5")
        .unwrap();
    assert!(md5["occurrences"]
        .as_array()
        .unwrap()
        .iter()
        .any(|place| place["symbol"] == "crypto:md5/1" && place["evidence"] == "own-call"));
    assert!(!unread(&answer).contains("target is chosen when it runs"));
}

/// Modules that `erlc` of OTP 25 made of the file beside each.
fn beam(name: &str) -> Value {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(format!("tests/beam/{name}.beam"));
    scan("m.beam", &fs::read(path).unwrap(), Limits::default())
}

#[test]
fn beam_calls_that_are_handed_on_are_not_overlooked() {
    for name in [
        "phi", "phi2", "phi3", "mapup", "mapup2", "mapup3", "funarg", "funarg2", "dynarg", "timer",
        "tc", "rpc", "proc", "erpc", "later",
    ] {
        let answer = beam(name);
        assert!(
            unread(&answer).contains("external BEAM fun"),
            "{name}: {answer}"
        );
    }
    for name in ["clean", "cleanM", "rand", "httpc5"] {
        let answer = beam(name);
        assert_eq!(state(&answer), "covered", "{name}: {answer}");
        assert_eq!(names(&answer), [""; 0], "{name}: {answer}");
    }
}

#[test]
fn beam_calls_are_named() {
    for (name, expected) in [
        ("md5bif", "MD5"),
        ("md5cap", "MD5"),
        ("closure", "MD5"),
        ("try2", "MD5"),
        ("trim", "MD5"),
        ("des", "3DES-CBC"),
        ("mlkem", "ML-KEM-768"),
        ("ssl9", "TLS"),
        ("sshc", "SSH"),
    ] {
        let answer = beam(name);
        assert_eq!(names(&answer), [expected], "{name}: {answer}");
        assert_eq!(state(&answer), "covered", "{name}: {answer}");
    }
    assert_eq!(
        beam("ssl9")["findings"]["cryptography"][0]["certificate_check"],
        "off"
    );
}

#[test]
fn a_key_among_the_constants_of_a_beam_module_is_found() {
    let mut keys = Vec::new();
    flate2::read::GzDecoder::new(&*built("keys.tar.gz"))
        .read_to_end(&mut keys)
        .unwrap();
    let text = String::from_utf8_lossy(&keys);
    let line = |word: &str| format!("-----{word} PRIVATE KEY-----\n");
    let (start, end) = (text.find(&line("BEGIN")).unwrap(), line("END"));
    let key = &text[start..start + text[start..].find(&end).unwrap() + end.len()];

    // One text is all that the packed table of this module holds.
    let long = |length: usize| u32::try_from(length).unwrap().to_be_bytes();
    let term = [&[131, 109][..], &long(key.len()), key.as_bytes()].concat();
    let table = [&long(1)[..], &long(term.len()), &term].concat();
    let mut packed = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    packed.write_all(&table).unwrap();
    let packed = [&long(table.len())[..], &packed.finish().unwrap()].concat();

    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/beam/text.beam");
    let module = fs::read(path).unwrap();
    let at = module.windows(4).position(|word| word == b"LitT").unwrap() + 4;
    let old = u32::from_be_bytes(module[at..at + 4].try_into().unwrap()) as usize;
    let mut made = [&module[..at], &long(packed.len()), &packed].concat();
    made.resize(made.len().next_multiple_of(4), 0);
    made.extend_from_slice(&module[at + 4 + old.next_multiple_of(4)..]);
    let size = long(made.len() - 8);
    made[4..8].copy_from_slice(&size);

    let answer = scan("m.beam", &made, Limits::default());
    assert_eq!(state(&answer), "covered", "{answer}");
    assert!(
        answer["findings"].to_string().contains("private-key"),
        "{answer}"
    );
}

#[test]
fn settings_in_an_erlang_application_are_not_overlooked() {
    let app = |env: &str| {
        format!("{{application, x, [{{applications, [ssl]}}, {{env ,\n [{env}]}}]}}.\n")
    };
    let answer = scan("x.app", app("").as_bytes(), Limits::default());
    assert_eq!(state(&answer), "covered", "{answer}");
    is_reported(
        "x.app",
        app("{ssl_options, [{verify, verify_none}]}").as_bytes(),
        "names cryptography",
    );
    for env in ["'env'", "% settings\n env"] {
        let app = format!(
            "{{application, x, [{{applications, [ssl]}}, {{{env}, [{{verify, verify_none}}]}}]}}.\n"
        );
        is_reported("x.app", app.as_bytes(), "names cryptography");
    }
}

#[test]
fn erlang_release_files_are_recognized_by_their_contents() {
    for (path, data) in [
        ("example.app", &b"% example\n{application, demo, []}.\n"[..]),
        (
            "example.rel",
            &b"{release, {\"demo\", \"1\"}, {erts, \"13\"}, []}.\n"[..],
        ),
        ("notes.app", &b"Just some notes.\n"[..]),
        ("notes.boot", &b"Just some notes.\n"[..]),
    ] {
        let answer = scan(path, data, Limits::default());
        assert!(!unread(&answer).contains("Erlang release"), "{answer}");
    }
    let boot = b"\x83h\x03d\x00\x06script";
    let answer = scan("example.boot", boot, Limits::default());
    assert!(unread(&answer).contains("Erlang release"), "{answer}");
}

#[test]
fn damaged_assemblies() {
    survives("Planted.dll", 3000);
    survives("own.dll", 3000);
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
fn image_layers_share_the_artifacts_file_limit() {
    let entries: Vec<_> = (0..30).map(|index| format!("file-{index}.txt")).collect();
    let entries: Vec<_> = entries
        .iter()
        .map(|name| (name.as_str(), b'0', b"plain text\n".as_slice()))
        .collect();
    let layer = tar(&entries);
    let names: Vec<_> = (0..16).map(|index| format!("{index}/layer.tar")).collect();
    let names: Vec<_> = names.iter().map(String::as_str).collect();
    let layers: Vec<_> = names.iter().map(|name| (*name, layer.as_slice())).collect();
    let bytes = image(&layers, &names);
    let limits = Limits {
        files: 40,
        ..Limits::default()
    };
    let old = scan("image.tar", &bytes, limits);
    assert!(unread(&old).contains("past the limit"));
    let mut detector = Cryptography::new([]);
    assert_eq!(
        walk::bytes_layers(&bytes, "image.tar", &mut detector, limits),
        old
    );
}

#[test]
fn library_calls_in_image_layers_give_the_same_answer() {
    let (calls, more) = (built("known.jar"), built("java-library-calls.jar"));
    let one = tar(&[("app/a.jar", b'0', &calls), ("app/b.jar", b'0', &more)]);
    let other = tar(&[("app/a.jar", b'0', &calls), ("lib/c.jar", b'0', &more)]);
    let blob = |layer: &[u8]| {
        let digest = Sha256::digest(layer);
        let digest: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
        format!("blobs/sha256/{digest}")
    };
    let (first, second) = (blob(&one), blob(&other));
    let bytes = image(&[(&first, &one), (&second, &other)], &[&first, &second]);
    let old = scan("image.tar", &bytes, Limits::default());
    assert!(unread(&old).contains("whose code is not here to be read"));
    let mut detector = Cryptography::new([]);
    let limits = Limits::default();
    let layers = walk::bytes_layers(&bytes, "image.tar", &mut detector, limits);
    assert_eq!(layers, old);
}

/// Before the first layer, in one, and after them all.
#[test]
fn a_limit_gives_the_same_answer_wherever_it_falls() {
    let script = b"#!/bin/sh\nopenssl dgst -md5 a\n".as_slice();
    let layer = tar(&[("a.sh", b'0', script), ("b.sh", b'0', script)]);
    let blob = "0/layer.tar";
    let inner = image(
        &[(blob, &layer), ("1/layer.tar", &layer)],
        &[blob, "1/layer.tar"],
    );
    let whole = tar(&[
        ("first.sh", b'0', script),
        (
            "second.zip",
            b'0',
            &zip(&[("c.sh", script), ("d.sh", script)]),
        ),
        ("image.tar", b'0', &inner),
        ("last.sh", b'0', script),
        ("other.tar", b'0', &inner),
    ]);
    let all = Limits::default();
    let files = (1..40).map(|files| Limits { files, ..all });
    let work = (1..60).map(|step| Limits {
        work: step * 400,
        ..all
    });
    let total = (1..60).map(|step| Limits {
        total: step * 1_000,
        ..all
    });
    let held = (1..40).map(|step| Limits {
        held: step * 1_000,
        ..all
    });
    let mut answers = BTreeSet::new();
    for limits in files.chain(work).chain(total).chain(held) {
        let old = scan("whole.tar", &whole, limits);
        let mut detector = Cryptography::new([]);
        let new = walk::bytes_layers(&whole, "whole.tar", &mut detector, limits);
        assert_eq!(new, old, "{limits:?}");
        answers.insert(old.to_string());
    }
    assert!(answers.len() > 20, "{}", answers.len());
}

#[test]
fn a_nested_image_obeys_the_same_limit_on_retry() {
    let layer = tar(&[("openssl.cnf", b'0', b"[ssl_sect]\n")]);
    let inner = image(&[("a/layer.tar", &layer)], &["a/layer.tar"]);
    let outer = image(
        &[("b/layer.tar", &inner), ("c/layer.tar", &layer)],
        &["b/layer.tar", "c/layer.tar"],
    );
    let limits = Limits {
        files: 5,
        ..Limits::default()
    };
    let old = scan("image.tar", &outer, limits);
    let mut detector = Cryptography::new([]);
    assert_eq!(
        walk::bytes_layers(&outer, "image.tar", &mut detector, limits),
        old
    );
}

#[test]
fn code_can_use_a_script_and_a_java_runtime_from_another_layer() {
    // watch/probes/java/Client.java, compiled for Java 17.
    let app = tar(&[
        (
            "app/Client.class",
            b'0',
            include_bytes!("made/Client.class"),
        ),
        ("app/start.sh", b'0', b"#!/bin/sh\n. /etc/crypto.sh\n"),
    ]);
    let system = tar(&[
        (
            "etc/crypto.sh",
            b'0',
            b"#!/bin/sh\nopenssl dgst -md5 /app/value\n",
        ),
        ("java/release", b'0', b"JAVA_VERSION=\"25.0.5.1\"\n"),
    ]);
    let bytes = image(
        &[("a/layer.tar", &app), ("b/layer.tar", &system)],
        &["a/layer.tar", "b/layer.tar"],
    );
    let limits = Limits::default();
    let old = scan("image.tar", &bytes, limits);
    let tls = old["findings"]["cryptography"]
        .as_array()
        .unwrap()
        .iter()
        .find(|one| one["name"] == "TLS")
        .unwrap();
    assert!(tls["groups"].to_string().contains("X25519MLKEM768"));
    let mut detector = Cryptography::new([]);
    assert_eq!(
        walk::bytes_layers(&bytes, "image.tar", &mut detector, limits),
        old
    );
}

#[test]
fn julia_sha_needs_an_import_and_a_direct_call() {
    let read = |text: &str| {
        let mut detector = Cryptography::of_source([]);
        walk::bytes(
            text.as_bytes(),
            "input.jl",
            &mut [&mut detector],
            Limits::default(),
        )
    };
    for (header, call) in [
        ("using SHA", "SHA.sha256"),
        ("import SHA", "SHA.sha2_256"),
        ("using SHA: sha256", "sha256"),
        ("import SHA: sha2_256", "sha2_256"),
    ] {
        let answer = read(&format!("{header}\n# sha1(data)\n{call}(data)"));
        let finding = &answer["findings"]["cryptography"][0];
        assert_eq!(finding["name"], "SHA-256", "{answer}");
        assert_eq!(finding["occurrences"][0]["line"], 3);
        assert!(unread(&answer).contains("Julia"));
    }
    for source in [
        "using SHA",
        "SHA.sha256(data)",
        "import SHA\nsha256(data)",
        "using SHA: sha256\nother.sha256(data)",
        "using SHA: sha256\nsha256 = other\nsha256(data)",
        "using SHA: sha256\nsha256(x) = x",
        "using SHA: sha256\nfunction f(sha256)\nsha256(data)\nend",
        "using SHA\nSHA = other\nSHA.sha256(data)",
        "using SHA\nfunction f(SHA)\nSHA.sha256(data)\nend",
        "using SHA\n\"SHA.sha256(data)\" # SHA.sha256(data)",
        "using SHA\n#= outer #= inner =#\nSHA.sha256(data)\n=#",
        "using SHA\ns = \"\"\"\nSHA.sha256(data)\n\"\"\"",
        "using SHA\nquote\nSHA.sha256(data)\nend",
    ] {
        let answer = read(source);
        assert!(!finds(&answer, "SHA-256"), "{source}\n{answer}");
    }
    let answer = read(&"#=".repeat(65));
    assert!(unread(&answer).contains("Julia"));
}

#[test]
fn damaged_python() {
    survives("planted-1.0.0-py3-none-any.whl", 200);
    survives("notebook.ipynb", 200);
    // Not packed, so that what is damaged is the program.
    let source = include_bytes!("corpus/src/python/project/src/planted/names.py");
    let mut numbers = Numbers(0x5851_f42d_4c95_7f2d);
    let pieces: Vec<&[u8]> = source
        .split_inclusive(|byte| b" \n(".contains(byte))
        .collect();
    for round in 0..400 {
        let mut pieces = pieces.clone();
        for _ in 0..=numbers.below(8) {
            let (one, other) = (numbers.below(pieces.len()), numbers.below(pieces.len()));
            pieces.swap(one, other);
        }
        let start = Instant::now();
        scan("a.py", &pieces.concat(), Limits::default());
        assert!(start.elapsed() < limit::seconds(20), "{round}");
    }
}

#[test]
fn hash_security_declarations_bound_repeated_keywords() {
    let mut text = String::from("import hashlib\noptions = {'usedforsecurity': False,");
    for i in 0..1500 {
        text.push_str(&format!("'k{i}': 'PRIVATE_MARKER',"));
    }
    text.push_str("}\n");
    text.push_str(&"hashlib.md5(**options)\n".repeat(2000));
    text.push_str("hashlib.md5(**dict(usedforsecurity=False,");
    for i in 0..1500 {
        text.push_str(&format!("k{i}='PRIVATE_MARKER',"));
    }
    text.push_str("))\n");
    let answer = is_cheap("many.py", text.as_bytes());
    assert!(!answer.contains("PRIVATE_MARKER"));
}

/// Programs of a few MiB in which a lot can stand for a lot.
#[test]
fn a_small_python_program_cannot_take_forever() {
    let import = "import hashlib\n";
    let each =
        |count: usize, line: &dyn Fn(usize) -> String| -> String { (0..count).map(line).collect() };
    let programs: Vec<(&str, String)> = vec![
        (
            "brackets",
            format!("x={}1{}", "(".repeat(400_000), ")".repeat(400_000)),
        ),
        (
            "attributes",
            format!("{import}hashlib{}()", ".a".repeat(2_000_000)),
        ),
        (
            "calls",
            format!("{import}hashlib.md5{}", "()".repeat(2_000_000)),
        ),
        ("signs", format!("x={}1", "-".repeat(4_000_000))),
        ("choices", format!("x={}a", "a if a else ".repeat(500_000))),
        ("functions", format!("x={}1", "lambda:".repeat(1_000_000))),
        (
            "sums",
            format!(
                "{import}x=\"a\"{}\nhashlib.new(x)",
                "+\"a\"".repeat(1_000_000)
            ),
        ),
        (
            "one name",
            format!(
                "{import}def {}():\n{}",
                "n".repeat(4_000_000),
                " hashlib.md5()\n".repeat(200_000)
            ),
        ),
        (
            "doubled",
            format!(
                "{import}a0=\"a\"\n{}hashlib.new(a90000)",
                each(100_000, &|n| format!("a{}=a{n}+a{n}\n", n + 1))
            ),
        ),
        (
            "names in C",
            format!(
                "import ctypes, os\nc=ctypes.CDLL(\"libcrypto.so\")\na0=os.name\n{}{}",
                each(12, &|n| format!(
                    "a{}=\"\"{}\n",
                    n + 1,
                    format!("+a{n}").repeat(60)
                )),
                each(60_000, &|_| "getattr(c,a12)(1)\n".to_owned())
            ),
        ),
        (
            "libraries in C",
            format!(
                "import ctypes, ctypes.util, os\n{}{}",
                each(6, &|n| each(40, &|m| {
                    format!(
                    "a{}=ctypes.util.find_library(a{n}+\"{m}\")\na{}=ctypes.util.find_library(a{n})\n",
                    n + 1,
                    n + 1
                )
                })),
                each(60_000, &|n| format!(
                    "getattr(ctypes.CDLL(a6),os.environ[\"{n}\"])(1)\n"
                ))
            ),
        ),
        (
            "functions in C by many names",
            format!(
                "import ctypes\n{}{}{}",
                each(60, &|n| format!(
                    "n=\"f{n}\"\nl=ctypes.CDLL(\"{n}\").a{n}\n"
                )),
                each(60, &|n| format!("l=ctypes.cdll[\"a{n}\"]\nt=(n,l)\n")),
                each(20_000, &|_| "ctypes.CFUNCTYPE(None)(t)(1)\nl[n](1)\n"
                    .to_owned())
            ),
        ),
        (
            "all with all",
            format!(
                "{import}{}{}",
                each(3_000, &|n| format!("a=\"{n}\"\n")),
                each(30_000, &|n| format!("b{n}=a+a+a\nhashlib.new(b{n}+a)\n"))
            ),
        ),
        (
            "long joined",
            format!(
                "{import}{}{}",
                each(63, &|n| format!("a=\"{}{n}\"\n", "z".repeat(250))),
                each(200_000, &|n| format!("hashlib.new(a+\"{n}\")\n"))
            ),
        ),
        (
            "circles",
            format!(
                "{import}{}",
                each(3_000, &|n| format!(
            "def f{n}(x,y):\n f{}(y,x)\n f{}(x+y,\"a{n}\")\n hashlib.new(x)\n return f{}(y,y)\n",
            (n + 1) % 3_000, n * 7 % 3_000, n * 3 % 3_000,
        ))
            ),
        ),
        (
            "classes",
            format!(
                "{import}class C0:\n a=\"md5\"\n{}",
                each(8_000, &|n| format!(
                    "class C{}(C{n},C{},C{}):\n def f(self):\n  hashlib.new(self.a)\n",
                    n + 1,
                    n / 2,
                    n / 3,
                ))
            ),
        ),
        (
            "dictionary",
            format!(
                "{import}D={{{}}}\n{}",
                each(200_000, &|n| format!("\"k{n}\":\"v{n}\",")),
                "hashlib.new(D[a])\nfor k,v in D.items(): hashlib.new(v)\n".repeat(20_000)
            ),
        ),
        (
            "long text, many places",
            format!(
                "{import}a=\"{}\"\n{}",
                "z".repeat(3_000_000),
                each(20_000, &|n| format!(
                    "b{n}=a\nhashlib.new(b{n})\ngetattr(hashlib,b{n})()\n__import__(b{n})\n"
                ))
            ),
        ),
        (
            "set from outside",
            format!(
                "{import}class C: pass\n{}",
                each(20_000, &|n| format!(
                    "def f{n}(a):\n a.x=\"{n}\"\n a.x=a.x\n hashlib.new(a.x)\n"
                ))
            ),
        ),
        (
            "lists in lists",
            format!(
                "{import}a0=[\"md5\"]\n{}",
                each(20_000, &|n| format!(
                    "a{}=[a{n},a{n}]\na{n}.append(a{})\na0.extend(a{n})\nhashlib.new(a{n}[0])\n",
                    n + 1,
                    n / 2
                ))
            ),
        ),
        (
            "a long command, many times",
            format!(
                "import os\na=\"{}\"\n{}",
                "openssl md5 x;".repeat(200_000),
                "os.system(a)\n".repeat(20_000)
            ),
        ),
        (
            "many words, many times",
            format!(
                "import os,subprocess\na=[{}]\n{}",
                "\"openssl\",".repeat(60_000),
                "subprocess.run(a)\nsubprocess.run(a+a)\n".repeat(20_000)
            ),
        ),
        (
            "commands of commands",
            format!(
                "import os\na0=\"md5sum \"\n{}{}",
                each(30, &|n| format!(
                    "a{}={}x\n",
                    n + 1,
                    format!("a{n}+").repeat(100)
                )),
                "os.system(a30+x)\nos.system(f\"{a8}{x}\")\n".repeat(20_000)
            ),
        ),
        (
            "large settings, many times",
            format!(
                "import subprocess\ne={{{}}}\n{}",
                each(60_000, &|n| format!("\"SSL_{n}\":\"AES256\",")),
                "subprocess.run([\"x\"],env={**e,**e})\n".repeat(20_000)
            ),
        ),
        (
            "settings of settings",
            format!(
                "import subprocess,os\ne=os.environ.copy()\n{}",
                "e.update({**e,**e})\ne=dict(e,a=\"b\")\nsubprocess.run([\"x\"],env=e)\n"
                    .repeat(3_000)
            ),
        ),
        (
            "long addresses, many times",
            format!(
                "import requests\na=\"{}\"\n{}",
                "h".repeat(3_000_000),
                "requests.get(a)\nrequests.get(a+x)\nrequests.get(\"{}\".format(a))\n"
                    .repeat(20_000)
            ),
        ),
        (
            "every word can be many",
            format!(
                "import subprocess\n{}{}",
                each(16, &|n| format!("a=\"md{n}\"\n")),
                format!("subprocess.run([{}])\n", "a,".repeat(50)).repeat(20_000)
            ),
        ),
        (
            "lists that add each other",
            format!(
                "import subprocess\n{}subprocess.run(a0)\n",
                each(3_000, &|n| format!(
                    "a{n}=[\"openssl\"]\na{n}+=a{}\na{n}.extend(a{})\nsubprocess.run(a{n})\n",
                    (n + 1) % 3_000,
                    n * 7 % 3_000
                ))
            ),
        ),
        (
            "many reasons",
            format!(
                "{import}{}",
                each(300_000, &|n| format!("hashlib.new(\"sha{n}\")\n"))
            ),
        ),
    ];
    // The test runner already shares the processors among tests. Spawning
    // more workers here charges their waiting time to each scan's limit.
    for (what, program) in programs {
        let said = is_cheap("a.py", program.as_bytes());
        assert!(said.contains("a.py"), "{what}: {said}");
    }
}

#[test]
fn python_files_that_take_everything_from_each_other_end_somewhere() {
    let stars: String = (0..300).map(|n| format!("from m{n} import *\n")).collect();
    let files: Vec<_> = (0..300)
        .map(|n| {
            (
                format!("m{n}.py"),
                format!("{stars}import hashlib\nhashlib.new(x{n})\nq{n}=\"md5\"\n"),
            )
        })
        .collect();
    let files: Vec<_> = files
        .iter()
        .map(|(name, text)| (&name[..], text.as_bytes()))
        .collect();
    let said = is_cheap("stars.zip", &zip(&files));
    assert!(said.contains("not read"), "{said}");
}

#[test]
fn python_wrapper_arguments_stop_at_unknown_values() {
    let mut program = String::from("import hashlib\nfrom dataclasses import dataclass\n@dataclass\nclass Box:\n kind: str\ndef recur(x):\n if flag: return recur(x)\n return hashlib.new(x.kind)\nrecur(Box('sha256'))\n");
    for n in 0..512 {
        program += &format!("recur(Box('private-marker-{n}'))\n");
    }
    let answer = scan("wrappers.py", program.as_bytes(), Limits::default());
    assert!(finds(&answer, "SHA-256"), "{answer}");
    assert_ne!(state(&answer), "covered", "{answer}");
    assert!(!answer.to_string().contains("private-marker"));
}

#[test]
fn python_functions_that_all_call_each_other_are_cheap() {
    // Each is named after a key derivation, and calls helpers that call all others.
    let calls: String = (0..700).map(|n| format!(" a{n}()\n")).collect();
    let mut program = String::from("import hashlib\n");
    for number in 0..700 {
        program += &format!("def a{number}():\n hashlib.md5()\n{calls}");
        program += &format!("def hkdf{number}():\n{calls}");
    }
    is_cheap("calls.py", program.as_bytes());
    // One within the other, by turns.
    let names = ["hkdf", "pbkdf2", "x"];
    let mut nested = String::from("import hashlib\n");
    for (depth, name) in names.iter().cycle().take(90).enumerate() {
        nested += &format!("{}class {name}{depth}:\n", " ".repeat(depth));
    }
    let end = " ".repeat(90);
    nested += &format!("{end}hashlib.md5()\n").repeat(100_000);
    is_cheap("nested.py", nested.as_bytes());
}

#[test]
fn python_files_in_deep_folders_are_cheap() {
    let deep = |number: usize| format!("{}m{number}.py", "a/".repeat(2_000));
    let files: Vec<_> = (0..4_000)
        .map(|n| {
            let program = format!(
                "import hashlib, m{0}\nfrom . import m{0} as b\nb.md5()\n",
                n / 2
            );
            (deep(n), program)
        })
        .collect();
    let files: Vec<_> = files
        .iter()
        .map(|(name, text)| (&name[..], text.as_bytes()))
        .collect();
    is_cheap("deep.zip", &zip(&files));
}

#[test]
fn a_literal_directory_does_not_become_an_archive_boundary() {
    let folder = folder("archive-boundary");
    let code = &b"import hashlib\nhashlib.sha256(b'x')\n"[..];
    let packed = zip(&[("task.py", code)]);
    fs::write(folder.join("code.zip"), &packed).unwrap();
    for name in ["code.zip!", "code.zip!~", "ordinary!name"] {
        fs::create_dir(folder.join(name)).unwrap();
        fs::write(folder.join(name).join("task.py"), code).unwrap();
    }
    let outer = zip(&[
        ("code.zip", &packed),
        ("code.zip!/task.py", code),
        ("code.zip!~/task.py", code),
    ]);
    fs::write(folder.join("outer.zip"), outer).unwrap();
    let answer = walk::artifact(
        &folder,
        "app!",
        &mut [&mut Cryptography::of_source([])],
        Limits::default(),
    );
    fs::remove_dir_all(folder).unwrap();
    let finding = &answer["findings"]["cryptography"][0];
    assert_eq!(finding["name"], "SHA-256", "{answer}");
    let paths: BTreeSet<_> = finding["occurrences"]
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["location"].as_str().unwrap())
        .collect();
    assert_eq!(
        paths,
        BTreeSet::from([
            "app!/code.zip!/task.py",
            "app!/code.zip!~/task.py",
            "app!/code.zip!~~/task.py",
            "app!/ordinary!name/task.py",
            "app!/outer.zip!/code.zip!/task.py",
            "app!/outer.zip!/code.zip!~/task.py",
            "app!/outer.zip!/code.zip!~~/task.py",
        ])
    );
}

#[test]
fn damaged_archives() {
    survives("planted.war", 2000);
    survives("spring-boot.jar", 2000);
    survives("keys.tar.gz", 500);
}

/// The files in one of the archives, by their last names.
fn within(name: &str, file: &str) -> Vec<u8> {
    within_bytes(&built(name), file)
}

fn within_bytes(archive: &[u8], file: &str) -> Vec<u8> {
    let mut archive = zip::ZipArchive::new(std::io::Cursor::new(archive)).unwrap();
    let mut bytes = Vec::new();
    let mut file = archive.by_name(file).unwrap();
    file.read_to_end(&mut bytes).unwrap();
    bytes
}

#[test]
fn damaged_android_apps() {
    survives("android-debug.apk", 2000);
    survives("android.aab", 2000);
}

#[test]
fn damaged_parts_of_android_apps() {
    for (app, file) in [
        ("android-debug.apk", "classes.dex"),
        ("android-release.apk", "classes.dex"),
        ("android-debug.apk", "resources.arsc"),
        ("android-debug.apk", "AndroidManifest.xml"),
        ("android.aab", "base/resources.pb"),
        ("android.aab", "base/manifest/AndroidManifest.xml"),
        ("android-hidden.zip", "mapping.txt"),
    ] {
        survives_in(file, &within(app, file), 2000);
    }
    let apk = built("android-debug.apk");
    let end = apk.windows(16).position(|part| part == b"APK Sig Block 42");
    let end = end.unwrap() + 16;
    let size = u64::from_le_bytes(apk[end - 24..end - 16].try_into().unwrap()) as usize;
    survives_in("signature", &apk[end - size - 8..end], 2000);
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
        &zip(&[("../../etc/evil.swift", b"import CryptoKit")]),
        Limits::default(),
    );
    assert!(
        unread(&answer).contains("source code is not read yet"),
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
    let first = frame(&tar(&[("c.txt", b'0', b"hello")]));
    is_found("layer.tar.zst", &[&first[..], &md5()].concat());
    let more = [&first[..], &[7; 9]].concat();
    is_reported("layer.tar.zst", &more, "(behind the end)");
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
fn a_tar_unescapes_gnu_attribute_names_once() {
    let certificate = String::from_utf8(identity_fixture("a.crt")).unwrap();
    let header = line("SCHILY.xattr.user.sign%3D%2520%253D", &certificate);
    let bytes = tar(&[("x", b'x', &header), ("file", b'0', b"")]);
    let answer = scan("a.tar", &bytes, Limits::default());
    assert!(
        answer["findings"]
            .to_string()
            .contains("file (attribute user.sign=%20%3D)"),
        "{answer}"
    );
}

#[test]
fn a_tar_pairs_libarchive_attributes_only_when_the_raw_value_matches() {
    let certificate = String::from_utf8(identity_fixture("a.crt")).unwrap();
    let encoded = base64(certificate.as_bytes());
    let libarchive = line(
        "LIBARCHIVE.xattr.user.sign%20cert",
        encoded.trim_end_matches('='),
    );
    let raw = line("SCHILY.xattr.user.sign%20cert", &certificate);
    let read = |mut header: Vec<u8>| {
        header.extend(line("linkpath", "../target"));
        let bytes = tar(&[
            ("target", b'0', b""),
            ("x", b'x', &header),
            ("lib/link", b'2', b""),
        ]);
        scan("a.tar", &bytes, Limits::default())["findings"].to_string()
    };
    let decoded = "lib/link (attribute user.sign cert)";
    let literal = "lib/link (attribute user.sign%20cert)";
    let both = read([libarchive.clone(), raw.clone()].concat());
    assert!(both.contains(decoded) && !both.contains(literal), "{both}");
    assert_eq!(both, read(libarchive));
    let alone = read(raw.clone());
    assert!(
        alone.contains(literal) && !alone.contains(decoded),
        "{alone}"
    );
    let different = line("LIBARCHIVE.xattr.user.sign%20cert", "YQ");
    assert!(read([different, raw].concat()).contains(literal));
}

#[test]
fn a_tar_shows_extended_attributes_of_files_and_folders() {
    let certificate = String::from_utf8(identity_fixture("a.crt")).unwrap();
    let encoded: String = certificate
        .lines()
        .filter(|line| !line.starts_with("-----"))
        .collect();
    for header in [
        line("SCHILY.xattr.user.cert", &certificate),
        line(
            "LIBARCHIVE.xattr.user%2Ecert",
            encoded.trim_end_matches('='),
        ),
    ] {
        let path = line("path", "in/a");
        let bytes = tar(&[
            ("x", b'x', &header),
            ("x", b'x', &path),
            ("file", b'0', b""),
        ]);
        let answer = scan("a.tar", &bytes, Limits::default());
        let findings = answer["findings"].to_string();
        assert!(findings.contains(r#""kind":"certificate""#), "{answer}");
        assert!(findings.contains("in/a (attribute user.cert)"), "{answer}");
    }
    // Percent decoding precedes display escaping. A literal escape sequence
    // and the corresponding invisible code point are still distinct names.
    let header = [
        line("LIBARCHIVE.xattr.user%2E%E2%80%AE", "a=bad"),
        line("LIBARCHIVE.xattr.user%2E%5Cu{202e}", "a=bad"),
    ]
    .concat();
    let bytes = tar(&[("x", b'x', &header), ("file", b'0', b"")]);
    let mut detector = Cryptography::new([]).tracking_paths();
    let mut answer = walk::bytes(&bytes, "a.tar", &mut [&mut detector], Limits::default());
    answer["unread_paths"] = detector.unread_paths();
    let bill = cyclonedx::bill(&[Artifact {
        name: "a.tar",
        sha256: None,
        is_source: false,
        answer: &answer,
    }]);
    let encoded = String::from_utf8(cyclonedx::encode(&bill).unwrap()).unwrap();
    assert!(!encoded.contains('\u{202e}'));
    let decoded: Value = serde_json::from_str(&encoded).unwrap();
    let paths = decoded["components"][0]["properties"].as_array().unwrap();
    for key in ["user.\u{202e}", r"user.\u{202e}"] {
        let path = format!("a.tar!/file (attribute {key})");
        assert!(
            paths
                .iter()
                .any(|v| v["name"] == "oyzu-cbom:unread-path" && v["value"] == path),
            "{encoded}"
        );
    }
    let header = [
        line("SCHILY.xattr.security.ima", "\x03\0\n="),
        line("LIBARCHIVE.xattr.security.evm", "BQ=="),
        line("LIBARCHIVE.xattr.user.bad", "a=bad"),
    ]
    .concat();
    let bytes = tar(&[
        ("x", b'x', &header),
        ("dir/", b'5', b""),
        ("A.class", b'0', &md5()),
    ]);
    is_found("a.tar", &bytes);
    // The two signatures share a reason and are reported together.
    is_reported(
        "a.tar",
        &bytes,
        "2 times, such as in a.tar!/dir (attribute security.evm): is a signature",
    );
    is_reported("a.tar", &bytes, "dir (attribute user.bad):");
    let global = line("LIBARCHIVE.xattr.security.ima", "Aw");
    let bytes = tar(&[("global", b'g', &global), ("file", b'0', b"")]);
    is_reported(
        "a.tar",
        &bytes,
        "(global) (attribute security.ima): is a signature",
    );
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
    // The script that starts it is read by itself.
    let answer = is_not_overlooked(
        "run.jar",
        &[b"#!/bin/sh\nsha1sum x\nexit 0\n", &jar[..]].concat(),
    );
    let found = answer["findings"].to_string();
    assert!(found.contains("MD5") && found.contains("SHA-1"), "{answer}");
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
            "chooses an algorithm by its name",
        ),
        (
            "System.Security.Cryptography",
            "Shiny",
            "Shiny.Create is not known",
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
fn a_dotnet_that_nobody_checked_is_reported() {
    let state_of = |made_for| {
        let bytes = Assembly {
            made_for: Some(made_for),
            ..Assembly::default()
        };
        scan("a.dll", &bytes.build(), Limits::default())
    };
    assert_eq!(state(&state_of(11)), "covered");
    let newer = state_of(99);
    assert_eq!(state(&newer), "partial");
    assert!(
        unread(&newer).contains("compiled for .NET 99.0, and"),
        "{newer}"
    );
    let runs = |version: &str| {
        let folder = format!("shared/Microsoft.NETCore.App/{version}");
        let library = format!("{folder}/System.Security.Cryptography.dll");
        let bytes = Assembly::default().build();
        let answer = scan("dotnet.zip", &zip(&[(&library, &bytes)]), Limits::default());
        let record = &answer["detectors"][0];
        format!(
            "{} {} {}",
            record["state"], record["reason"], record["parts"]
        )
    };
    assert_eq!(runs("11.0.1"), "\"covered\" null null");
    for (version, state, reason) in [
        ("11.0.900", "covered", "is .NET 11.0.900, and of that line"),
        ("8.0.30", "covered", "is .NET 8.0.30, and that line isn't"),
        ("99.0.0-rc.1", "partial", "is .NET 99.0.0, and only"),
    ] {
        let said = runs(version);
        let starts = said.starts_with(&format!("\"{state}\""));
        assert!(starts && said.contains(reason), "{said}");
    }
}

/// The report says which call it is, so someone can go and look.
#[test]
fn a_dotnet_call_that_says_too_little_is_named() {
    let call = |space, kind, member, signature| {
        let bytes = Assembly {
            uses: (space, kind),
            member,
            signature,
            ..Assembly::default()
        };
        scan("a.dll", &bytes.build(), Limits::default())
    };
    let cryptography = "System.Security.Cryptography";
    let certificates = "System.Security.Cryptography.X509Certificates";
    let ecb = call(cryptography, "SymmetricAlgorithm", "EncryptEcb", &[]);
    assert!(
        ecb.to_string().contains("uses ECB with a cipher that is"),
        "{ecb}"
    );
    assert_eq!(state(&ecb), "covered");
    // Two arguments: the format, and a password. One is without.
    let export = call(certificates, "X509Certificate", "Export", &[0x20, 2]);
    assert!(
        unread(&export).contains(".NET's X509Certificate.Export can protect"),
        "{export}"
    );
    let export = call(certificates, "X509Certificate", "Export", &[0x20, 1]);
    assert_eq!(state(&export), "covered");
    let mac = call(cryptography, "CryptographicOperations", "HmacData", &[]);
    assert!(mac["findings"].to_string().contains("HMAC"), "{mac}");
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
    for (text, algorithm) in [
        ("algorithm: SHA-256\n", Some("SHA-256")),
        ("signature: HmacSHA1\n", Some("HMAC-SHA-1")),
        ("kex: x25519\n", Some("X25519")),
        ("{\"alg\":\"ES256\"}", None),
        ("{\"enc\":\"A256GCM\"}", None),
        ("digest = sha224\n", Some("SHA-224")),
        ("kdf = argon2id\n", Some("Argon2")),
        ("# -----BEGIN of it\nalgorithm: SHA-256\n", Some("SHA-256")),
        ("-----BEGIN KEY-----\nalgorithm: SHA-256\n", Some("SHA-256")),
        (
            "{\"ca\":\"-----BEGIN A-----\\nAAAA\\n-----END A-----\", \"cipher\":\"aes\"}",
            None,
        ),
    ] {
        is_reported("a.txt", text.as_bytes(), "names cryptography");
        if let Some(algorithm) = algorithm {
            let answer = scan("a.conf", text.as_bytes(), Limits::default());
            let findings = answer["findings"]["cryptography"].as_array().unwrap();
            assert!(
                findings.iter().any(|finding| finding["name"] == algorithm),
                "{text}: {answer}"
            );
        } else {
            is_reported("a.conf", text.as_bytes(), "not read yet");
        }
    }
    for name in ["a.txt", "a.conf"] {
        is_reported(name, b"run: gpg --sign y\n", "names cryptography");
    }
    is_reported(
        "a.conf",
        b"-----BEGIN RSA PRIVATE KEY-----\nalgorithm: SHA-256\n",
        "not read yet",
    );
    for (name, text) in [
        ("tool", "#!/usr/bin/env tclsh\npackage require sha256\n"),
        (
            "a.groovy",
            "[Security.Cryptography.HashAlgorithm]::Create(\"SHA-1\")\n",
        ),
        ("a.vbs", "certutil -hashfile x\n"),
        (
            "page.html",
            "<script type=\"text/vbscript\">Set a = New SHA1Managed</script>",
        ),
        // They begin like a picture or a sound, or are called documentation.
    ] {
        is_reported(name, text.as_bytes(), "not read");
    }
    // A script is one, whatever it is called.
    for name in ["run", "LICENSE", "x.css", "tool.map", "values.yaml"] {
        let answer = scan(name, b"#!/bin/sh\nmd5sum x\n", Limits::default());
        assert!(
            answer["findings"].to_string().contains("MD5"),
            "{name}: {answer}"
        );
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

#[test]
fn a_licence_is_told_by_what_it_says() {
    let list = "sha2 0.11.3: MIT OR Apache-2.0\naes 0.8.4, sha1 0.10.6\n\
        ===== Cargo aes 0.8.4 / LICENSE-MIT =====\nSee: https://example.org/cipher/index.html\n\
        It works with an Apache+mod_ssl server to encrypt what it sends.\ncrypto-js@4.2.0\n\
        This product includes software developed by the OpenSSL Project\n\
        for use in the OpenSSL Toolkit. (http://www.openssl.org/)\nOpenSSL License\n\
        This package is an SSL implementation written by Eric Young (eay@cryptsoft.com).\n\
        The word(s) of the DES library are free for commercial and non-commercial use.\n\
        import, possession, use, or re-export of encryption software; see\n\
        use of the OpenSSL library & others; the import of cryptography\r\
        from the OpenSSL Project; and\r\n";
    let names = ["LICENSE", "license.txt", "NOTICE", "ThirdPartyNotices.txt"];
    for name in names {
        let answer = scan(name, list.as_bytes(), Limits::default());
        assert_eq!(state(&answer), "covered", "{name}: {answer}");
    }
    let key = "MC4CAQAwBQYDK2VwBCIEINTuctv5E1hK1bbY8fdp+K06/nwoy/HU++CXqI9EdVhC";
    for other in [
        "{\"kty\":\"OKP\",\"crv\":\"Ed25519\",\"x\":\"11qYAYKxCrfVS\",\"d\":\"nWGxne_9WmC6hE\"}",
        "\"crv\": \"Ed25519\",",
        key,
        "openssl enc -des-ede3-cbc -k secret -in a -out b",
        "openssl dgst -md5 a",
        "openssl passwd secret and some other words",
        "md5sum a b c d e f",
        "import hashlib\nprint(hashlib.md5(b\"a\").hexdigest())",
        "class A { void f() throws Exception { java.security.MessageDigest.getInstance(\"MD5\"); } }",
        "ssl_protocols TLSv1 TLSv1.1;\nssl_ciphers RC4-MD5;",
        "tls-version-min 1.2\ncipher AES-256-CBC",
        "tls:\n  minVersion: TLS1.0\n  cipherSuites: [TLS_RSA_WITH_RC4_128_MD5]",
        "AES-256-GCM",
        "cipher = AES",
        "h = hashlib.md5()  # Licensed under the MIT License",
        "import hashlib; m = hashlib.md5  # License",
        "from Crypto.Cipher import AES  # License",
        "from Crypto.Cipher import AES as cipher",
        "use md5::Md5; // Licensed under the MIT License",
        "return hashlib.md5 # Licensed under the MIT License",
        "Licensed under the MIT License\rcipher BF-CBC\rtls-version-min 1.0",
        "Licensed under the MIT License\ropenssl dgst -md5 a",
    ] {
        for name in names {
            is_reported(name, format!("{list}{other}\n").as_bytes(), "names cryptography");
            // Alone, a key without its first line says nothing of what it is.
            if other != key {
                is_reported(name, format!("{other}\r\n").as_bytes(), "names cryptography");
            }
        }
    }
}

/// An empty folder of its own for one test.
fn folder(name: &str) -> PathBuf {
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("hostile-{}-{name}", std::process::id()));
    let _ = fs::remove_dir_all(&folder);
    fs::create_dir_all(&folder).unwrap();
    folder
}

#[cfg(unix)]
#[test]
fn a_link_out_of_a_folder_is_named() {
    // The name of a socket can't be long, and where the tests are built can be deep.
    let outer = std::env::temp_dir().join(format!("cbom-links-{}", std::process::id()));
    let inner = outer.join("app");
    fs::create_dir_all(&inner).unwrap();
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
    fs::remove_dir_all(outer).unwrap();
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

/// A program for Windows whose list of resources names the last of many sections each time.
#[test]
fn many_resources_in_many_sections_end_somewhere() {
    const SECTIONS: u16 = 65_535;
    const RESOURCES: u16 = 65_530;
    let section = |address: u32, size: u32, at: u32| {
        let mut section = [0; 40];
        section[12..16].copy_from_slice(&address.to_le_bytes());
        section[16..20].copy_from_slice(&size.to_le_bytes());
        section[20..24].copy_from_slice(&at.to_le_bytes());
        section
    };
    let end = 312 + 40 * u32::from(SECTIONS);
    let about = 16 + 8 * u32::from(RESOURCES);
    let mut program = vec![0; 312];
    program[..2].copy_from_slice(b"MZ");
    program[60] = 64;
    program[64..68].copy_from_slice(b"PE\0\0");
    program[70..72].copy_from_slice(&SECTIONS.to_le_bytes());
    program[84] = 224;
    program[88..90].copy_from_slice(&0x10b_u16.to_le_bytes());
    program[200..204].copy_from_slice(&0x1000_u32.to_le_bytes());
    for _ in 1..SECTIONS {
        program.extend(section(0x7000_0000, 1, 0));
    }
    program.extend(section(0x1000, about + 8, end));
    program.extend([0; 14]);
    program.extend(RESOURCES.to_le_bytes());
    for name in 0..u32::from(RESOURCES) {
        program.extend(name.to_le_bytes());
        program.extend(about.to_le_bytes());
    }
    program.extend([0x1000_u32, 4].map(u32::to_le_bytes).concat());
    let names: Vec<_> = (0..6).map(|name| format!("{name}.exe")).collect();
    let files: Vec<_> = names.iter().map(|name| (&name[..], &program[..])).collect();
    let said = is_cheap("a.zip", &zip(&files));
    assert!(said.contains("asks for too much work"), "{said}");
}

/// An installer for macOS whose long list says very often that it has the sum of itself.
#[test]
fn many_sums_of_a_long_list_end_somewhere() {
    const SUM: &str = "<checksum style=\"sha512\"><offset>0</offset><size>99</size></checksum>";
    let mut list = String::from("<xar><toc><!--");
    // Nothing that packs well, so that the list is long in the file too.
    for number in 0..16_384_u32 {
        for byte in Sha256::digest(number.to_le_bytes()) {
            list.push_str(&format!("{byte:02x}"));
        }
    }
    list.push_str("-->");
    list.push_str(&SUM.repeat(80_000));
    list.push_str("</toc></xar>");
    let mut zlib = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
    zlib.write_all(list.as_bytes()).unwrap();
    let packed = zlib.finish().unwrap();
    let mut installer = b"xar!\0\x1c\0\x01".to_vec();
    installer.extend((packed.len() as u64).to_be_bytes());
    installer.extend((list.len() as u64).to_be_bytes());
    installer.extend([0; 4]);
    installer.extend(packed);
    installer.extend([0; 200]);
    is_cheap("a.pkg", &installer);
}

/// The whole program reads this in little time and memory, and has an answer.
/// It returns what it says to a person.
fn is_cheap(name: &str, bytes: &[u8]) -> String {
    is_cheap_as(name, bytes, false)
}

/// The same for a checkout.
fn is_cheap_source(name: &str, bytes: &[u8]) -> String {
    is_cheap_as(name, bytes, true)
}

fn is_cheap_as(name: &str, bytes: &[u8], is_source: bool) -> String {
    // Tests run beside each other, in one process or in many, and may use the same name.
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
    command.args(["scan", "-o"]).arg(&out);
    if is_source {
        // Something has to be built from it.
        fs::write(folder.join("built"), "").unwrap();
        command.arg("--source").arg(&path).arg(folder.join("built"));
    } else {
        command.arg(&path);
    }
    let ran = command.output();
    let (ran, took) = (ran.unwrap(), start.elapsed());
    let said = String::from_utf8(ran.stderr).unwrap();
    assert!(ran.status.success(), "{name}: {said}");
    assert!(took < limit::seconds(30), "{name}: {took:?}");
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
    // A name from outside can get to the calls in seven of these, and which call
    // gets it can't be told in the eighth.
    let parts = &answer["detectors"][0]["parts"];
    assert_eq!(parts.as_array().unwrap().len(), 3, "{parts}");
    assert!(parts.to_string().contains("8 times"), "{parts}");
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
    for class in ["Put", "Copied", "Looked"] {
        assert_eq!(state(&one(class)), "covered");
    }
    let answer = one("Unknown");
    for name in ["AES", "DES/ECB"] {
        assert!(
            unread(&answer).contains(&format!("for \\\"{name}\\\", which")),
            "{answer}"
        );
    }
    for class in [
        "Handed", "Called", "Several", "Nested", "Listed", "Passed", "Shared", "Boxed",
    ] {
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

/// Each text is put together from others that are, and some from themselves.
#[test]
fn texts_put_together_from_each_other_end_somewhere() {
    const TEXT: &str = "Ljava/lang/String;";
    let mut classes = Vec::new();
    for file in 0..40 {
        let mut class = Class::default();
        let concat = class.call(
            "java/lang/String",
            "concat",
            &format!("({TEXT}{TEXT}){TEXT}"),
        );
        let fields: Vec<_> = (0..1_000)
            .map(|index| class.field("a/A", &format!("f{}", (file * 700 + index) % 20_000)))
            .collect();
        let mut code = Vec::new();
        for index in 0..1_000 {
            let (one, other) = (&fields[index][0], &fields[(index * 7 + 1) % 1_000][0]);
            let to = &fields[(index * 3 + 2) % 1_000][1];
            code.extend([&one[..], other, &concat, to].concat());
        }
        for (index, field) in fields.iter().enumerate() {
            let name = class.load(&format!("AES/{file}/{index}"));
            code.extend([&name[..], &field[1]].concat());
        }
        let ask = class.call(DIGEST, "getInstance", KIND);
        code.extend([&fields[400][0][..], &ask].concat());
        code.push(0xb1);
        let name = if file == 0 {
            "a/A".to_owned()
        } else {
            format!("a/A{file}")
        };
        classes.push((format!("A{file}.class"), class.build(&name, &[code])));
    }
    let files: Vec<_> = classes
        .iter()
        .map(|(name, class)| (&name[..], &class[..]))
        .collect();
    let said = is_cheap("texts.jar", &zip(&files));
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
fn addresses_that_a_program_moves_around_end_somewhere() {
    let get = [&made::CREATE[..5], &[0x26]].concat();
    // Every jump leads further, with all that is on the stack.
    let jumps = |from: &[u8]| {
        let mut code = from.to_vec();
        for _ in 0..200_000 {
            code.extend([0x02, 0x2c, 0x7f]);
        }
        code
    };
    let array = [0x17, 0x8d, 1, 0, 0, 1, 0x25, 0x16, 0x02, 0xa2, 0x26];
    for (name, code, is_whole) in [
        (
            "calls",
            [&[0x02, 0x03][..], &get].concat().repeat(100_000),
            true,
        ),
        ("deep", [&[0x02; 4_000_000][..], &get].concat(), true),
        ("jumps", jumps(&[0x02; 1_000]), false),
        ("arrays", array.repeat(700_000), false),
        (
            "variables",
            (0..=u8::MAX)
                .cycle()
                .take(500_000)
                .flat_map(|at| [0x11, at, 0x13, at.wrapping_mul(7).wrapping_add(1)])
                .collect(),
            true,
        ),
    ] {
        let assembly = Assembly {
            uses: ("System.Net.Http", "HttpClient"),
            member: "GetAsync",
            signature: &[0x20, 1, 0x12, 5, 0x0e],
            code: &[&[0x02, 0x03][..], &get, &code].concat(),
            ..Assembly::default()
        };
        let said = is_cheap(name, &zip(&[("a.dll", &assembly.build())]));
        let of_address = "only known when it runs, maybe with TLS";
        let expected = if is_whole {
            of_address
        } else {
            "too much work"
        };
        assert!(said.contains(expected), "{name}: {said}");
    }
}

#[test]
fn long_texts_that_a_program_uses_everywhere_end_somewhere() {
    let long = "x".repeat(4 << 20);
    let calls = made::CREATE[..5].repeat(200_000);
    let kind = format!("Sha256`{long}");
    let caller = Assembly {
        method: &long,
        code: &calls,
        ..Assembly::default()
    };
    let member = Assembly {
        member: &long,
        code: &calls,
        uses: ("System.Security.Cryptography", "Aes"),
        ..Assembly::default()
    };
    // `new` of its own type.
    let makes = [0x73, 1, 0, 0, 0x06].repeat(200_000);
    let kind = Assembly {
        kind: &kind,
        method: ".ctor",
        code: &makes,
        ..Assembly::default()
    };
    let signature = Assembly {
        uses: ("System.Security.Cryptography", "Rfc2898DeriveBytes"),
        member: ".ctor",
        signature: &[&[0x20, 2, 1][..], &vec![0x0e; 16 << 20]].concat(),
        code: &calls,
        ..Assembly::default()
    };
    for (name, assembly) in [
        ("caller", caller),
        ("member", member),
        ("kind", kind),
        ("signature", signature),
    ] {
        let said = is_cheap(name, &zip(&[("a.dll", &assembly.build())]));
        assert!(said.contains(" 1 findings"), "{name}: {said}");
    }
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

/// A name in which each type holds the one before it twice.
fn long_name() -> String {
    let start = "INvC1a1f";
    let mut inner = "NtC4sha26Sha256".to_owned();
    for depth in 0..24 {
        // The innermost of them begins this far behind the start.
        let place = start.len() + 24 - depth;
        let place = match place - 1 {
            digit @ 0..=9 => (b'0' + digit as u8) as char,
            letter => (b'a' + (letter - 10) as u8) as char,
        };
        inner = format!("T{inner}B{place}_E");
    }
    format!("_R{start}{inner}E")
}

#[test]
fn calls_in_a_rust_program_belong_to_its_functions() {
    // call Sha256, ret; and Sha256 itself.
    let code = [0xe8, 3, 0, 0, 0, 0xc3, 0x90, 0x90, 0xc3];
    let program = made::rust(
        &code,
        &[
            (0, "_RNvC7planted4main"),
            (8, "_RNvMC4sha2NtB2_6Sha2563new"),
        ],
    );
    let answer = scan("planted", &program, Limits::default());
    let text = answer["findings"]["cryptography"].to_string();
    assert!(text.contains("\"caller\":\"planted::main\""), "{answer}");
    assert!(text.contains("own-call"), "{answer}");
}

#[test]
fn rust_workspace_members_can_share_a_name_with_a_dependency() {
    let code = [0xe8, 3, 0, 0, 0, 0xc3, 0x90, 0x90, 0xc3];
    let symbols = [(0, "_RNvC6digest4seal"), (8, "_RNvMC4sha2NtB2_6Sha2563new")];
    for (source, own) in [
        ("digest/src/lib.rs", true),
        ("crates/digest/src/seal.rs", true),
        (r"crates\digest\src\lib.rs", true),
        ("vendor/digest/src/lib.rs", false),
        ("digest/src/lib.rs\0vendor/digest/src/lib.rs", false),
        ("digest/src/lib.rs\0third_party/digest/src/lib.rs", false),
        ("project/third_party/crates/digest/src/lib.rs", false),
        ("/home/user/project/digest/src/lib.rs", false),
        (
            "digest/src/lib.rs\0registry/digest-0.10.7/src/lib.rs",
            false,
        ),
    ] {
        let mut program = made::rust(&code, &symbols);
        program.push(0);
        program.extend(source.as_bytes());
        let answer = scan("app", &program, Limits::default());
        let findings = answer["findings"]["cryptography"].to_string();
        assert!(findings.contains("SHA-256"), "{source}: {answer}");
        assert_eq!(findings.contains("own-call"), own, "{source}: {answer}");
        assert_eq!(findings.contains("digest::seal"), own, "{source}: {answer}");
    }
}

#[test]
fn rust_workspace_digest_and_registry_digest_can_appear_together() {
    let code = [0xe8, 3, 0, 0, 0, 0xc3, 0x90, 0x90, 0xc3];
    let symbols = [(0, "_RNvC6digest4seal"), (8, "_RNvMC4sha2NtB2_6Sha2563new")];
    for (folder, own) in [
        ("crates/digest/src", true),
        ("digest/src", true),
        ("vendor/digest/src", false),
        ("registry/digest-0.11.3/src", false),
        ("crates/digest/src/../../vendor/digest/src", false),
        ("crates/other/src", false),
    ] {
        // DWARF 4, one directory and file. The first row covers digest::seal.
        let mut header = vec![1, 1, 1, 251, 14, 13, 0, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 1];
        header.extend(folder.as_bytes());
        header.extend(b"\0\0lib.rs\0\x01\0\0\0");
        let mut lines = vec![0, 0, 0, 0, 4, 0];
        lines.extend((header.len() as u32).to_le_bytes());
        lines.extend(header);
        lines.extend([0, 9, 2]); // set_address
        lines.extend(0x1000_u64.to_le_bytes());
        lines.extend([1, 2, 8, 0, 1, 1]); // copy, advance_pc, end_sequence
        let length = (lines.len() - 4) as u32;
        lines[..4].copy_from_slice(&length.to_le_bytes());
        let mut program = made::rust_section(&code, &symbols, b".debug_line", &lines);
        program.extend(b"\0crates/digest/src/lib.rs\0registry/digest-0.11.3/src/lib.rs");
        let answer = scan("app", &program, Limits::default());
        let findings = answer["findings"]["cryptography"].to_string();
        assert!(findings.contains("SHA-256"), "{folder}: {answer}");
        assert_eq!(findings.contains("own-call"), own, "{folder}: {answer}");
        assert_eq!(findings.contains("digest::seal"), own, "{folder}: {answer}");
    }
}

#[test]
fn many_functions_with_long_names_end_somewhere() {
    const COUNT: usize = 200_000;
    let name = long_name();
    let mut code = Vec::new();
    let mut symbols = vec![(0, "_RNvMC4sha2NtB2_6Sha2563new")];
    code.resize(16, 0xc3);
    for index in 0..COUNT {
        symbols.push((code.len() as u64, [&*name, "_RNvC7planted4main"][index % 2]));
        let distance = -(code.len() as i32 + 5);
        code.push(0xe8);
        code.extend(distance.to_le_bytes());
        code.extend([0xc3; 3]);
    }
    let said = is_cheap("program", &made::rust(&code, &symbols));
    assert!(said.contains("too much work"), "{said}");
}

/// One text among many that programs share, and which differ only at the end.
fn long_names(start: &str, piece: &str, end: &str) -> [String; 2] {
    ["a", "b"].map(|last| format!("{start}{}{last}{end}", piece.repeat(500_000)))
}

#[test]
fn many_symbols_of_rust_with_one_long_name_end_somewhere() {
    const COUNT: usize = 100_000;
    let code = vec![0xc3; COUNT];
    for (names, apart) in [
        // One that isn't a name of Rust, one that is, and many at one place.
        (long_names("_ZN", "1a", "X"), 1),
        (long_names("_ZN", "1a", "E"), 1),
        (long_names("_ZN", "xx", ""), 0),
    ] {
        let symbols: Vec<_> = (0..COUNT)
            .map(|index| ((index * apart) as u64, &*names[index % 2]))
            .collect();
        let mut program = made::rust(&code, &symbols);
        for padding in [0, 50 << 20] {
            program.resize(program.len() + padding, 0);
            let start = Instant::now();
            let answer = scan("program", &program, Limits::default());
            let took = start.elapsed();
            assert!(took < limit::seconds(20), "{took:?}");
            assert_eq!(state(&answer), "partial", "{answer}");
            assert!(!unread(&answer).contains("has no names"), "{answer}");
        }
    }
}

#[test]
fn many_symbols_with_a_name_that_has_no_end_end_somewhere() {
    const COUNT: usize = 300_000;
    let long = "x".repeat(4 << 20);
    let mut symbols = vec![(0, "_RNvC7planted4main")];
    symbols.resize(COUNT, (1, &*long));
    let mut program = made::rust(&[0xc3; 16], &symbols);
    // The zero behind it, which is the last of all names.
    let end = program.windows(9).rposition(|text| text == b"xxxxxxxx\0");
    program[end.unwrap() + 8] = b'x';
    for padding in [0, 50 << 20] {
        program.resize(program.len() + padding, 0);
        let start = Instant::now();
        let answer = scan("planted", &program, Limits::default());
        let took = start.elapsed();
        assert!(took < limit::seconds(20), "{took:?}");
        assert!(unread(&answer).contains("too much work"), "{answer}");
    }
}

#[test]
fn many_sections_with_one_long_name_end_somewhere() {
    const COUNT: usize = 65_000;
    let mut program = made::rust(&[0xc3; 16], &[(0, "_RNvC7planted4main")]);
    let number = |at: usize| u64::from_le_bytes(program[at..at + 8].try_into().unwrap());
    let old = number(40) as usize;
    let mut headers = program[old..].to_vec();
    // The last section has the names of all of them.
    let names = headers.len() - 64;
    let place = program.len() as u64;
    program.resize(program.len() + (8 << 20), b'x');
    program.push(0);
    let size = program.len() as u64 - place;
    headers[names + 24..names + 32].copy_from_slice(&place.to_le_bytes());
    headers[names + 32..names + 40].copy_from_slice(&size.to_le_bytes());
    for _ in 0..COUNT {
        headers.extend([0; 64]);
    }
    let start = program.len() as u64;
    program.extend(&headers);
    program[40..48].copy_from_slice(&start.to_le_bytes());
    program[60..62].copy_from_slice(&((headers.len() / 64) as u16).to_le_bytes());
    let start = Instant::now();
    let answer = scan("planted", &program, Limits::default());
    let took = start.elapsed();
    assert!(took < limit::seconds(20), "{took:?}");
    assert_eq!(state(&answer), "partial", "{answer}");
}

fn zlib(text: &str) -> Vec<u8> {
    let mut out = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    out.write_all(text.as_bytes()).unwrap();
    out.finish().unwrap()
}

#[test]
fn a_list_of_packages_doesnt_make_a_rust_program_read() {
    let symbols = [(0, "_RNvC7planted3rc4"), (8, "_RNvC7planted4main")];
    for list in [
        r#"{"packages":[]}"#,
        r#"{"packages":[{"name":"planted","source":"local"}]}"#,
    ] {
        let program = made::rust_with(&[0xc3; 16], &symbols, &zlib(list));
        let answer = scan("planted", &program, Limits::default());
        assert_eq!(state(&answer), "partial", "{answer}");
        assert!(unread(&answer).contains("has code of its own"), "{answer}");
    }
}

#[test]
fn code_in_c_of_a_program_with_rust_in_it_is_read() {
    for name in ["c-linux-names.zst", "c-windows-amd64.exe.zst"] {
        let mut program = built(name);
        let names = |answer: &Value| {
            let all = answer["findings"]["cryptography"].as_array().unwrap();
            let all = all.iter().map(|find| find["name"].to_string());
            all.collect::<Vec<_>>()
        };
        let alone = scan("planted", &program, Limits::default());
        program.extend(b"/library/core/src/\0");
        let answer = scan("planted", &program, Limits::default());
        assert!(!names(&alone).is_empty(), "{alone}");
        assert_eq!(names(&alone), names(&answer), "{answer}");
        assert!(unread(&answer).contains("has code of its own"), "{answer}");
    }
}

#[test]
fn programs_for_many_processors_are_not_left_out() {
    let clean = made::rust(&[0xc3; 16], &[]);
    let planted = made::rust(&[0xc3; 16], &[(0, "_ZN4sha26Sha2563newE")]);
    for count in [17, 33] {
        let size = planted.len().next_multiple_of(4096);
        let mut file = [0xcafe_babe_u32, count as u32]
            .map(u32::to_be_bytes)
            .concat();
        let all = (1..=count).map(|index| if index == count { &planted } else { &clean });
        for (index, part) in all.clone().enumerate() {
            let start = 4096 + index * size;
            let arch = [0x0100_0007, 3, start as u32, part.len() as u32, 12];
            file.extend(arch.map(u32::to_be_bytes).as_flattened());
        }
        for (index, part) in all.enumerate() {
            file.resize(4096 + index * size, 0);
            file.extend(part);
        }
        let answer = scan("planted", &file, Limits::default());
        // More than there are in any real file are not read, and that is said.
        assert_eq!(finds(&answer, "SHA-256"), count == 17, "{answer}");
        assert_ne!(state(&answer), "covered", "{answer}");
    }
}

#[test]
fn a_cipher_by_itself_is_told_beside_one_made_of_it() {
    let called = [
        "_ZN3des3Des3newE",
        "_ZN3des8TdesEde33newE",
        "_ZN8chacha208ChaCha203newE",
        "_ZN16chacha20poly130516ChaCha20Poly13053newE",
    ];
    let mut code = vec![0xc3; 64];
    let mut symbols: Vec<_> = (0..).step_by(16).zip(called).collect();
    symbols.push((64, "_ZN7planted4mainE"));
    for index in 0..called.len() {
        let distance = index as i32 * 16 - (code.len() as i32 + 5);
        code.push(0xe8);
        code.extend(distance.to_le_bytes());
    }
    let answer = scan("planted", &made::rust(&code, &symbols), Limits::default());
    let found = answer["findings"]["cryptography"].as_array().unwrap();
    let names: Vec<_> = found.iter().map(|f| f["name"].as_str().unwrap()).collect();
    for name in ["DES", "3DES", "ChaCha", "ChaCha20-Poly1305"] {
        assert!(names.contains(&name), "{name}: {names:?}");
    }
}

#[test]
fn names_in_a_rust_program_cant_change_how_a_text_is_shown() {
    let code = [0xe8, 3, 0, 0, 0, 0xc3, 0x90, 0x90, 0xc3];
    let symbols = [
        (0, "_ZN7planted18x$u202e$y$u2066$zz4mainE"),
        (8, "_ZN4sha26Sha2563newE"),
    ];
    let list = zlib("{\"packages\":[{\"name\":\"\u{202e}\\u001b[2J_crypto\"}]}");
    let program = made::rust_with(&code, &symbols, &list);
    let answer = scan("planted", &program, Limits::default()).to_string();
    assert!(answer.contains("own-call"), "{answer}");
    assert!(answer.contains("_crypto"), "{answer}");
    for letter in ['\u{202e}', '\u{2066}', '\u{1b}'] {
        assert!(!answer.contains(letter), "{answer}");
    }
}

#[test]
fn a_rust_program_with_one_of_go_in_it_is_read() {
    let code = [0xe8, 3, 0, 0, 0, 0xc3, 0x90, 0x90, 0xc3];
    let symbols = [(0, "_RNvC7planted4main"), (8, "_ZN4sha26Sha2563newE")];
    let mut program = made::rust(&code, &symbols);
    program.extend(b"\xff Go buildinf:");
    program.extend([0; 64]);
    let answer = scan("planted", &program, Limits::default());
    assert!(answer.to_string().contains("SHA-256"), "{answer}");
    assert!(
        unread(&answer).contains("has a Go program in it"),
        "{answer}"
    );
}

#[test]
fn incidental_openssh_text_in_a_native_program_is_not_a_release() {
    let code = [0xc3];
    let symbols = [(0, "_RNvC7planted4main")];
    let mut bytes = made::rust(&code, &symbols);
    bytes.extend_from_slice(b"\0OpenSSH_10.0p2\0");
    let answer = scan("ssh", &bytes, Limits::default());
    assert!(
        !answer.to_string().contains("offers by default"),
        "{answer}"
    );
}

#[test]
fn many_ssh_release_markers_do_not_take_long() {
    let code = [0xc3];
    let symbols = [(0, "_RNvC7planted4main")];
    let mut bytes = made::rust(&code, &symbols);
    bytes.extend_from_slice(b"\0SSH-%d.%d-%s%s%s\r\n\0");
    bytes.extend_from_slice(&b"\0OpenSSH_10.0p2xxxxxxxxxxxxxxxxxxxxxxxxxxxx".repeat(250_000));
    is_cheap("ssh", &bytes);
}

#[test]
fn many_source_files_in_a_rust_program_end_somewhere() {
    let mut files = b"/library/core/src/".to_vec();
    for index in 0..1_000_000 {
        files.extend(format!("/a{index}-1.0.0/src/a{index}.rs").bytes());
    }
    is_cheap("program", &made::rust(&files, &[]));
    is_cheap("program", &made::rust(&b"/src/".repeat(4 << 20), &[]));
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
fn a_country_is_not_a_kind_of_key() {
    // Asks for a kind of key that is only known when it runs, so that the names in
    // the same archive are told as what it can be.
    let mut open = made::Class::default();
    let kind = "(Ljava/lang/String;)V";
    let mut code = vec![0x2a];
    code.extend(open.call("java/security/KeyPairGenerator", "getInstance", kind));
    code.push(0xb1);
    let open = open.build_with("a/Open", kind, 4, &[], &[code]);
    let names = |texts: &str| {
        let mut class = made::Class::default();
        let mut code = Vec::new();
        for text in texts.split(' ') {
            code.extend(class.load(text));
            code.push(0x57);
        }
        code.push(0xb1);
        class.build("a/Names", &[code])
    };
    let countries = "US FR BG SI HR BA DE JP RU TW EE LV AZ LT UZ LK PH BY UA MD PE BO CL PY";
    for (texts, expected) in [
        (format!("{countries} EC"), false),
        (format!("{countries} RSA"), true),
        ("RSA DSA DH EC".to_owned(), true),
    ] {
        let jar = zip(&[("a/Open.class", &open), ("a/Names.class", &names(&texts))]);
        let answer = scan("a.jar", &jar, Limits::default());
        let name = texts.rsplit(' ').next().unwrap();
        assert_eq!(finds(&answer, name), expected, "{texts}: {answer}");
        // What it chooses isn't known either way.
        assert!(unread(&answer).contains("chosen when it runs"), "{answer}");
    }
}

/// The answer for one file of Java in a checkout.
fn java_source(text: &str) -> Value {
    let mut detector = Cryptography::of_source([]);
    let detectors: &mut [&mut dyn Detector] = &mut [&mut detector];
    walk::bytes(text.as_bytes(), "A.java", detectors, Limits::default())
}

/// The names of what is used, and not only named.
fn used(answer: &Value) -> Vec<String> {
    let all = answer["findings"]["cryptography"].as_array().unwrap();
    all.iter()
        .filter(|finding| {
            let mut places = finding["occurrences"].as_array().unwrap().iter();
            places.any(|place| place["evidence"] != "library-name")
        })
        .map(|finding| finding["name"].as_str().unwrap().to_owned())
        .collect()
}

/// `import okhttp3.*` doesn't say which names are from there.
#[test]
fn what_connects_is_known_by_an_import_of_its_whole_package() {
    for (package, call) in [
        ("okhttp3", "new Request.Builder().url(ADDRESS).build()"),
        (
            "okhttp3",
            "new Request.Builder().url(HttpUrl.parse(ADDRESS)).build()",
        ),
        ("retrofit2", "new Retrofit.Builder().baseUrl(ADDRESS)"),
        ("org.apache.http.client.methods", "new HttpGet(ADDRESS)"),
        (
            "com.android.volley.toolbox",
            "new StringRequest(ADDRESS, a, b)",
        ),
        ("org.jsoup", "Jsoup.connect(ADDRESS)"),
        (
            "org.springframework.web.client",
            "new RestTemplate().getForObject(ADDRESS, a)",
        ),
        ("java.net", "new URL(ADDRESS).openStream()"),
    ] {
        let java = |address: &str| {
            java_source(&format!(
                "package a; import {package}.*;\nclass A {{ Object f(Object a, Object b, String u) \
                 {{ return {}; }} }}",
                call.replace("ADDRESS", address)
            ))
        };
        let answer = java("\"https://example.com\"");
        assert_eq!(used(&answer), ["TLS"], "{package} {call}: {answer}");
        assert!(used(&java("\"http://example.com\"")).is_empty(), "{call}");
        assert_eq!(state(&java("u")), "partial", "{call}");
    }
}

/// The answer for one file of Kotlin in a checkout.
fn kotlin_source(text: &str) -> Value {
    let mut detector = Cryptography::of_source([]);
    let detectors: &mut [&mut dyn Detector] = &mut [&mut detector];
    walk::bytes(text.as_bytes(), "A.kt", detectors, Limits::default())
}

/// A checkout with two files.
fn two_sources(name: &str, own: &str, other: &str) -> Value {
    let root = folder(name);
    for (name, text) in [("a", own), ("z", other)] {
        fs::write(root.join(name).with_extension("kt"), text).unwrap();
    }
    let mut detector = Cryptography::of_source([]);
    let detectors: &mut [&mut dyn Detector] = &mut [&mut detector];
    let answer = walk::artifact(&root, "a", detectors, Limits::default());
    fs::remove_dir_all(root).unwrap();
    answer
}

#[test]
fn kotlin_source_is_read_as_kotlin_reads_it() {
    let program = |members: &str| {
        let imports = "import java.security.*\nimport javax.crypto.*";
        let answer = kotlin_source(&format!("package a\n{imports}\n{members}\n"));
        (used(&answer), state(&answer).to_owned())
    };
    let get = |name: &str| format!("fun f() = MessageDigest.getInstance({name})\n");
    let is = |name: &str| (vec![name.to_owned()], "covered".to_owned());
    for (name, others, found) in [
        (r#""MD5""#, "", "MD5"),
        (r#""""MD5""""#, "", "MD5"),
        (r#""\u004dD5""#, "", "MD5"),
        (r#""SHA-${128 * 2}""#, "", "SHA-256"),
        (r#""${"SHA"}-$n""#, "const val n = 1", "SHA-1"),
        (r#"("SHA-" + 256) as String"#, "", "SHA-256"),
        ("A.N", r#"object A { const val N = "MD5" }"#, "MD5"),
        (
            "A.N",
            r#"class A { companion object { val N = "MD5" } }"#,
            "MD5",
        ),
        ("`a name`", r#"val `a name` = "MD5""#, "MD5"),
        ("n", r#"val n get() = "MD5""#, "MD5"),
        ("n", r#"val n: String by lazy { "MD5" }"#, "MD5"),
        (
            "A().n",
            r#"class A { val n: String; init { n = "MD5" } }"#,
            "MD5",
        ),
        ("n()", r#"fun n(a: String = "MD5") = a"#, "MD5"),
        (
            r#"n(b = "MD5", a = "x")"#,
            "fun n(a: String, b: String) = b",
            "MD5",
        ),
        ("1.n", r#"val Int.n: String get() = "MD5""#, "MD5"),
        (r#""256".n()"#, r#"fun String.n() = "SHA-$this""#, "SHA-256"),
        (
            "A.B.n",
            r#"enum class A(val n: String) { B("MD5") }"#,
            "MD5",
        ),
        (
            "a.n",
            "val a: A = B()\ninterface A { val n: String }\n\
             class B : A { override val n = \"MD5\" }",
            "MD5",
        ),
        (r#"listOf("MD5").first()"#, "", "MD5"),
        (r#""md5".let { it.uppercase() }"#, "", "MD5"),
        (r#"if (a) "MD5" else return"#, "val a = 1 < 2", "MD5"),
        (
            "when (a) {\n is Int -> \"MD5\"\n else -> throw E() }",
            "val a = 1",
            "MD5",
        ),
        (r#"try { "MD5" } finally { }"#, "", "MD5"),
        (r#"null ?: "MD5""#, "", "MD5"),
    ] {
        let members = get(name) + others;
        assert_eq!(program(&members), is(found), "{members}");
    }
    for members in [
        "typealias Sum = MessageDigest\nval a = Sum.getInstance(\"MD5\")",
        // The end of a line ends what is on it, but not in brackets.
        "fun f() {\n val a = 1\n -a\n (a\n + 1)\n MessageDigest\n .getInstance(\"MD5\") }",
        "fun f(a: List<Map<Int, Int>>, b: Int) =\n if (b < 1 && b > 0) a else\n \
         MessageDigest.getInstance(\"MD5\")",
        "class A : B by b { fun f() = MessageDigest.getInstance(\"MD5\") }",
        "val a = MessageDigest::class\nval b = run { MessageDigest.getInstance(\"MD5\") }",
        // The object has a name of its own.
        "fun f(n: String) = object { val n = \"MD5\"\n fun g() = MessageDigest.getInstance(n) }",
    ] {
        assert_eq!(program(members), is("MD5"), "{members}");
    }
    // None of these calls it.
    for members in [
        r#"// MessageDigest.getInstance("MD5")"#,
        r#"/* /* */ MessageDigest.getInstance("MD5") */"#,
        r#"val a = "MessageDigest.getInstance(\"MD5\")""#,
        r#"object MessageDigest { fun getInstance(n: String) = n }
            fun f() = MessageDigest.getInstance("MD5")"#,
    ] {
        assert!(program(members).0.is_empty(), "{members}");
    }
    // What can't be told is said.
    for name in [
        r#"System.getenv("N")"#,
        "n",
        r#"names.get("MD5")"#,
        "n.filter { it > 'a' }",
        r#""SHA-%d".format(1)"#,
    ] {
        let members = get(name) + "lateinit var n: String\nval names = other()";
        assert_eq!(program(&members).1, "partial", "{members}");
    }
    // It is handed on, with a name or without.
    for (members, found) in [
        (r#"val a = "MD5".let(MessageDigest::getInstance)"#, "MD5"),
        (
            r#"val a = cache.getOrPut("MD5", MessageDigest::getInstance)"#,
            "MD5",
        ),
    ] {
        let found = (vec![found.to_owned()], "partial".to_owned());
        assert_eq!(program(members), found, "{members}");
    }
    let keys = "const val BITS = 1024 * 3\nfun f() = \
        KeyPairGenerator.getInstance(\"RSA\").apply { initialize(BITS) }";
    assert_eq!(program(keys), is("RSA-3072"));
}

/// What Kotlin adds to Java's ways to connect.
#[test]
fn an_https_address_in_kotlin_is_tls() {
    let imports = "import io.ktor.client.*\nimport io.ktor.client.request.*\n\
                   import io.ktor.client.plugins.*\nimport io.ktor.client.plugins.websocket.*\n\
                   import okhttp3.*\nimport okhttp3.HttpUrl.Companion.toHttpUrl\n\
                   import retrofit2.Retrofit\nimport java.net.URL\n\
                   const val BASE = \"https://example.com\"";
    let program = |code: &str| {
        let answer = kotlin_source(&format!(
            "package a\n{imports}\nclass A(private val client: HttpClient) {{\n\
             suspend fun f(u: String, id: Int) = {code} }}"
        ));
        let state = state(&answer).to_owned();
        (used(&answer).contains(&"TLS".to_owned()), state)
    };
    for code in [
        r#"client.get("https://example.com/a")"#,
        r#"client.get("$BASE/a/$id") { header("a", "b") }"#,
        r#"client.post(urlString = "https://example.com") { setBody("x") }"#,
        r#"client.get { url("https://example.com") }"#,
        r#"client.prepareGet("https://example.com").execute { }"#,
        r#"client.webSocket("wss://example.com") { }"#,
        r#"client.wss(host = "example.com") { }"#,
        r#"client.config { defaultRequest { url("https://example.com") } }"#,
        r#"HttpClient().use { it.get("https://example.com") }"#,
        r#"Request.Builder().url("https://example.com".toHttpUrl()).build()"#,
        r#"Request.Builder().url(BASE.toHttpUrl().newBuilder().addPathSegment("a").build())"#,
        r#"Retrofit.Builder().baseUrl(BASE.toHttpUrl()).build()"#,
        r#"URL("https://example.com").readText()"#,
        r#"URL("https://example.com").readBytes()"#,
    ] {
        assert_eq!(program(code), (true, "covered".into()), "{code}");
    }
    for code in [
        r#"client.get("http://example.com/a")"#,
        r#"client.webSocket("ws://example.com") { }"#,
        r#"client.get { url("http://example.com") }"#,
        r#"URL("http://example.com").readText()"#,
        r#"client.get("http://example.com").headers.get("Accept")"#,
        r#"listOf(1).get(0)"#,
    ] {
        assert_eq!(program(code), (false, "covered".into()), "{code}");
    }
    for code in [
        "client.get(u)",
        r#"client.get(System.getenv("A"))"#,
        "client.get { host = u }",
        "client.webSocket(host = u) { }",
        "client.get { url(u) }",
        "URL(u).readText()",
    ] {
        assert_eq!(program(code), (false, "partial".into()), "{code}");
    }
    // Without the import it is somebody else's.
    let other = kotlin_source("package a\nfun f(c: Cache) = c.get(\"https://example.com\")");
    assert_eq!((used(&other).len(), state(&other)), (0, "covered"));
}

/// What a file declares for another type, or by the same name, says nothing of a
/// class of the platform.
#[test]
fn extensions_hide_no_call_in_kotlin() {
    let imports = "import java.security.*\nimport javax.crypto.*\n\
                   import org.apache.commons.codec.digest.DigestUtils\n";
    let get = "fun f() = MessageDigest.getInstance(\"MD5\")";
    for (own, call, found) in [
        ("fun String.getInstance(n: String) = n", get, "MD5"),
        ("fun Int.getInstance(n: String) = n", get, "MD5"),
        ("fun Any.getInstance(n: String) = n", get, "MD5"),
        ("fun <T> T.getInstance(n: String) = n", get, "MD5"),
        ("fun MessageDigest.getInstance(n: String) = n", get, "MD5"),
        ("class Pool\nfun Pool.getInstance(n: String) = n", get, "MD5"),
        ("class Pool { companion object }\nfun Pool.Companion.getInstance(n: String) = n", get, "MD5"),
        ("fun getInstance(n: String) = n", "fun f() = MessageDigest.run { getInstance(\"MD5\") }", "MD5"),
        ("fun ByteArray.md5Hex(b: ByteArray) = \"\"", "fun f(b: ByteArray) = DigestUtils.md5Hex(b)", "MD5"),
        ("fun DigestUtils(n: Int) = 1", "fun f() = DigestUtils(\"MD5\")", "MD5"),
        (
            "fun String.initialize(n: Int) = n\nfun initialize(n: Int) = n",
            "fun f() = KeyPairGenerator.getInstance(\"RSA\").apply { initialize(1024) }",
            "RSA-1024",
        ),
        // These are what is called.
        (
            "object Pool\nfun Pool.getInstance(n: String) = MessageDigest.getInstance(n)",
            "fun f() = Pool.getInstance(\"MD5\")",
            "MD5",
        ),
        (
            "open class Base\nclass Pool : Base()\nfun Base.of(n: String) = MessageDigest.getInstance(n)",
            "fun f() = Pool().of(\"MD5\")",
            "MD5",
        ),
        (
            "class Pool { companion object }\nfun Pool.Companion.of(n: String) = MessageDigest.getInstance(n)",
            "fun f() = Pool.of(\"MD5\")",
            "MD5",
        ),
        (
            "fun String.of() = MessageDigest.getInstance(this)",
            "fun f() = \"MD5\".of()",
            "MD5",
        ),
    ] {
        let text = format!("package a\n{imports}{call}\n");
        let answer = kotlin_source(&format!("{text}{own}\n"));
        assert_eq!(used(&answer), [found], "{own}\n{call}: {answer}");
        let other = format!("package z\n{imports}{own}\n");
        let text = text.replacen("package a\n", "package a\nimport z.*\n", 1);
        let answer = two_sources("extensions", &text, &other);
        assert_eq!(used(&answer), [found], "{own}\n{call} in two files: {answer}");
    }
}

#[test]
fn an_import_by_its_name_goes_first_in_kotlin() {
    let own = "fun getInstance(n: String) = n\nfun md(n: String) = n\n";
    for (import, code, found) in [
        (
            "java.security.MessageDigest.getInstance",
            "fun f() = getInstance(\"MD5\")",
            &["MD5"][..],
        ),
        (
            "java.security.MessageDigest.getInstance as md",
            "fun f() = md(\"MD5\")",
            &["MD5"],
        ),
        // What a class has itself goes before it, and what the package has before
        // all that something else has.
        (
            "java.security.MessageDigest.getInstance",
            "class A { fun getInstance(n: String) = n\nfun f() = getInstance(\"MD5\") }",
            &[],
        ),
        (
            "java.security.MessageDigest.*",
            "fun f() = getInstance(\"MD5\")",
            &[],
        ),
    ] {
        let text = format!("package a\nimport {import}\n{code}\n");
        let answer = kotlin_source(&format!("{text}{own}"));
        assert_eq!(used(&answer), found, "{import}\n{code}: {answer}");
        let answer = two_sources("imports", &text, &format!("package a\n{own}"));
        assert_eq!(
            used(&answer),
            found,
            "{import}\n{code} in two files: {answer}"
        );
    }
    // One that doesn't take what is given isn't the one that is called.
    let digest = "import java.security.MessageDigest.getInstance";
    let two = "fun getInstance(n: String, m: Int) = n";
    let call = "fun f() = getInstance(\"MD5\")";
    let handed = "fun f() = listOf(\"MD5\").map(::getInstance)";
    let one = "fun getInstance(n: String) = n";
    for (code, other) in [
        (format!("{call}\n{two}"), ""),
        (call.to_owned(), two),
        (format!("class A {{ {two}\n{call} }}"), ""),
        (format!("fun f() = java.security.MessageDigest::class.run {{ getInstance(\"MD5\") }}\n{two}"), ""),
        // Without a call.
        (handed.to_owned(), ""),
        (handed.to_owned(), one),
        (format!("{handed}\n{one}"), ""),
        ("fun f() = listOf(\"MD5\").map(::md)".to_owned(), "fun md(n: String) = n"),
    ] {
        let import = if code.contains("::md") { format!("{digest} as md") } else { digest.to_owned() };
        let text = format!("package a\n{import}\n{code}\n");
        let answer = two_sources("overloads", &text, &format!("package a\n{other}\n"));
        assert_eq!(used(&answer), ["MD5"], "{text}{other}: {answer}");
    }
    // Of several with the name, any can be meant.
    let (calendar, digest) = (
        "import java.util.Calendar.getInstance",
        "import java.security.MessageDigest.getInstance",
    );
    for (imports, name) in [
        (format!("{calendar}\n{digest}"), "getInstance"),
        (format!("{digest}\n{calendar}"), "getInstance"),
        (format!("{calendar} as gi\n{digest} as gi"), "gi"),
        (
            "import java.security.MessageDigest.*".to_owned(),
            "getInstance",
        ),
        (
            format!("import java.util.*\nimport javax.crypto.Cipher.getInstance\n{digest}"),
            "getInstance",
        ),
    ] {
        let answer = kotlin_source(&format!(
            "{imports}\nfun f() = listOf(\"MD5\").map(::{name})\n"
        ));
        assert_eq!(used(&answer), ["MD5"], "{imports}: {answer}");
    }
    // What makes an object is a function too.
    for (import, name) in [
        ("DigestUtils", "DigestUtils"),
        ("DigestUtils as D", "D"),
        ("*", "DigestUtils"),
    ] {
        let answer = kotlin_source(&format!(
            "import org.apache.commons.codec.digest.{import}\nfun f() = listOf(\"MD5\").map(::{name})\n"
        ));
        assert_eq!(used(&answer), ["MD5"], "{import}: {answer}");
    }
}

/// What is looked up in a file for another one is looked up again for the file itself,
/// if there was no more budget for all of it.
#[test]
fn each_kotlin_file_has_all_that_it_imports() {
    let imports: String = (0..10_000)
        .map(|at| format!("import z{at}.W{at}\n"))
        .collect();
    let long = "q".repeat(100);
    let own: String = (0..3_000)
        .map(|at| format!("import p{at}.{long}.Z{at}\n"))
        .collect();
    let own = format!(
        "package a\n{own}import javax.crypto.Cipher.getInstance\n\
         typealias T = Zzz\nfun g() = getInstance(\"DES\")\n"
    );
    for count in (600..=1_000).step_by(50) {
        let classes: String = (0..count)
            .map(|at| format!("open class C{at} : U{at}()\n"))
            .collect();
        let other = format!("package a\n{imports}{classes}class K : T()\n");
        let answer = two_sources("budgets", &other, &own);
        assert_eq!(used(&answer), ["DES-ECB"], "{count}");
    }
}

#[test]
fn another_file_can_name_the_type_of_a_function_in_kotlin() {
    let long: String = (1..40)
        .map(|at| format!("typealias A{} = A{at}\n", at + 1))
        .collect();
    let long =
        format!("package z\nimport javax.net.ssl.*\ntypealias A1 = HostnameVerifier\n{long}");
    for (other, code, is_off) in [
        (
            "package z\ntypealias Hv = javax.net.ssl.HostnameVerifier",
            "Hv { _, _ -> true }",
            true,
        ),
        (
            "package z\nimport javax.net.ssl.*\ntypealias Hv = HostnameVerifier",
            "Hv { _, _ -> true }",
            true,
        ),
        (
            "package z\nimport javax.net.ssl.*\ntypealias Hv = HostnameVerifier",
            "Hv { a, _ -> a == b }",
            false,
        ),
        (
            "package z\ntypealias Hv = java.util.function.BiPredicate<Int, Int>",
            "Hv { _, _ -> true }",
            false,
        ),
        (
            "package z\nfun Hv(a: (Int, Int) -> Boolean) = a",
            "Hv { _, _ -> true }",
            false,
        ),
        (&long, "A40 { _, _ -> true }", true),
        (
            "package z\ntypealias Hv = javax.net.ssl.HostnameVerifier",
            "Hv({ _, _ -> true })",
            true,
        ),
        (
            "package z\ntypealias Hv = javax.net.ssl.SSLSession",
            "object : A() { override fun verify(a: String, b: Hv) = true }",
            true,
        ),
        (
            "package z\ntypealias Hv = javax.net.ssl.SSLSession",
            "object : A() { override fun verify(a: String, b: Hv) = a == b.peerHost }",
            false,
        ),
        (
            "package z\nclass Hv",
            "object : A() { override fun verify(a: String, b: Hv) = true }",
            false,
        ),
    ] {
        let answer = two_sources(
            "named",
            &format!("package a\nimport z.*\nfun f(b: String) = {code}\n"),
            other,
        );
        let expected: &[&str] = if is_off { &["TLS"] } else { &[] };
        assert_eq!(used(&answer), expected, "{other}\n{code}: {answer}");
        assert_eq!(
            answer
                .to_string()
                .contains("\"certificate_check\":\"hostname-off\""),
            is_off,
            "{answer}"
        );
    }
}

/// A line can end with a `\r` alone, and a comment with it.
#[test]
fn a_comment_hides_no_code_behind_the_end_of_its_line() {
    for end in ["\n", "\r\n", "\r"] {
        let kotlin = format!(
            "// a{end}fun f() =\n // b{end} java.security.MessageDigest.getInstance(\"MD5\")"
        );
        let java = format!(
            "// a{end}class A {{ Object f() {{ // b{end} \n\
             return java.security.MessageDigest.getInstance(\"MD5\"); }} }}"
        );
        for answer in [kotlin_source(&kotlin), java_source(&java)] {
            assert_eq!(used(&answer), ["MD5"], "{end:?}");
            let place = &answer["findings"]["cryptography"][0]["occurrences"][0];
            assert_eq!(place["line"], 4, "{end:?}");
        }
    }
}

/// Letters that nobody sees can hide a text in a name.
#[test]
fn what_nobody_sees_in_a_name_is_told() {
    let name = "f\u{200b}\u{2060}\u{ad}\u{180e}\u{e0041}\u{3164}\u{fe00}\u{34f}\u{2800}i";
    let kotlin = format!("fun `{name}`() = java.security.MessageDigest.getInstance(\"MD5\")");
    let java = format!(
        "class A {{ Object {name}() {{ return java.security.MessageDigest.getInstance(\"MD5\"); }} }}"
    );
    for answer in [kotlin_source(&kotlin), java_source(&java)] {
        let place = &answer["findings"]["cryptography"][0]["occurrences"][0];
        let caller = place["caller"].as_str().unwrap();
        assert!(caller.is_ascii() && caller.contains("u{e0041}"), "{caller}");
    }
}

/// What a library that isn't in the checkout does, as in `Known.java`.
#[test]
fn known_libraries_are_known_in_kotlin_too() {
    let digest = "org.apache.commons.codec.digest";
    for (import, value, found) in [
        ("*", "DigestUtils.md5Hex(b)", "MD5"),
        ("DigestUtils as D", "D.md5Hex(b)", "MD5"),
        ("DigestUtils.md5Hex", "md5Hex(b)", "MD5"),
        ("DigestUtils.md5Hex as m", "m(b)", "MD5"),
        ("DigestUtils", "DigestUtils(\"SHA3-512\")", "SHA3-512"),
        ("DigestUtils", "b.let(DigestUtils::md5Hex)", "MD5"),
        ("DigestUtils.md5Hex as m", "b.let(::m)", "MD5"),
        ("*", "HmacUtils(HmacAlgorithms.HMAC_MD5, b)", "HMAC-MD5"),
        ("HmacAlgorithms", "HmacAlgorithms.HMAC_MD5", "HMAC-MD5"),
        ("HmacAlgorithms.HMAC_MD5", "HMAC_MD5", "HMAC-MD5"),
        ("HmacAlgorithms.HMAC_MD5 as mac", "mac", "HMAC-MD5"),
        (
            "HmacAlgorithms",
            "when (b) { HmacAlgorithms.HMAC_MD5 -> 1; else -> 0 }",
            "HMAC-MD5",
        ),
    ] {
        let text = format!("import {digest}.{import}\nfun f(b: Any) = {value}\n");
        let answer = kotlin_source(&text);
        assert_eq!(used(&answer), [found], "{text}");
        // All of a package can have more in it than is known.
        let whole = if import == "*" { "partial" } else { "covered" };
        assert_eq!(state(&answer), whole, "{text}: {answer}");
        // One's own has only the same name.
        let own = kotlin_source(&text.replace(digest, "org.shop"));
        assert!(used(&own).is_empty(), "{own}");
    }
    let text = "import java.security.MessageDigest.getInstance as get\nfun f() = get(\"MD5\")";
    assert_eq!(used(&kotlin_source(text)), ["MD5"]);
    let text = format!(
        "import {digest}.*\nclass A : DigestUtils(\"MD5\")\nfun f(b: Any) = Md5Crypt.md5Crypt(b)"
    );
    assert_eq!(state(&kotlin_source(&text)), "partial");
}

#[test]
fn a_method_that_source_looks_up_in_any_way_is_not_silent() {
    let (chosen, looked) = ("an algorithm is chosen", "looks up a method by a name");
    for (java, kotlin, says) in [
        (
            r#"Class.forName("javax.crypto." + n).getMethod(n, String.class)"#,
            r#"Class.forName("javax.crypto.$n").getMethod(n, String::class.java)"#,
            chosen,
        ),
        (
            "Cipher.class.getMethods()",
            "Cipher::class.java.methods",
            chosen,
        ),
        (
            r#"Class.forName("javax.crypto.Cipher").getDeclaredMethods()"#,
            r#"Class.forName("javax.crypto.Cipher").declaredMethods"#,
            chosen,
        ),
        (
            r#"Class.forName(n).getMethod("getInstance", String.class)"#,
            r#"Class.forName(n).getMethod("getInstance", String::class.java)"#,
            chosen,
        ),
        (
            "Class.forName(n).getMethod(n, String.class)",
            "Class.forName(n).getMethod(n, String::class.java)",
            looked,
        ),
        ("getClass().getMethods()", "javaClass.getMethods()", looked),
        // These can't be one.
        (
            r#"Class.forName(n).getMethod("toString", String.class)"#,
            r#"Class.forName(n).getMethod("toString", String::class.java)"#,
            "null",
        ),
        (
            "A.class.getMethod(n, String.class)",
            "A::class.java.methods",
            "null",
        ),
        ("other.getMethods()", "other.methods", "null"),
        ("request.getMethod()", "request.getMethod()", "null"),
        (
            "Class.forName(n).getMethod(n)",
            "Class.forName(n).getMethod(n)",
            "null",
        ),
    ] {
        let java = format!(
            "package a; import javax.crypto.*;\nclass A {{ Object f(String n) \
             throws Exception {{ return {java}; }} }}"
        );
        let kotlin =
            format!("package a\nimport javax.crypto.*\nclass A {{ fun f(n: String) = {kotlin} }}");
        for (answer, text) in [(java_source(&java), java), (kotlin_source(&kotlin), kotlin)] {
            let said = unread(&answer);
            assert!(said.contains(says), "{text}: {said}");
        }
    }
}

#[test]
fn keys_in_androids_store_are_told_in_source() {
    let answer = |kind: &str, set: &str| {
        let answer = kotlin_source(&format!(
            "import android.security.keystore.*\n\
             import android.security.keystore.KeyProperties.BLOCK_MODE_ECB\n\
             import javax.crypto.KeyGenerator\n\
             import java.security.KeyPairGenerator\n\
             fun f() {{\n\
             val spec = KeyGenParameterSpec.Builder(\"a\", 3){set}.build()\n\
             val keys = {kind}, \"AndroidKeyStore\")\n\
             keys.init(spec) }}"
        ));
        (used(&answer), state(&answer).to_owned())
    };
    let aes = "KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES";
    let modes = ".setBlockModes(KeyProperties.BLOCK_MODE_GCM).setKeySize(256)";
    let is = |names: &[&str]| {
        let names = names.iter().map(|name| (*name).to_owned()).collect();
        (names, "covered".to_owned())
    };
    assert_eq!(answer(aes, modes), is(&["AES-256", "AES-GCM-256"]));
    // It goes to each generator that gets it, and `make` says nothing of its own.
    let ecb = ".setBlockModes(BLOCK_MODE_ECB)";
    let both = "1\nval pair = KeyPairGenerator.getInstance(\"RSA\")\n\
                pair.initialize(spec)\nval keys = KeyGenerator.getInstance(\"AES\"";
    assert_eq!(answer(both, ecb), is(&["AES", "AES-ECB", "RSA"]));
    let (names, state) = answer("other.make(\"AES\"", ecb);
    assert_eq!((names, &*state), (Vec::new(), "partial"));
    // The mode of a pair of keys says nothing.
    let pair = "KeyPairGenerator.getInstance(\"RSA\"";
    let modes = ".setBlockModes(BLOCK_MODE_ECB).setKeySize(2048)";
    let said = answer(&pair.replace("keys.init", "keys.initialize"), modes);
    assert_eq!(said, is(&["RSA-2048"]));
}

#[test]
fn broken_kotlin_source_is_not_said_to_be_read() {
    for text in [
        "class A { /*",
        "/* /* */",
        "val a = \"",
        "val a = \"${\"",
        "val a = \"\"\"",
        "fun f() { a( } }",
        "fun f() { val }",
        "class A { } }",
        "val `a = 1",
    ] {
        let answer = kotlin_source(text);
        assert_eq!(state(&answer), "not-covered", "{text}");
    }
    // Nothing breaks it, wherever the file ends.
    let whole = include_str!("corpus/src/joined/kotlin/src/main/kotlin/com/example/shop/Auth.kt");
    for end in (0..whole.len()).step_by(5) {
        let said = unread(&kotlin_source(&whole[..end]));
        assert!(!said.contains("broke this tool"), "{end}: {said}");
    }
}

#[test]
fn kotlin_syntax_that_never_ends_does() {
    let body = |body: &str| format!("fun f() {{\n{body}\n}}\n");
    let pairs = |open: &str, close: &str| open.repeat(100_000) + &close.repeat(100_000);
    for (name, text) in [
        ("signs.kt", ";".repeat(40 << 20)),
        ("comments.kt", "/*".repeat(20 << 20)),
        ("deep.kt", body(&"(".repeat(1 << 20))),
        ("calls.kt", body(&pairs("a(", ")"))),
        ("with.kt", body(&pairs("with(", ") { }"))),
        ("blocks.kt", body(&pairs("run { ", "}"))),
        ("classes.kt", pairs("class A { ", "}")),
        ("texts.kt", body(&pairs("\"${", "}\""))),
        ("chain.kt", body(&format!("a{}", ".a()".repeat(500_000)))),
        ("path.kt", body(&format!("A{}()", ".A".repeat(500_000)))),
        ("less.kt", body(&format!("a{}", " < a".repeat(500_000)))),
        ("types.kt", format!("val a: a{}", "<a".repeat(500_000))),
        (
            "arrays.kt",
            format!("val a: {}a{}", "Array<".repeat(90), ">".repeat(90)),
        ),
        ("on.kt", format!("fun a{}() = 1", ".a".repeat(500_000))),
        ("ons.kt", "fun a<b<c<d>>>.e() = 1\n".repeat(200_000)),
        ("else.kt", body(&"if (a) b else ".repeat(200_000))),
        ("names.kt", body(&"{ a, ".repeat(200_000))),
        ("lambdas.kt", body(&"{ a -> ".repeat(100_000))),
        ("infix.kt", body(&"a b ".repeat(500_000))),
        ("sum.kt", format!("val k = 1{}", " + 1".repeat(1 << 20))),
        ("marks.kt", "@a(1) ".repeat(500_000)),
        ("setters.kt", "val a = 1\nprivate ".repeat(200_000)),
    ] {
        is_cheap_source(name, text.as_bytes());
    }
}

#[test]
fn kotlin_names_that_lead_everywhere_end_somewhere() {
    let many =
        |count: usize, one: &dyn Fn(usize) -> String| -> String { (0..count).map(one).collect() };
    let get = |name: &str| format!("java.security.MessageDigest.getInstance({name})\n");
    let next = |start: &str, value: &dyn Fn(usize) -> String| {
        many(20_000, &|index| {
            format!("{start}{} = {}\n", index + 1, value(index))
        })
    };
    let first = "val a0 = \"MD5\"\n";
    let calls = "fun f() {\n".to_owned() + &get("a20000").repeat(2_000) + "}\n";
    for (name, text) in [
        // Types that are only known from what is before.
        (
            "values.kt",
            first.to_owned() + &next("val a", &|index| format!("a{index}")) + &calls,
        ),
        (
            "sums.kt",
            first.to_owned() + &next("val a", &|index| format!("\"$a{index}$a{index}\"")) + &calls,
        ),
        (
            "getters.kt",
            first.to_owned()
                + &many(20_000, &|index| {
                    format!("val a{} get() = a{index}\n", index + 1)
                })
                + &calls,
        ),
        (
            "aliases.kt",
            many(20_000, &|index| {
                format!("typealias A{index} = A{}\n", index + 1)
            }) + "typealias A20000 = A0\n"
                + &many(20_000, &|index| format!("val a{index}: A{index} = b\n")),
        ),
        (
            "companions.kt",
            many(20_000, &|index| {
                format!(
                    "class A{index} : A{}() {{ companion object : A{index}() }}\n",
                    index + 1
                )
            }) + &many(5_000, &|index| format!("val b{index} = A{index}.b\n")),
        ),
        (
            "extensions.kt",
            many(20_000, &|index| {
                format!("fun A{index}.g(a: String, b: Int) = a\n")
            }) + "fun f() {\n"
                + &"x.g(\"MD5\", 1)\n".repeat(20_000)
                + "}\n",
        ),
        (
            "named.kt",
            many(20_000, &|index| {
                format!("class A{index} {{ fun g(a: String, b: Int) = a }}\n")
            }) + "fun f() {\n"
                + &"x.y().g(b = 1, a = \"MD5\")\n".repeat(20_000)
                + "}\n",
        ),
        (
            "handles.kt",
            format!(
                "fun f() = a({})",
                "java.security.MessageDigest::getInstance, ".repeat(20_000)
            ),
        ),
        (
            "imports.kt",
            many(20_000, &|index| format!("import p{index}.*\n"))
                + "fun f() {\n"
                + &"a = b\n".repeat(20_000)
                + "}\n",
        ),
        (
            "builders.kt",
            "import android.security.keystore.KeyGenParameterSpec\nfun f() {\n".to_owned()
                + "val a = KeyGenParameterSpec.Builder(\"a\", 3)\n"
                + &"a.setBlockModes(\"GCM\")\n".repeat(20_000)
                + "}\n",
        ),
    ] {
        is_cheap_source(name, text.as_bytes());
    }
}

#[test]
fn java_source_is_read_as_java_reads_it() {
    let program = |members: &str| {
        let imports = "import java.security.*;\nimport javax.crypto.Cipher;";
        let answer = java_source(&format!(
            "package a;\n{imports}\nclass A {{\n{members}\n}}\n"
        ));
        (used(&answer), state(&answer).to_owned())
    };
    let get = |name: &str| format!("Object f() {{ return MessageDigest.getInstance({name}); }}");
    let is = |name: &str| (vec![name.to_owned()], "covered".to_owned());
    for (name, others, found) in [
        (r#""MD5""#, "", "MD5"),
        ("\"\"\"\n    MD5\"\"\"", "", "MD5"),
        (r#""\u004dD\65""#, "", "MD5"),
        (r#"(String) ("SHA-" + 256)"#, "", "SHA-256"),
        (
            "N",
            r#"static final String N = P + 1, P = "SHA-";"#,
            "SHA-1",
        ),
        ("A.B.N", r#"interface B { String N = "MD5"; }"#, "MD5"),
        (
            "n()",
            r#"String n() { String n; n = "MD5"; return n; }"#,
            "MD5",
        ),
        ("n[0]", r#"String[] n = {"MD5"};"#, "MD5"),
        (r#""md5".toUpperCase().trim()"#, "", "MD5"),
        (
            r#"new StringBuilder("SHA").append('-').append(1).toString()"#,
            "",
            "SHA-1",
        ),
    ] {
        let members = get(name) + others;
        assert_eq!(program(&members), is(found), "{members}");
    }
    for members in [
        // A class in a method has a name of its own, and not the method's.
        r#"void f(String n) { new Object() { String n = "MD5";
            Object g() { return MessageDigest.getInstance(n); } }; }"#,
        // `make(int)` isn't meant.
        r#"void f() { make("MD5"); } void make(int n) { make("" + n, 1); }
            void make(String n, int i) {}
            void make(String n) { MessageDigest.getInstance(n); }"#,
        r#"<T extends Comparable<T>> void f(Map.Entry<T, T[]>[] e) {
            boolean b = 1 < 2 && e.length > (3 >> 1);
            var d = java.security.MessageDigest.<String>getInstance("MD5"); }"#,
    ] {
        assert_eq!(program(members), is("MD5"), "{members}");
    }
    // The method is another class's, or nobody says whose it is.
    let file = |text: &str| {
        let answer = java_source(text);
        (used(&answer), state(&answer).to_owned())
    };
    let own = "import java.security.*; abstract class M extends MessageDigest";
    for text in [
        r#"import static java.security.MessageDigest.getInstance;
            class A { Object f() { return getInstance("MD5"); } }"#,
        r#"import static java.security.MessageDigest.*;
            class A { Object f() { return getInstance("MD5"); } }"#,
        r#"import module java.base; class A { Object f() { return MessageDigest.getInstance("MD5"); } }"#,
        r#"void main() { IO.println(MessageDigest.getInstance("MD5")); } int n; class B {}"#,
    ] {
        assert_eq!(file(text), is("MD5"), "{text}");
    }
    // The class could be an algorithm itself.
    for text in [
        format!(r#"{own} {{}} class A {{ Object f() {{ return M.getInstance("MD5"); }} }}"#),
        format!(r#"{own} {{ Object f() {{ return getInstance("MD5"); }} }}"#),
    ] {
        let (used, state) = file(&text);
        assert_eq!((used, &*state), (is("MD5").0, "partial"), "{text}");
    }
    for text in [
        r#"import java.security.*; class A { void f() { g(MessageDigest::getInstance); } }"#,
        r#"class A { Object f() { return g().getInstance("MD5"); } }"#,
        r#"import x.*; class A { Object f() { return MessageDigest.getInstance("MD5"); } }"#,
    ] {
        assert_eq!(file(text).1, "partial", "{text}");
    }
    // None of these calls it.
    for members in [
        r#"// MessageDigest.getInstance("MD5")"#,
        r#"/* MessageDigest.getInstance("MD5") */"#,
        r#"class MessageDigest { static Object getInstance(String n) { return n; } }
            Object f() { return MessageDigest.getInstance("MD5"); }"#,
        r#"Object f() { return new MessageDigest("MD5") {}; }"#,
    ] {
        assert!(program(members).0.is_empty(), "{members}");
    }
    // What can't be told is said.
    for name in [
        r#"System.getenv("N")"#,
        "n",
        r#"names.get("MD5")"#,
        "switch (n) { default -> { yield g(); } }",
        r#"String.format("SHA-%d", 1)"#,
        r#"(String) c.getMethod("getInstance", String.class).invoke(null, "MD5")"#,
    ] {
        let members = get(name) + "public String n; Map names;";
        assert_eq!(program(&members).1, "partial", "{members}");
    }
    let keys = r#"static final int BITS = 1024 * 3; void f() {
        KeyPairGenerator k = KeyPairGenerator.getInstance("RSA"); k.initialize(BITS); }"#;
    assert_eq!(program(keys), is("RSA-3072"));
}

/// Nothing that asks for cryptography is taken for a file without any.
#[test]
fn imported_library_calls_keep_their_meaning_and_limits() {
    let text = "import static io.jsonwebtoken.security.Keys.hmacShaKeyFor;\n\
                class A { Object key(byte[] bytes) { return hmacShaKeyFor(bytes); } }";
    let answer = java_source(text);
    assert_eq!(state(&answer), "partial");
    assert!(unread(&answer).contains("Keys.hmacShaKeyFor"), "{answer}");

    let text = "import com.password4j.Password.hash as password\n\
                fun encoded(s: String) = password(s).addRandomSalt().withArgon2()";
    let answer = kotlin_source(text);
    assert!(
        answer["findings"]["cryptography"]
            .to_string()
            .contains("Argon2"),
        "{answer}"
    );

    let text = "import shop.HashBuilder\n\
                fun ordinary(builder: HashBuilder) = builder.withArgon2()";
    let answer = kotlin_source(text);
    assert_eq!(state(&answer), "covered", "{answer}");
    assert_eq!(answer["findings"]["cryptography"], serde_json::json!([]));
}

#[test]
fn java_names_uses_of_each_catalogued_library() {
    let sodium = java_source(
        "import com.goterl.lazysodium.interfaces.SecretBox.Native;\n\
         class A { boolean box(Native n, byte[] c, byte[] m, byte[] iv, byte[] k) {\n\
           return n.cryptoSecretBoxEasy(c, m, m.length, iv, k);\n\
         } }",
    );
    assert_eq!(state(&sodium), "partial", "{sodium}");
    assert!(
        unread(&sodium).contains("com.goterl.lazysodium"),
        "{sodium}"
    );

    for (owner, library) in [
        (
            "com/goterl/lazysodium/interfaces/SecretBox$Native",
            "com.goterl.lazysodium",
        ),
        ("com/google/crypto/tink/Aead", "com.google.crypto.tink"),
        (
            "org/bouncycastle/crypto/params/KeyParameter",
            "org.bouncycastle",
        ),
        ("io/jsonwebtoken/JwtParserBuilder", "io.jsonwebtoken"),
        (
            "org/jasypt/encryption/pbe/PooledPBEStringEncryptor",
            "org.jasypt",
        ),
        ("org/jose4j/jws/JsonWebSignature", "org.jose4j"),
        ("com/nimbusds/jwt/SignedJWT", "com.nimbusds.jwt"),
        ("net/schmizz/sshj/sftp/SFTPClient", "net.schmizz.sshj"),
        ("com/jcraft/jsch/ChannelSftp", "com.jcraft.jsch"),
        (
            "org/apache/sshd/client/session/ClientSession",
            "org.apache.sshd",
        ),
        ("com/password4j/BcryptFunction", "com.password4j"),
    ] {
        let import = owner.replace(['/', '$'], ".");
        let source = java_source(&format!("import {import}; class A {{}}"));
        assert_eq!(state(&source), "partial", "{import}: {source}");
        assert!(unread(&source).contains(library), "{import}: {source}");
        let mut class = Class::default();
        let code = [class.load_class(owner), vec![0x57, 0xb1]].concat();
        let answer = scan("A.class", &class.build("app/A", &[code]), Limits::default());
        assert_eq!(state(&answer), "partial", "{owner}: {answer}");
        assert!(unread(&answer).contains(library), "{owner}: {answer}");
    }
}

#[test]
fn tink_constants_give_one_sized_algorithm_per_cipher() {
    let owner = "com/google/crypto/tink/aead/PredefinedAeadParameters";
    for (member, expected) in [
        ("AES128_EAX", &["AES-EAX-128"][..]),
        ("AES256_EAX", &["AES-EAX-256"][..]),
        (
            "AES128_CTR_HMAC_SHA256",
            &["AES-CTR-128", "HMAC-SHA-256"][..],
        ),
        (
            "AES256_CTR_HMAC_SHA256",
            &["AES-CTR-256", "HMAC-SHA-256"][..],
        ),
    ] {
        let source = java_source(&format!(
            "import {}; class A {{ Object p = PredefinedAeadParameters.{member}; }}",
            owner.replace('/', "."),
        ));
        let mut class = Class::default();
        let [get, _] = class.field(owner, member);
        let code = [get, vec![0x57, 0xb1]].concat();
        let binary = scan("A.class", &class.build("app/A", &[code]), Limits::default());
        for answer in [source, binary] {
            assert_eq!(used(&answer), expected, "{member}: {answer}");
            for finding in answer["findings"]["cryptography"].as_array().unwrap() {
                assert_eq!(
                    finding["occurrences"].as_array().unwrap().len(),
                    1,
                    "{answer}"
                );
            }
        }
    }
}

#[test]
fn qualified_java_and_kotlin_library_types_are_reported() {
    for (answer, name) in [
        (
            java_source("class A { Object f() { return new com.password4j.BcryptFunction(); } }"),
            "com.password4j",
        ),
        (
            java_source("class A { void f(byte[] b) { example.vendor.crypto.Tool.run(b); } }"),
            "example.vendor.crypto.Tool",
        ),
        (
            kotlin_source("fun f(b: ByteArray) = example.vendor.crypto.Tool.run(b)"),
            "example.vendor.crypto.Tool",
        ),
    ] {
        assert_eq!(state(&answer), "partial", "{answer}");
        assert!(unread(&answer).contains(name), "{answer}");
    }
    let ordinary = java_source("class A { void f() { example.vendor.Tool.run(); } }");
    assert_eq!(state(&ordinary), "covered", "{ordinary}");
    let logging = java_source(
        "class A { void f(com.jcraft.jsch.Logger logger) { logger.log(0, \"message\"); } }",
    );
    assert_eq!(state(&logging), "covered", "{logging}");
    assert!(used(&logging).is_empty(), "{logging}");
}

#[test]
fn bouncy_castle_certificate_and_message_types_are_reported() {
    for (owner, expected) in [
        ("org/bouncycastle/openssl/PEMParser", "partial"),
        ("org/bouncycastle/cms/CMSSignedData", "partial"),
        (
            "org/bouncycastle/jce/provider/BouncyCastleProvider",
            "covered",
        ),
        ("org/bouncycastle/asn1/ASN1Object", "covered"),
        ("org/bouncycastle/cms/CMSException", "covered"),
        ("org/bouncycastle/util/Arrays", "covered"),
        ("org/bouncycastle/math/ec/ECPoint", "covered"),
    ] {
        let source = java_source(&format!("import {}; class A {{}}", owner.replace('/', ".")));
        let mut class = Class::default();
        let code = [class.load_class(owner), vec![0x57, 0xb1]].concat();
        let binary = scan("A.class", &class.build("app/A", &[code]), Limits::default());
        for answer in [source, binary] {
            assert_eq!(state(&answer), expected, "{owner}: {answer}");
            assert!(used(&answer).is_empty(), "{owner}: {answer}");
        }
    }
}

#[test]
fn a_source_import_names_its_type_in_a_shared_package() {
    let caller = "import example.vendor.crypto.Tool\nfun f(tool: Tool) = tool";
    for (declaration, expected) in [("class Other", "partial"), ("class Tool", "covered")] {
        let source = format!("package example.vendor.crypto\n{declaration}");
        let answer = two_sources(&format!("java-library-shared-{expected}"), caller, &source);
        assert_eq!(state(&answer), expected, "{answer}");
        assert_eq!(
            unread(&answer).contains("example.vendor.crypto.Tool"),
            expected == "partial"
        );
    }
}

#[test]
fn repeated_unlisted_crypto_imports_take_bounded_work() {
    let mut source = "import example.vendor.crypto.Tool;\n".repeat(32_768);
    source.push_str("class A {}\n");
    let answer = is_cheap_source("A.java", source.as_bytes());
    assert!(answer.contains("not read"), "{answer}");
}

#[test]
fn java_newer_algorithms_report_unresolved_parameters_and_bound_repeated_calls() {
    let source = "import javax.crypto.KEM;
        class A { Object f(String name) { return KEM.getInstance(name); }
                  Object g() { return KEM.getInstance(\"ML-KEM-999\"); } }";
    let answer = java_source(source);
    assert_eq!(state(&answer), "partial", "{answer}");
    assert!(used(&answer).is_empty(), "{answer}");
    assert!(unread(&answer).contains("ML-KEM-999"), "{answer}");

    let answer = java_source(
        "import org.bouncycastle.pqc.jcajce.spec.XMSSParameterSpec;
         class A { Object f(int height) { return new XMSSParameterSpec(height, \"SHA256\"); } }",
    );
    assert_eq!(state(&answer), "partial", "{answer}");
    assert_eq!(used(&answer), ["XMSS"], "{answer}");
    assert!(unread(&answer).contains("XMSSParameterSpec"), "{answer}");

    let mut source =
        "import org.bouncycastle.pqc.jcajce.spec.FalconParameterSpec;\nclass A {\n".to_owned();
    for at in 0..32_768 {
        use std::fmt::Write as _;
        writeln!(source, "Object f{at} = FalconParameterSpec.falcon_512;").unwrap();
    }
    source.push('}');
    is_cheap_source("A.java", source.as_bytes());
}

#[test]
fn java_source_says_what_it_does_not_follow() {
    // These are known well enough.
    for text in [
        "import org.apache.commons.codec.digest.DigestUtils;
         class A { String f(String a) { return DigestUtils.md5Hex(a); } }",
        "import org.springframework.util.*;
         class A { String f(byte[] a) { return DigestUtils.md5DigestAsHex(a); } }",
        "import static com.google.common.hash.Hashing.md5;
         class A { Object f(byte[] a) { return md5().hashBytes(a); } }",
    ] {
        let answer = java_source(text);
        assert_eq!(used(&answer), ["MD5"], "{text}");
        assert_eq!(state(&answer), "covered", "{text}");
    }
    for text in [
        "import org.apache.commons.codec.digest.Md5Crypt;
         class A { String f(byte[] a) { return Md5Crypt.md5Crypt(a); } }",
        "import org.jasypt.util.text.*;
         class A { Object f() { return new BasicTextEncryptor(); } }",
        "import static cn.hutool.crypto.SecureUtil.*;
         class A { Object f(byte[] a) { return zuc(a); } }",
        "import java.security.*;
         class A { Object f(Provider p) { return p.getService(\"MessageDigest\", \"MD5\"); } }",
        "import java.security.MessageDigest;
         abstract class A extends MessageDigest { A() { super(\"mine\"); } }",
        "abstract class A extends javax.crypto.CipherSpi { }",
    ] {
        assert_eq!(state(&java_source(text)), "partial", "{text}");
    }
    // The same names, for other things.
    for text in [
        "import org.springframework.util.*;
         class A { boolean f(String a) { return StringUtils.hasText(a); } }",
        "class A extends Signature { Object f() { return a.getService(b, c); } }",
        "package io.jsonwebtoken.lang; import io.jsonwebtoken.Claims; class A { }",
    ] {
        assert_eq!(state(&java_source(text)), "covered", "{text}");
    }
}

/// Nothing in these names TLS but the address.
#[test]
fn addresses_that_java_source_opens_say_whether_by_tls() {
    let program = |body: &str| {
        let answer = java_source(&format!(
            "package a;
             import java.net.*;
             import java.net.http.*;
             import okhttp3.Request;
             import org.springframework.web.client.RestTemplate;
             import com.android.volley.toolbox.StringRequest;
             import org.apache.commons.io.IOUtils;
             class A {{
               static final String BASE = \"https://example.com\"; String set; RestTemplate rest;
               void set(String to) {{ set = to; }}
               Object f(String host, java.io.File file, java.io.InputStream in) {{ {body} }}
             }}"
        ));
        let is_open = answer.to_string().contains("connects to an address");
        assert_eq!(state(&answer) == "partial", is_open, "{body}");
        (!used(&answer).is_empty(), is_open)
    };
    for body in [
        r#"return new URL("https://example.com").openStream();"#,
        r#"URL u = new URL(BASE + "/" + host); print(u); return u.openConnection();"#,
        r#"return new URL("https", host, "/").openStream();"#,
        r#"return new URL(new URL(BASE), "x").getContent();"#,
        r#"return URI.create("https://" + host).toURL().openStream();"#,
        r#"return HttpRequest.newBuilder().header("a", "b").uri(new URI(BASE)).build();"#,
        r#"return new Request.Builder().url(String.format("https://%s/", host)).build();"#,
        r#"return rest.getForObject(BASE + "/{id}", String.class, 1);"#,
        r#"return new StringRequest(1, BASE, null, null);"#,
        r#"return IOUtils.toString(new URL(BASE), "UTF-8");"#,
        r#"return new Request.Builder().url(okhttp3.HttpUrl.parse(BASE).newBuilder().build()).build();"#,
        r#"return new Request.Builder()
            .url(new okhttp3.HttpUrl.Builder().scheme("https").host(host).build()).build();"#,
    ] {
        assert_eq!(program(body), (true, false), "{body}");
    }
    for body in [
        r#"return new URL("http://" + host + "?to=https://example.com").openStream();"#,
        r#"return new Request.Builder().url("http://example.com").build();"#,
        r#"return new Request.Builder()
            .url(new okhttp3.HttpUrl.Builder().scheme("http").host(host).build()).build();"#,
        r#"return URI.create("https://example.com/only-a-name");"#,
        r#"return A.class.getResource("a").openStream();"#,
        r#"return file.toURI().toURL().openStream();"#,
        r#"return IOUtils.toString(in, "UTF-8");"#,
    ] {
        assert_eq!(program(body), (false, false), "{body}");
    }
    for body in [
        "return new URL(host).openStream();",
        "return new URL(set).openStream();",
        r#"return new Request.Builder().url(host + "/a").build();"#,
        r#"return rest.getForObject("/a", String.class);"#,
        r#"return new URL(host == null ? "http://example.com" : host).openStream();"#,
    ] {
        assert_eq!(program(body), (false, true), "{body}");
    }
}

#[test]
fn broken_java_source_is_not_said_to_be_read() {
    for text in [
        "class A { /*",
        "class A { String a = \"",
        "class A { String a = \"\"\"",
        "class A { void f() { a( } }",
        "class A { void f() { a b c; } }",
        "class A { } }",
        "\\u0063lass A { }",
    ] {
        let answer = java_source(text);
        assert_eq!(state(&answer), "not-covered", "{text}");
    }
    // Nothing breaks it, wherever the file ends.
    let whole = include_str!("corpus/src/joined/java/src/main/java/com/example/shop/Auth.java");
    for end in (0..whole.len()).step_by(5) {
        let said = unread(&java_source(&whole[..end]));
        assert!(!said.contains("broke this tool"), "{end}: {said}");
    }
}

#[test]
fn java_syntax_that_never_ends_does() {
    let body = |body: &str| format!("class A {{ void f() {{\n{body}\n}} }}\n");
    let pairs = |open: &str, close: &str| open.repeat(100_000) + &close.repeat(100_000);
    for (name, text) in [
        ("signs.java", ";".repeat(40 << 20)),
        ("deep.java", body(&"(".repeat(1 << 20))),
        ("calls.java", body(&pairs("a(", ")"))),
        ("blocks.java", body(&pairs("{", "}"))),
        ("classes.java", pairs("class A { ", "}")),
        ("chain.java", body(&format!("a{};", ".a()".repeat(500_000)))),
        ("path.java", body(&format!("a{};", ".a".repeat(500_000)))),
        (
            "less.java",
            body(&format!("x = a{};", " < a".repeat(500_000))),
        ),
        ("types.java", body(&format!("a{};", "<a".repeat(500_000)))),
        (
            "maps.java",
            body(&format!("x = a.b{};", "<a".repeat(500_000))),
        ),
        ("else.java", body(&"if (a) ; else ".repeat(200_000))),
        (
            "choice.java",
            body(&format!("x = {}a;", "a ? b : ".repeat(200_000))),
        ),
        ("lambdas.java", body(&"a = b -> ".repeat(100_000))),
        (
            "sum.java",
            body(&format!("k = 1{};", " + 1".repeat(1 << 20))),
        ),
    ] {
        is_cheap_source(name, text.as_bytes());
    }
}

#[test]
fn java_names_that_lead_everywhere_end_somewhere() {
    let many =
        |count: usize, one: &dyn Fn(usize) -> String| -> String { (0..count).map(one).collect() };
    let class = |members: &str| format!("class A {{\n{members}\n}}\n");
    let body = |body: &str| class(&format!("void f() {{\n{body}\n}}"));
    let get = |name: &str| format!("java.security.MessageDigest.getInstance({name});");
    let next = |start: &str, value: &dyn Fn(usize) -> String| {
        many(20_000, &|index| {
            format!("{start}{} = {};\n", index + 1, value(index))
        })
    };
    let locals = next("String a", &|index| format!("a{index}"));
    let sums = next("static final String a", &|index| {
        format!("a{index} + a{index}")
    });
    let long = "n".repeat(1 << 20);
    let same = many(20_000, &|index| {
        format!("static String g(String a, int b) {{ return g(a, {index}); }}\n")
    });
    let interfaces = many(3_000, &|index| {
        format!("interface I{index} {{ void f(String a); }}\n")
    });
    let all = many(3_000, &|index| format!("I{index}, "));
    let classes = many(5_000, &|index| {
        format!("class A{index} {{ void g(String a) {{}} }}\n")
    });
    let derives = many(20_000, &|index| {
        format!("class Hkdf{index} {{ byte[] pbkdf2(Mac a) {{ return a.doFinal(); }} }}\n")
    });
    for (name, text) in [
        (
            "within.java",
            format!(
                "import javax.crypto.Mac;\n{}{}",
                many(100, &|index| format!("class Hkdf{index} {{ Supplier<Mac> a;\n")),
                many(100_000, &|index| format!("byte[] hkdf{index}() {{ return a.get().doFinal(); }}\n"))
            ) + &"}".repeat(100),
        ),
        (
            "derives.java",
            format!("import javax.crypto.Mac;\n{derives}"),
        ),
        (
            "above.java",
            many(20_000, &|index| {
                format!("class A{index} extends A{} {{}}\n", index + 1)
            }),
        ),
        (
            "same.java",
            class(&format!(
                "{same} void f() {{ {} }}",
                "g(a, 1);".repeat(20_000)
            )),
        ),
        (
            "locals.java",
            body(&format!(
                "String a0 = \"MD5\"; {locals} {}",
                get("a20000").repeat(2_000)
            )),
        ),
        (
            "values.java",
            body(&format!(
                "String a; {}",
                format!("a = \"MD5\"; {}", get("a")).repeat(50_000)
            )),
        ),
        (
            "sums.java",
            class(&format!(
                "static final String a0 = \"MD5\"; {sums} void f() {{ {} }}",
                get("a20000").repeat(2_000)
            )),
        ),
        (
            "names.java",
            format!(
                "class {long} {{ void {long}() {{ {} }} }}",
                get("\"MD5\"").repeat(20_000)
            ),
        ),
        (
            "imports.java",
            many(20_000, &|index| format!("import static p{index}.B.*;\n"))
                + &body(&"a = b;".repeat(20_000)),
        ),
        (
            "interfaces.java",
            format!(
                "{interfaces} interface J extends {all} K {{}} {}",
                body(&"J a = x -> {};".repeat(20_000))
            ),
        ),
        // Commands with very many words, that are started very often or are made of
        // each other.
        (
            "words.java",
            class(&format!(
                "static final String[] C = {{{}}}; void f() {{ {} }}",
                many(250, &|index| format!("\"a{index}\", ")),
                "new ProcessBuilder(C);".repeat(20_000)
            )),
        ),
        (
            "added.java",
            body(&format!(
                "List<String> w = new ArrayList<>(); {} {}",
                "w.add(\"openssl\"); w.addAll(w);".repeat(2_000),
                "new ProcessBuilder(w);".repeat(2_000)
            )),
        ),
        (
            "given.java",
            body(&many(8_000, &|index| {
                format!(
                    "List<String> w{index} = new ArrayList<>(); w{index}.add(\"openssl\");\
                     g(w{index}); new ProcessBuilder(w{index}).command().add(\"md5\");"
                )
            })),
        ),
        (
            "either.java",
            body(&format!(
                "new ProcessBuilder({}\"a\");",
                "b ? \"openssl\" : \"md5\", ".repeat(20_000)
            )),
        ),
        (
            "lists.java",
            body(&format!(
                "List<String> w0 = new ArrayList<>(); w0.add(\"md5\"); {} new ProcessBuilder(w900);",
                many(900, &|index| {
                    let next = index + 1;
                    format!(
                        "List<String> w{next} = new ArrayList<>(w{index}); w{next}.addAll(w{index});"
                    )
                })
            )),
        ),
        (
            "anything.java",
            classes + &body(&"a.b().g(\"MD5\");".repeat(20_000)),
        ),
    ] {
        is_cheap_source(name, text.as_bytes());
    }
}

#[test]
fn fsharp_source_keeps_scope_and_literal_boundaries() {
    let read = |code: &str| {
        let mut detector = Cryptography::of_source([]);
        walk::bytes(
            code.as_bytes(),
            "sample.fsx",
            &mut [&mut detector],
            Limits::default(),
        )
    };
    let answer = read(
        r#"open System.Security.Cryptography
(* MD5.HashData(b) (* nested *) *)
let literal = """MD5.HashData(b)"""
let a = SHA512.HashData(b)
let b = Aes.Create()
let c = System.Security.Cryptography.SHA256.HashData(b)
module SHA1 = Other
let d = SHA1.HashData(b)
"#,
    );
    for name in ["SHA-512", "AES", "SHA-256"] {
        assert!(finds(&answer, name), "{answer}");
    }
    assert!(
        !finds(&answer, "MD5") && !finds(&answer, "SHA-1"),
        "{answer}"
    );
    assert!(!finds(&read("let a = SHA256.HashData(b)"), "SHA-256"));
    for code in [
        "let SHA256 = other\nSHA256.HashData(b)",
        "let call SHA256 = SHA256.HashData(b)",
        "open Other\nSHA256.HashData(b)",
        "(* \"*)\" SHA256.HashData(b) *)",
    ] {
        assert!(!finds(
            &read(&format!("open System.Security.Cryptography\n{code}")),
            "SHA-256"
        ));
    }
    let answer = read(&"(* ".repeat(1024));
    assert!(unread(&answer).contains("F#"), "{answer}");
}

/// The answer for one C# file in a checkout.
fn csharp_source(text: &str) -> Value {
    let mut detector = Cryptography::of_source([]);
    let detectors: &mut [&mut dyn Detector] = &mut [&mut detector];
    walk::bytes(text.as_bytes(), "A.cs", detectors, Limits::default())
}

#[test]
fn csharp_source_is_read_as_csharp_reads_it() {
    let using = "using System; using System.Collections.Generic;
        using System.Security.Cryptography; using System.Security.Cryptography.X509Certificates;";
    let body = |body: &str| format!("{using} class A {{ void F(byte[] d) {{ {body} }} }}");
    for (text, names) in [
        ("MD5.Create();", &["MD5"][..]),
        ("var h = MD5.HashData(d);", &["MD5"]),
        // Each of these ends a line, and the comment with it.
        ("// a\rMD5.Create();\r", &["MD5"]),
        ("// a\u{85}MD5.Create();\n", &["MD5"]),
        ("// a\u{2028}MD5.Create();\n", &["MD5"]),
        ("// a\u{2029}MD5.Create();\n", &["MD5"]),
        ("// a\u{b}MD5.Create();\n", &[]),
        ("\r#if true\rMD5.Create();\r#endif\r", &["MD5"]),
        ("System.Security.Cryptography.MD5.HashData(d);", &["MD5"]),
        ("global::System.Security.Cryptography.MD5 . HashData ( d ) ;", &["MD5"]),
        ("// MD5.Create();\n/* MD5.Create(); */ var a = \"MD5.Create()\";", &[]),
        ("var a = @\"\\\"; SHA1.Create(); var b = \"\"\"\n MD5.Create()\n \"\"\";", &["SHA-1"]),
        ("var a = $\"{SHA1.HashData(d):x} {{MD5.Create()}}\";", &["SHA-1"]),
        ("var a = $$\"\"\"{MD5.Create()} {{SHA1.Create()}}\"\"\";", &["SHA-1"]),
        ("char c = '\"'; MD5.Create(); c = '\\'';", &["MD5"]),
        ("RSA k = new RSACryptoServiceProvider(1024);", &["RSA-1024"]),
        ("RSACryptoServiceProvider k = new(1 << 11);", &["RSA-2048"]),
        ("const int size = 4096; RSA.Create(size);", &["RSA-4096"]),
        ("int size = 1024; size = d.Length; RSA.Create(size);", &["RSA"]),
        ("int size = 1024; G(out size); RSA.Create(size);", &["RSA"]),
        ("ECDsa.Create(ECCurve.NamedCurves.nistP384);", &["ECDSA-P-384"]),
        ("var a = Aes.Create(); a.Mode = CipherMode.ECB;", &["AES", "AES-ECB"]),
        ("var a = new AesManaged { Mode = CipherMode.CFB };", &["AES", "AES-CFB"]),
        ("var a = Aes.Create(); a.EncryptEcb(d, PaddingMode.None);", &["AES", "AES-ECB"]),
        ("var a = Aes.Create(); a.TryDecryptCbc(d, d, d, out int n);", &["AES", "AES-CBC"]),
        ("CryptographicOperations.HmacData(HashAlgorithmName.SHA256, d, d);", &["HMAC-SHA-256", "SHA-256"]),
        ("var (a, b) = (d, d); if (a is byte[] c && c.Length < 3) MD5.Create();", &["MD5"]),
        ("bool a = G < 1 && 2 > (d.Length); MD5.Create();", &["MD5"]),
        ("G<int, List<string>>(d); SHA1.Create();", &["SHA-1"]),
        ("HashAlgorithm h = d == null ? MD5.Create() : SHA1.Create();", &["MD5", "SHA-1"]),
        ("Func<HashAlgorithm> f = MD5.Create; f();", &["MD5"]),
        ("Func<byte[], byte[]> f = static x => MD5.HashData(x);", &["MD5"]),
        ("byte[] G(byte[] x) => MD5.HashData(x);", &["MD5"]),
        ("foreach (RSA k in new List<RSA>()) k.SignHash(d, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);",
            &["RSA", "RSASSA-PSS", "SHA-256"]),
        ("X509Certificate2 c = null; c.GetRSAPrivateKey().Decrypt(d, RSAEncryptionPadding.Pkcs1);",
            &["RSA", "RSAES-PKCS1"]),
        ("ECDsa.Create(ECCurve.CreateFromFriendlyName(\"nistP384\"));", &["ECDSA-P-384"]),
        ("ECDsa.Create(ECCurve.CreateFromValue(\"1.2.840.10045.3.1.7\"));", &["ECDSA-P-256"]),
        ("X25519DiffieHellman.GenerateKey();", &["X25519"]),
        ("unchecked { MD5.Create(); } goto end; end: SHA1.Create();", &["MD5", "SHA-1"]),
        ("HashAlgorithm.Create(\"SHA\" + 256);", &[]),
        ("HashAlgorithm.Create(\"SHA\" + \"256\");", &["SHA-256"]),
    ] {
        let answer = csharp_source(&body(text));
        assert_eq!(used(&answer), names, "{text}");
    }
    // Who is meant by a name.
    for (text, names) in [
        ("using X = System.Security.Cryptography.MD5; class A { object a = X.Create(); }", &["MD5"][..]),
        ("using static System.Security.Cryptography.MD5; class A { object a = Create(); }", &["MD5"]),
        ("using Sodium; class A { byte[] F(byte[] a) => CryptoHash.Sha256(a); }", &["SHA-256"]),
        ("namespace System.Security.Cryptography; class A { object a = MD5.Create(); }", &["MD5"]),
        ("namespace System.Security { using Cryptography; class A { object a = MD5.Create(); } }", &["MD5"]),
        ("using System.Security.Cryptography; class MD5 { static object Create() => null; }
          class A { object a = MD5.Create(); }", &[]),
        ("class A { object a = MD5.Create(); }", &[]),
        ("using System.Security.Cryptography; class B : MD5CryptoServiceProvider { }", &["MD5"]),
        ("using System.Security.Cryptography; class B { protected RSA k; } class A : B {
          void F() { k.ExportRSAPublicKey(); } }", &["RSA"]),
        ("using System.Security.Cryptography; class A { RSA K { get; } class B {
          void F(A a) { a.K.ExportRSAPublicKey(); } } }", &["RSA"]),
        ("using System.Security.Cryptography; partial class A { void F() { k.ExportRSAPublicKey(); } }
          partial class A { RSA k; }", &["RSA"]),
        ("using System.Security.Cryptography; static class A { static Aes G(this string a) => Aes.Create();
          static void F(string b) { b.G().Mode = CipherMode.CBC; } }", &["AES", "AES-CBC"]),
        ("using System.Security.Cryptography; MD5.Create(); return 0;", &["MD5"]),
    ] {
        let answer = csharp_source(text);
        assert_eq!(used(&answer), names, "{text}");
    }
}

#[test]
fn csharp_source_says_what_it_does_not_follow() {
    let using = "using System.Security.Cryptography;";
    for text in [
        "class A { object a = MD5.Create(); }",
        "class A { void F() { G().SignData(null); } }",
        "class A { void F(Other a) { a.ComputeHash(null); } }",
        "using System.Security.Cryptography; class A { void F(string a) { HashAlgorithm.Create(a); } }",
        "using System.Security.Cryptography; class A { void F(string a) { ECCurve.CreateFromFriendlyName(a); } }",
        "using BCrypt.Net; class A { void F(string a) { BCrypt.HashPassword(a); } }",
        "using Sodium; class A { string F(byte[] a) => Utilities.BinaryToHex(a); }",
        "using System.Runtime.InteropServices; class A { [DllImport(\"libcrypto\")] static extern int MD5(); }",
        "namespace Org.BouncyCastle.Crypto { class A { } }",
    ] {
        let answer = csharp_source(text);
        assert_ne!(state(&answer), "covered", "{text}");
    }
    // Code for other builds is read as well, where it can stand beside the rest.
    let one = format!("{using} class A {{ void F() {{\n#if A\nMD5.Create();\n#else\nSHA1.Create();\n#endif\n}} }}");
    let answer = csharp_source(&one);
    assert_eq!(used(&answer), ["MD5", "SHA-1"]);
    assert_eq!(state(&answer), "covered");
    let other = format!("{using} class A {{ object F() {{ return\n#if A\nMD5.Create()\n#elif NET\nSHA1.Create()\n#else\nnull\n#endif\n; }} }}");
    let answer = csharp_source(&other);
    assert_eq!(used(&answer), ["SHA-1"]);
    assert_eq!(state(&answer), "partial");
    let never = format!(
        "{using} class A {{\n#if false\nit's {{ nothing\n#endif\nobject a = MD5.Create(); }}"
    );
    assert_eq!(used(&csharp_source(&never)), ["MD5"]);
}

#[test]
fn addresses_that_csharp_source_opens_say_whether_by_tls() {
    let of = |text: &str| {
        let text = format!("using System; using System.Net.Http; {text}");
        let answer = csharp_source(&text);
        let is_open = answer.to_string().contains("only known when it runs");
        (used(&answer) == ["TLS"], is_open)
    };
    let body = |code: &str| {
        of(&format!(
            "class A {{ HttpClient c = new(); void F(string a) {{ {code} }} }}"
        ))
    };
    let (tls, open, neither) = ((true, false), (false, true), (false, false));
    let mut wrong = Vec::new();
    for (code, expected) in [
        ("c.GetAsync(\"https://a.b\");", tls),
        ("c.GetAsync(\"HTTPS://a.b\");", tls),
        ("c.GetAsync(\"http://a.b\");", neither),
        ("c.GetAsync(\"items?at=https://a.b\");", open),
        (
            "c.BaseAddress = new Uri(\"http://a.b\"); c.GetAsync(\"/items\");",
            neither,
        ),
        (
            "var b = new UriBuilder(\"http://a.b\") { Scheme = \"https\" }; c.GetAsync(b.Uri);",
            tls,
        ),
        (
            "var b = new UriBuilder(\"http://a.b\"); b.Scheme = \"https\"; c.GetAsync(b.Uri);",
            tls,
        ),
        (
            "var b = new UriBuilder(\"http://a.b\"); b.Port = 1; c.GetAsync(b.Uri);",
            neither,
        ),
        (
            "c.GetAsync(\"http://a.b\".Replace(\"http:\", \"https:\"));",
            open,
        ),
        (
            "var b = new StringBuilder(\"\"); b.Append(\"https://a.b\"); c.GetAsync(b.ToString());",
            open,
        ),
        (
            "c.GetAsync(new StringBuilder(\"http\").Append(\"s://a.b\").ToString());",
            open,
        ),
        (
            "var b = new StringBuilder(\"//a.b\"); b.Insert(0, \"https:\"); c.GetAsync(b.ToString());",
            open,
        ),
        (
            "var b = new StringBuilder(\"http://a.b\"); b.Append(a); c.GetAsync(b.ToString());",
            neither,
        ),
        ("var b = \"http\"; b += \"s://a.b\"; c.GetAsync(b);", open),
        ("var b = \"http://a.b\"; b += a; c.GetAsync(b);", neither),
        ("c.GetAsync(\"http\");", open),
        ("c.GetAsync(string.Format(\"{0}://b/\", a));", open),
        (
            "c.GetAsync(string.Format(\"{0}\", \"https://a.b\"));",
            open,
        ),
        (
            "c.GetAsync(string.Format(\"http://{0}\", a));",
            neither,
        ),
        (
            "var b = \"http://a.b\"; while (a == null) { c.GetAsync(b); b = \"https://a.b\"; }",
            tls,
        ),
        ("c.GetAsync(a);", open),
        ("c.GetAsync(a + \"/items\");", open),
        ("c.GetAsync(\"https://a.b/\" + a);", tls),
        ("c.GetAsync(\"http://a.b/\" + a);", neither),
        ("c.GetAsync(\"http\" + \"s://a.b\");", open),
        ("c.GetAsync(\"https\" + \"://\" + a);", tls),
        ("c.GetAsync(Uri.UriSchemeHttps + \"://\" + a);", tls),
        ("c.GetAsync($\"https://{a}\");", tls),
        ("c.GetAsync($\"http://{a}\");", neither),
        ("c.GetAsync($\"{a}/items\");", open),
        ("c.GetAsync($@\"https://{a}\");", tls),
        ("c.GetAsync($\"\"\"https://{a}\"\"\");", tls),
        ("c.GetAsync(string.Format(\"https://{0}\", a));", tls),
        ("c.GetAsync(String.Concat(\"https://\", a));", tls),
        ("c.GetAsync(string.Join(\"/\", \"https://a.b\", a));", tls),
        ("c.GetAsync(requestUri: \"https://a.b\");", tls),
        (
            "string b; if (a == null) b = \"https://a.b\"; else b = \"http://a.b\"; c.GetAsync(b);",
            tls,
        ),
        (
            "string b = null; b ??= \"https://a.b\"; c.GetAsync(b);",
            tls,
        ),
        ("var b = a ?? \"https://a.b\"; c.GetAsync(b);", tls),
        (
            "var b = a switch { \"x\" => \"https://a.b\", _ => \"http://a.b\" }; c.GetAsync(b);",
            tls,
        ),
        (
            "Uri b = new(\"https://a.b\"); c.GetAsync(b.AbsoluteUri);",
            tls,
        ),
        (
            "Uri.TryCreate(a, UriKind.Absolute, out Uri b); c.GetAsync(b);",
            open,
        ),
        (
            "Uri.TryCreate(\"http://a.b\", UriKind.Absolute, out Uri b); c.GetAsync(b);",
            neither,
        ),
        ("G(out var b); c.GetAsync(b);", open),
        (
            "foreach (var b in new[] { \"https://a.b\" }) c.GetAsync(b);",
            open,
        ),
        ("c.BaseAddress = new Uri(\"https://a.b\");", tls),
        (
            "new HttpClient { BaseAddress = new Uri(\"https://a.b\") };",
            tls,
        ),
        ("Add(b => b.BaseAddress = new Uri(\"https://a.b\"));", tls),
        ("Make().GetStringAsync(\"https://a.b\");", tls),
        ("Factory.CreateClient().GetAsync(\"https://a.b\");", tls),
        ("System.Net.HttpWebRequest.Create(\"https://a.b\");", tls),
        ("new RestClient(\"https://a.b\");", tls),
        (
            "new RestClient(new RestClientOptions(\"https://a.b\"));",
            tls,
        ),
        ("RestService.For<IApi>(\"https://a.b\");", tls),
        ("GrpcChannel.ForAddress(\"https://a.b\");", tls),
        (
            "new HubConnectionBuilder().WithUrl(\"https://a.b\").Build();",
            tls,
        ),
        (
            "\"https://a.b\".AppendPathSegment(a).WithHeader(a, a).GetJsonAsync<A>();",
            tls,
        ),
        ("Console.WriteLine(\"https://a.b\");", neither),
        ("c.SendAsync(null);", neither),
    ] {
        if body(code) != expected {
            wrong.push(code);
        }
    }
    for (code, expected) in [
        ("class A { const string B = \"https://a.b\"; HttpClient c; void F() { c.GetAsync(B); } }", tls),
        ("class A { string b = \"https://a.b\"; HttpClient c; void F() { c.GetAsync(b); } }", tls),
        ("class A { string b; HttpClient c; void F() { c.GetAsync(b); } }", open),
        ("class A { string B => \"https://a.b\"; HttpClient c; void F() { c.GetAsync(B); } }", tls),
        ("class A { string B { get; set; } = \"http://a.b\"; HttpClient c; void F() { c.GetAsync(B); } }", neither),
        ("class A { string b; A(string b) { this.b = b; } HttpClient c; void F() { c.GetAsync(b); }
          static A Make() => new A(\"https://a.b\"); }", tls),
        ("class A { HttpClient c; void F(string b) { c.GetAsync(b); } void G() { F(\"http://a.b\"); } }", neither),
        ("class A { HttpClient c; void F(int a, string b = \"https://a.b\") { c.GetAsync(b); }
          void G() { F(1); } }", open),
        ("class A { HttpClient c; void F(string b, string d) { c.GetAsync(d); }
          void G() { F(d: \"https://a.b\", b: \"x\"); } }", tls),
        ("class B { protected string b; protected B(string b) { this.b = b; } }
          class A : B { HttpClient c; A() : base(\"https://a.b\") { } void F() { c.GetAsync(b); } }", tls),
        ("static class A { static void Open(this HttpClient c, string b) { c.GetAsync(b); }
          static void F(HttpClient c) { c.Open(\"https://a.b\"); } }", tls),
        ("class A { HttpClient c; protected virtual string B => \"http://a.b\"; void F() { c.GetAsync(B); } }
          class D : A { protected override string B => \"https://a.b\"; }", open),
        ("class A { HttpClient c; protected virtual string B() => \"http://a.b\"; void F() { c.GetAsync(B()); } }", open),
        ("interface I { void Open(string b); }
          class A : I { HttpClient c; public void Open(string b) { c.GetAsync(b); }
          void F(I i) { Open(\"http://a.b\"); i.Open(\"https://a.b\"); } }", open),
        ("class A { HttpClient c; void Open(string b) { c.GetAsync(b); }
          void F() { Open(\"http://a.b\"); Action<string> f = Open; f(\"https://a.b\"); } }", open),
        ("class A { HttpClient c; void Open(string b) { c.GetAsync(b); }
          void F() { Open(\"http://a.b\"); Action<string> f = this.Open; f(\"https://a.b\"); } }", open),
        ("class A : IDisposable { HttpClient c; public void Open(string b) { c.GetAsync(b); }
          void F() { Open(\"http://a.b\"); } public void Dispose() { } }", neither),
        ("class A { string f = \"http://a.b\"; HttpClient c; static void Set(ref string b) { }
          void F() { Set(ref f); c.GetAsync(f); } }", open),
        ("class A { HttpClient c; public string B { get; set; } = \"http://a.b\"; void F() { c.GetAsync(B); } }", open),
        ("class A { HttpClient c; public string B { get; private set; } = \"http://a.b\"; void F() { c.GetAsync(B); } }", neither),
        ("class A { HttpClient c; public string B { get; } = \"http://a.b\"; void F() { c.GetAsync(B); } }", neither),
        ("class HttpClient { public void GetAsync(string a) { } }
          class A { HttpClient c; void F() { c.GetAsync(\"https://a.b\"); } }", neither),
    ] {
        if of(code) != expected {
            wrong.push(code);
        }
    }
    assert_eq!(wrong, [""; 0]);
    let handed = csharp_source("class A { object a = new ServiceClient(\"https://a.b\"); }");
    assert_eq!(state(&handed), "partial");
}

#[test]
fn addresses_that_reach_a_client_in_other_ways_are_reported() {
    // Made from `corpus/src/dotnet/opens`.
    let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/opens.zip");
    let answer = scan("a.zip", &fs::read(folder).unwrap(), Limits::default());
    let reasons = unread(&answer);
    assert_eq!(used(&answer), [""; 0]);
    let open = "12 times, such as in a.zip!/Delegate.dll: connects to an address";
    assert!(reasons.contains(open), "{reasons}");
    assert!(reasons.contains("Handed.dll: gives an https"), "{reasons}");
}

/// An assembly with methods of its own that share their code, and with as many
/// members `HttpClient.GetAsync`. Their signatures can say anything.
fn assembly(code: &[u8], own: &[u8], other: &[u8], rows: [u32; 2]) -> Vec<u8> {
    let [methods, members] = rows;
    let long = |number: usize| u32::try_from(number).unwrap().to_le_bytes();
    let names = b"\0Made\0Kind\0System.Net.Http\0HttpClient\0GetAsync\0CheckValidationResult\0";
    let mut names = names.to_vec();
    // Makes places in it four bytes wide.
    names.resize(1 << 16 | 4, 0);
    let mut blobs = vec![0];
    let [own, other] = [own, other].map(|signature| {
        let at = blobs.len();
        let length = 0xc000_0000 | u32::try_from(signature.len()).unwrap();
        blobs.extend(length.to_be_bytes());
        blobs.extend(signature);
        long(at)
    });
    blobs.resize(blobs.len().max(1 << 16).next_multiple_of(4), 0);
    let width = if members.max(methods) < 1 << 13 { 2 } else { 4 };
    let tables = |code: usize| {
        let mut out = vec![0, 0, 0, 0, 2, 0, 5, 1];
        let present: u64 = 1 << 1 | 1 << 2 | 1 << 6 | 1 << 10;
        out.extend(present.to_le_bytes());
        out.extend([0; 8]);
        for rows in [1, 1, methods, members] {
            out.extend(rows.to_le_bytes());
        }
        // The type of another assembly, then its own and the method.
        for part in [
            &[0; 2][..],
            &long(27),
            &long(11),
            &[0; 4],
            &long(6),
            &long(1),
        ] {
            out.extend(part);
        }
        out.extend([0, 0, 1, 0, 1, 0]);
        // Where the first method after those of this type is named, it is wider.
        if methods >= 1 << 16 {
            out.extend([0, 0]);
        }
        for _ in 0..methods {
            for part in [&long(code)[..], &[0; 4], &long(47), &own, &[1, 0]] {
                out.extend(part);
            }
        }
        for _ in 0..members {
            out.extend(&[9, 0, 0, 0][..width]);
            out.extend(long(38));
            out.extend(other);
        }
        out.resize(out.len().next_multiple_of(4), 0);
        out
    };
    let metadata = |code: usize| {
        let tables = tables(code);
        let mut out = b"BSJB\x01\0\x01\0\0\0\0\0\x04\0\0\0v4\0\0\0\0\x03\0".to_vec();
        let mut at = out.len() + 48;
        let streams: [(&[u8], &[u8]); 3] = [
            (b"#~\0\0", &tables),
            (b"#Strings\0\0\0\0", &names),
            (b"#Blob\0\0\0", &blobs),
        ];
        for (name, stream) in streams {
            out.extend(long(at));
            out.extend(long(stream.len()));
            out.extend(name);
            at += stream.len();
        }
        for (_, stream) in streams {
            out.extend(stream);
        }
        out
    };
    let section = 0x1000;
    let start = section + 72 + metadata(0).len();
    let mut content = vec![0; 72];
    content[8..12].copy_from_slice(&long(section + 72));
    content.extend(metadata(start));
    content.extend([3, 0x30, 8, 0]);
    content.extend(long(code.len()));
    content.extend([0; 4]);
    content.extend(code);
    let mut out = b"MZ".to_vec();
    out.resize(60, 0);
    out.extend(long(64));
    out.extend(b"PE\0\0\x4c\x01\x01\0");
    out.resize(out.len() + 12, 0);
    out.extend([224, 0, 2, 0]);
    let options = out.len();
    out.extend([0x0b, 1]);
    out.resize(options + 208, 0);
    out.extend(long(section));
    out.extend(long(72));
    out.resize(options + 224, 0);
    out.extend(b".text\0\0\0");
    for number in [content.len(), section, content.len(), 0x400] {
        out.extend(long(number));
    }
    out.resize(0x400, 0);
    out.extend(content);
    out
}

#[test]
fn assemblies_that_repeat_what_they_give_to_calls_are_read_in_time() {
    let plain: &[u8] = &[0x20, 1, 0x12, 5, 0x0e];
    let texts = |count: u32| {
        let mut out = vec![0x20];
        out.extend((0xc000_0000 | count).to_be_bytes());
        out.resize(out.len() + count as usize + 1, 0x0e);
        out
    };
    let open = [2, 3, 0x28, 1, 0, 0, 0x0a, 0x26];
    let is_open = |name: &str, bytes: &[u8]| {
        let reasons = is_cheap(name, bytes);
        assert!(reasons.contains("only known when it runs"), "{reasons}");
    };
    is_open("plain.dll", &assembly(&open, plain, plain, [1; 2]));
    // Each member has the same signature, which is long.
    is_open(
        "many.dll",
        &assembly(&open, plain, &texts(4 << 20), [1, 200]),
    );
    // Each call takes many arguments.
    let calls = [&[0x28, 1, 0, 0, 6, 0x26].repeat(1 << 20)[..], &open].concat();
    is_open(
        "calls.dll",
        &assembly(&calls, &texts(60_000), plain, [1; 2]),
    );
    let calls = [&[0x28, 1, 0, 0, 6, 0x26].repeat(1 << 20)[..], &open].concat();
    is_cheap("calls.dll", &assembly(&calls, &texts(1000), plain, [1; 2]));
    // Sixteen ways lead to one place with a thousand values, and then each of a
    // million cases to another.
    let mut code = open.to_vec();
    let way = 1000 * 2 + 5;
    for one in 0..16_u32 {
        for value in 0..1000 {
            code.extend([0x11, ((one * 16 + value / 64) & 0xff) as u8]);
        }
        code.push(0x38);
        code.extend(((15 - one) * way).to_le_bytes());
    }
    code.extend([0x16, 0x45]);
    code.extend((1_u32 << 20).to_le_bytes());
    code.extend([1, 0, 0, 0].repeat(1 << 20));
    code.extend([0, 0, 0x2a]);
    is_open("cases.dll", &assembly(&code, plain, plain, [1; 2]));

    // Methods that are asked whether a certificate will do. Four variables are one
    // of several things, and then there is a switch with many ways to one place.
    let asked: &[u8] = &[0, 4, 2, 0x1c, 0x1c, 0x1c, 8];
    let ways = |count: usize| {
        let mut code = Vec::new();
        for variable in 0..4 {
            for value in [&[0x16][..], &[0x17], &[0x7e, 1, 0, 0, 4], &[2]] {
                code.extend([2, 0x2c, value.len() as u8 + 1]);
                code.extend(value);
                code.push(0x0a + variable);
            }
        }
        code.extend([2, 0x45]);
        code.extend(u32::try_from(count).unwrap().to_le_bytes());
        code.extend([0; 4].repeat(count));
        code.extend([0x17, 0x2a]);
        code
    };
    is_cheap("ways.dll", &assembly(&ways(1 << 20), asked, plain, [1; 2]));
    let shared = assembly(&ways(200), asked, plain, [500_000, 1]);
    let reasons = is_cheap("shared.dll", &shared);
    assert!(reasons.contains("too much work"), "{reasons}");
}

#[test]
fn projects_say_what_they_set_and_not_what_they_refer_to() {
    let read = |line: &str| {
        let text = format!("<Project>\n  <ItemGroup>\n    {line}\n  </ItemGroup>\n</Project>\n");
        let mut detector = Cryptography::of_source([]);
        let detectors: &mut [&mut dyn Detector] = &mut [&mut detector];
        let limits = Limits::default();
        state(&walk::bytes(text.as_bytes(), "A.csproj", detectors, limits)).to_owned()
    };
    for line in [
        r#"<Using Include="System.Security.Cryptography" />"#,
        r#"<PackageReference Include="System.Security.Cryptography.Xml" Version="1.0.0" />"#,
    ] {
        assert_eq!(read(line), "covered", "{line}");
    }
    for line in [
        r#"<Exec Command="openssl enc -aes-256-cbc" />"#,
        r#"<Using Include="A" /><Exec Command="openssl enc -aes-256-cbc" />"#,
    ] {
        assert_ne!(read(line), "covered", "{line}");
    }
}

#[test]
fn csharp_source_is_read_in_other_encodings() {
    let text = "// é\nusing System.Security.Cryptography; class A { object a = MD5.Create(); }";
    let read = |bytes: &[u8]| {
        let mut detector = Cryptography::of_source([]);
        let detectors: &mut [&mut dyn Detector] = &mut [&mut detector];
        walk::bytes(bytes, "A.cs", detectors, Limits::default())
    };
    let latin: Vec<u8> = text.chars().map(|c| c as u8).collect();
    let little = text.encode_utf16().flat_map(u16::to_le_bytes);
    let little: Vec<u8> = [0xff, 0xfe].into_iter().chain(little).collect();
    let big = text.encode_utf16().flat_map(u16::to_be_bytes);
    let big: Vec<u8> = [0xfe, 0xff].into_iter().chain(big).collect();
    let marked = format!("\u{feff}{text}");
    for bytes in [text.as_bytes(), marked.as_bytes(), &latin, &little, &big] {
        assert_eq!(used(&read(bytes)), ["MD5"], "{:?}", &bytes[..8]);
    }
    // `é…`, which is one line in the encoding of Windows.
    let windows = b"using System.Security.Cryptography; class A { // \xe9\x85 MD5.Create();\n }";
    assert_eq!(used(&read(windows)), [""; 0]);
}

#[test]
fn broken_csharp_source_is_not_said_to_be_read() {
    let using = "using System.Security.Cryptography;\n";
    for text in [
        "class A { /*",
        "class A { string a = \"",
        "class A { string a = @\"",
        "class A { string a = \"\"\"",
        "class A { void F() { a( } }",
        "class A { } }",
        "class A {",
        "#if A\nclass A { }",
        "class A { }\n#endif",
    ] {
        let answer = csharp_source(&format!("{using}{text}"));
        assert_eq!(state(&answer), "not-covered", "{text}");
    }
    // Nothing breaks it, wherever the file ends.
    for whole in [
        include_str!("corpus/src/joined/csharp/src/Keys.cs"),
        include_str!("corpus/src/joined/csharp/src/Flow.cs"),
    ] {
        for end in (0..whole.len()).step_by(17) {
            for text in [&whole[..end], &whole[end..]] {
                let said = unread(&csharp_source(text));
                assert!(!said.contains("broke this tool"), "{end}: {said}");
            }
        }
    }
}

#[test]
fn csharp_syntax_that_never_ends_does() {
    let using = "using System.Security.Cryptography;\n";
    let body = |body: &str| {
        format!("{using}class A {{ void F(byte[] d) {{\nMD5.HashData(d);\n{body}\n}} }}\n")
    };
    let pairs = |open: &str, close: &str| open.repeat(100_000) + &close.repeat(100_000);
    let value = |text: &str| body(&format!("x = {text};"));
    for (name, text) in [
        ("signs.cs", body(&";".repeat(20 << 20))),
        ("calls.cs", body(&pairs("MD5.HashData(", ")"))),
        ("blocks.cs", body(&pairs("{", "}"))),
        ("classes.cs", using.to_owned() + &pairs("class A { ", "}")),
        ("chain.cs", value(&format!("a{}", ".a()".repeat(500_000)))),
        ("less.cs", value(&format!("a{}", " < a".repeat(500_000)))),
        ("types.cs", body(&format!("a{};", "<a".repeat(500_000)))),
        ("tuples.cs", body(&"(a, b, c) d;".repeat(100_000))),
        ("choice.cs", value(&("a ? b : ".repeat(200_000) + "a"))),
        ("lambdas.cs", value(&("b => ".repeat(100_000) + "a"))),
        (
            "switches.cs",
            value(&("a".to_owned() + &pairs(" switch { _ => a", "}"))),
        ),
        (
            "patterns.cs",
            value(&("a is ".to_owned() + &pairs("{ A: ", "}"))),
        ),
        ("casts.cs", value(&("(RSA) ".repeat(200_000) + "a"))),
        ("made.cs", value(&pairs("new A { a = ", "}"))),
        (
            "holes.cs",
            value(&format!("$\"{}\"", "{a}".repeat(300_000))),
        ),
        (
            "query.cs",
            value(&("from a in b ".repeat(200_000) + "select a")),
        ),
        // Ways to derive a key within each other, and very many of them.
        (
            "within.cs",
            format!(
                "{using} {}",
                (0..100).map(|at| format!("class Hkdf{at} {{ ")).collect::<String>()
            ) + &(0..50_000)
                .map(|at| format!("byte[] Hkdf{at}(byte[] a) => SHA256.HashData(a); "))
                .collect::<String>()
                + &"}".repeat(100),
        ),
        (
            "local.cs",
            body(
                &(0..50_000)
                    .map(|at| format!("byte[] Hkdf{at}() => SHA256.HashData(d); "))
                    .collect::<String>(),
            ),
        ),
        // Commands that are made of each other, or are started very often.
        (
            "commands.cs",
            format!(
                "using System.Diagnostics; class A {{ void F(string s) {{ {} {} }} }}",
                "s += s + \"md5\" + s;".repeat(20_000),
                "Process.Start(\"openssl\", s);".repeat(20_000)
            ),
        ),
        (
            "lists.cs",
            format!(
                "using System.Diagnostics; class A {{ void F() {{ var w0 = new List<string>();
                 {} Process.Start(\"openssl\", w900); }} }}",
                (0..900)
                    .map(|at| format!(
                        "var w{} = new List<string>(w{at}) {{ \"md5\" }}; w{}.AddRange(w{at});",
                        at + 1,
                        at + 1
                    ))
                    .collect::<String>()
            ),
        ),
        (
            "started.cs",
            format!(
                "using System.Diagnostics; class A {{ void F() {{ var i = new ProcessStartInfo(\"openssl\");
                 {} {} }} }}",
                "i.ArgumentList.Add(\"md5\"); i.Arguments += \"md5 \";".repeat(10_000),
                "Process.Start(i);".repeat(20_000)
            ),
        ),
        (
            "calls.cs",
            format!(
                "using System.Diagnostics; class A {{ {} }}",
                (0..5_000)
                    .map(|at| format!(
                        "void F{at}(string s, params string[] w) {{ F{}(s + s, w); F{}(\"a\", s, s);
                         Process.Start(s, w); }}",
                        (at + 1) % 5_000,
                        (at * 7) % 5_000
                    ))
                    .collect::<String>()
            ),
        ),
        ("builds.cs", using.to_owned() + &"#if A\n".repeat(200_000)),
        (
            "others.cs",
            body(&format!(
                "#if A\n{}#endif\n",
                "#elif B\n{\n".repeat(200_000)
            )),
        ),
        (
            "each.cs",
            body(&("foreach (var a in b) ".repeat(100_000) + ";")),
        ),
    ] {
        is_cheap_source(name, text.as_bytes());
    }
}

#[test]
fn csharp_names_that_lead_everywhere_end_somewhere() {
    let using = "using System.Security.Cryptography;\n";
    let many =
        |count: usize, one: &dyn Fn(usize) -> String| -> String { (0..count).map(one).collect() };
    let class = |members: &str| format!("{using}class A {{\n{members}\n}}\n");
    let create = "HashAlgorithm.Create(a20000);".repeat(2_000);
    let sums = many(20_000, &|index| {
        format!("const string a{} = a{index} + a{index};\n", index + 1)
    });
    let circle = many(20_000, &|index| {
        let (one, other) = ((index + 1) % 20_000, index * 7 % 20_000);
        format!("const string a{index} = a{one} + a{other};\n")
    });
    let same = many(20_000, &|index| {
        format!("string G(string a, int b) {{ return G(a, {index}); }}\n")
    });
    let wide = many(2_000, &|index| {
        let all: Vec<_> = (index + 1..index + 60)
            .map(|index| format!("I{index}"))
            .collect();
        format!("interface I{index} : {} {{ }}\n", all.join(", "))
    });
    let long = "n".repeat(1 << 20);
    let calls = "MD5.Create(); G();".repeat(20_000);
    for (name, text) in [
        (
            "sums.cs",
            class(&format!(
                "const string a0 = \"MD5\"; {sums} void F() {{ {create} }}"
            )),
        ),
        (
            "circle.cs",
            class(&format!("{circle} void F() {{ {create} }}")),
        ),
        (
            "same.cs",
            class(&format!(
                "{same} void F() {{ MD5.Create(); {} }}",
                "G(a, 1);".repeat(20_000)
            )),
        ),
        (
            "above.cs",
            many(20_000, &|index| {
                format!(
                    "class A{index} : A{} {{ void F() {{ G(); }} }}\n",
                    index + 1
                )
            }) + &class(&format!("void F() {{ {calls} }}")),
        ),
        (
            "wide.cs",
            format!("{using}{wide} class A : I0 {{ void F() {{ {calls} }} }}"),
        ),
        (
            "usings.cs",
            many(20_000, &|index| format!("using P{index};\n"))
                + &class(&format!("void F() {{ {calls} }}")),
        ),
        (
            "aliases.cs",
            many(5_000, &|index| {
                format!("using P{index} = P{}.A;\n", index + 1)
            }) + &class(&format!(
                "void F() {{ MD5.Create(); {} }}",
                "P0 a;".repeat(20_000)
            )),
        ),
        (
            "names.cs",
            format!("{using}class {long} {{ void {long}() {{ {calls} }} }}"),
        ),
        (
            "path.cs",
            format!(
                "{using}namespace a{} {{ class A {{ void F() {{ {calls} }} }} }}",
                ".a".repeat(200_000)
            ),
        ),
        (
            "made.cs",
            class(
                &(many(30_000, &|index| {
                    format!("Aes G{index}() {{ return G{}(); }}\n", index + 1)
                }) + &format!(
                    "void F() {{ {} }}",
                    "G0().Mode = CipherMode.CBC;".repeat(10_000)
                )),
            ),
        ),
    ] {
        is_cheap_source(name, text.as_bytes());
    }
}

fn go_source(text: &str) -> Value {
    let mut detector = Cryptography::of_source([]);
    let detectors: &mut [&mut dyn Detector] = &mut [&mut detector];
    walk::bytes(text.as_bytes(), "a.go", detectors, Limits::default())
}

fn names(answer: &Value) -> Vec<String> {
    let all = answer["findings"]["cryptography"].as_array().unwrap();
    all.iter()
        .map(|finding| finding["name"].as_str().unwrap().to_owned())
        .collect()
}

#[test]
fn go_source_is_read_as_go_reads_it() {
    let program = |import: &str, body: &str| {
        names(&go_source(&format!(
            "package a\n{import}\nfunc f() {{\n{body}\n}}\n"
        )))
    };
    let md5 = "import \"crypto/md5\"";
    assert_eq!(program(md5, "md5.New()"), ["MD5"]);
    assert_eq!(program("import m \"crypto/md5\"", "m.New()"), ["MD5"]);
    assert_eq!(program("import . \"crypto/md5\"", "New()"), ["MD5"]);
    // Packages with another name than the end of their path.
    let simd = "import \"github.com/minio/md5-simd\"";
    assert_eq!(program(simd, "md5simd.NewServer()"), ["MD5"]);
    let simd = "import \"github.com/minio/sha256-simd\"";
    assert_eq!(program(simd, "sha256.Sum256(b)"), ["SHA-256"]);
    // The number of a hash makes it, or is given to who does.
    let numbers = "import (\n\"crypto\"\n_ \"crypto/sha1\"\n)";
    assert_eq!(program(numbers, "h := crypto.SHA1.New()"), ["SHA-1"]);
    assert_eq!(program(numbers, "sign(key, crypto.SHA256, d)"), ["SHA-256"]);
    let choice = "switch h {\ncase crypto.SHA1, crypto.MD5:\n}";
    assert!(program(numbers, choice).is_empty());
    // None of these calls it.
    for body in [
        "// md5.New()",
        "/* md5.New() */",
        "x := \"md5.New()\"",
        "x := `md5.New()`",
        "a.md5.New()",
        "sha1.New()",
    ] {
        assert!(program(md5, body).is_empty(), "{body}");
    }
    let rsa = "import \"crypto/rsa\"\nconst bits = 2048";
    let make = "rsa.GenerateKey(r, bits)";
    assert_eq!(program(rsa, make), ["RSA-2048"]);
    assert_eq!(program(rsa, &format!("bits := 3072; {make}")), ["RSA-3072"]);
    // Whatever these are, they aren't the constant.
    for body in [
        "bits := g()",
        "bits := 2048 * n",
        "bits := 1024; bits = g()",
    ] {
        assert_eq!(program(rsa, &format!("{body}; {make}")), ["RSA"], "{body}");
    }
    let taken = go_source(&format!(
        "package a\n{rsa}\nfunc f(r io.Reader, bits int) {{ {make} }}"
    ));
    assert_eq!(names(&taken), ["RSA"]);
    let modes = "import (\"crypto/aes\"; \"crypto/cipher\"; \"crypto/des\")";
    let two = "a, _ := aes.NewCipher(k); b, _ := des.NewCipher(k);";
    let found = program(modes, &format!("{two} cipher.NewCTR(b, iv)"));
    assert_eq!(found, ["AES", "DES", "DES-CTR"]);
    let found = program(modes, &format!("{two} cipher.NewCTR(c, iv)"));
    assert_eq!(found, ["AES", "DES", "Unknown cipher-CTR"]);
}

#[test]
fn broken_go_source_is_not_said_to_be_read() {
    for text in [
        "package a /*",
        "package a\nvar x = `",
        "package a\nvar x = \"\\",
    ] {
        let answer = go_source(text);
        assert_eq!(state(&answer), "not-covered", "{text}");
        assert!(unread(&answer).contains("not whole"), "{answer}");
    }
    // Nothing breaks it, wherever the file ends.
    let whole = include_str!("corpus/src/go/planted/main.go");
    for end in (0..whole.len()).step_by(7) {
        let said = unread(&go_source(&whole[..end]));
        assert!(!said.contains("broke this tool"), "{end}: {said}");
    }
}

#[test]
fn calls_in_calls_end_somewhere() {
    let start = Instant::now();
    let calls = "sha256.Sum256(hmac.New(".repeat(200_000);
    let imports = "import (\"crypto/hmac\"; \"crypto/sha256\")";
    let answer = go_source(&format!("package a\n{imports}\nfunc f() {{ {calls} }}"));
    assert!(start.elapsed() < limit::seconds(20));
    assert!(unread(&answer).contains("too much work"), "{answer}");
}

#[test]
fn go_wrapper_cycles_keep_the_known_digest_and_report_the_open_argument() {
    let answer = go_source(
        r#"package p
import ("crypto/hmac"; "crypto/sha256"; "hash")
func first(h func() hash.Hash, key []byte) hash.Hash {
    if len(key) > 0 { return second(h, key[1:]) }
    return hmac.New(h, key)
}
func second(h func() hash.Hash, key []byte) hash.Hash { return first(h, key) }
func Seal(key []byte) hash.Hash { return second(sha256.New, key) }
"#,
    );
    assert!(names(&answer).iter().any(|name| name == "HMAC-SHA-256"));
    assert!(unread(&answer).contains("chosen when it runs"), "{answer}");
}

#[test]
fn go_open_digest_calls_report_incomplete_coverage() {
    let answer = go_source(
        r#"package p
import ("crypto/hmac"; "hash")
type Factory interface { Hash() hash.Hash }
func Seal(f Factory, key []byte) hash.Hash { return hmac.New(f.Hash, key) }
"#,
    );
    assert_eq!(names(&answer), ["HMAC"]);
    assert_eq!(state(&answer), "partial", "{answer}");
    assert!(unread(&answer).contains("chosen when it runs"), "{answer}");
}

#[test]
fn go_key_derivation_reads_only_the_hash_argument() {
    let answer = go_source(
        r#"package p
import ("crypto/hkdf"; "crypto/sha256"; "crypto/sha512"; "hash"; "golang.org/x/crypto/pbkdf2")
func archive(h func() hash.Hash, salt []byte) []byte {
    return pbkdf2.Key([]byte("test"), salt, 1, 32, h)
}
func seal(h func() hash.Hash, salt []byte) ([]byte, error) {
    return hkdf.Key[hash.Hash](h, []byte("test"), salt, "", 32)
}
func Derive() {
    _ = archive(sha512.New384, nil)
    _, _ = seal(sha256.New, nil)
}
"#,
    );
    assert_eq!(
        names(&answer),
        ["HKDF-SHA-256", "PBKDF2-SHA-384", "SHA-256", "SHA-384"]
    );
    assert_eq!(state(&answer), "covered", "{answer}");
}

#[test]
fn a_go_wrapper_name_needs_its_library_binding() {
    let clean = go_source(
        r#"package p
import (mac "crypto/hmac"; "hash")
type builder struct{}
func (builder) New(func() hash.Hash, []byte) string { return "label" }
func label(mac builder, key []byte) string { return mac.New(nil, key) }
var _ = mac.Equal
"#,
    );
    assert!(names(&clean).is_empty(), "{clean}");
    assert_eq!(state(&clean), "covered", "{clean}");
}

#[test]
fn go_reports_callers_in_other_files_of_the_package() {
    let first = br#"package p
import ("crypto/hmac"; "crypto/sha256"; "hash")
func tag(h func() hash.Hash) hash.Hash { return hmac.New(h, nil) }
func Stamp() hash.Hash { return tag(sha256.New) }
"#;
    let next = br#"package p
import "crypto/sha512"
var _ = tag(sha512.New384)
"#;
    let mut detector = Cryptography::of_source([]);
    let detectors: &mut [&mut dyn Detector] = &mut [&mut detector];
    let answer = walk::bytes(
        &zip(&[("stamp.go", first), ("archive.go", next)]),
        "p.zip",
        detectors,
        Limits::default(),
    );
    assert!(names(&answer).iter().any(|name| name == "HMAC-SHA-256"));
    assert!(
        unread(&answer).contains("calls from other Go files"),
        "{answer}"
    );
}

#[test]
fn go_hash_new_uses_the_digest_given_to_its_wrapper() {
    let answer = go_source(
        r#"package p
import ("crypto"; _ "crypto/sha512"; "hash")
func stamp(id crypto.Hash) hash.Hash { return id.New() }
func Stamp() hash.Hash { return stamp(crypto.SHA384) }
"#,
    );
    assert_eq!(names(&answer), ["SHA-384"], "{answer}");
    let places = answer["findings"]["cryptography"][0]["occurrences"].to_string();
    assert!(places.contains("crypto.Hash.New"), "{answer}");
    assert_eq!(state(&answer), "covered", "{answer}");
}

#[test]
fn go_digest_factory_expressions_have_their_digest() {
    let answer = go_source(
        r#"package p
import ("crypto/hmac"; "crypto/sha256"; "hash"; "golang.org/x/crypto/sha3"; simd "github.com/minio/sha256-simd")
type Factory func() hash.Hash
func macs(key []byte) {
    _ = hmac.New(func() hash.Hash { return sha256.New() }, key)
    _ = hmac.New((sha256.New), key)
    _ = hmac.New(Factory(sha256.New), key)
    _ = hmac.New((func() hash.Hash)(sha256.New), key)
    _ = hmac.New(simd.New, key)
    _ = hmac.New(sha3.New256, key)
}
"#,
    );
    let mac = &answer["findings"]["cryptography"];
    assert_eq!(state(&answer), "covered", "{answer}");
    let count = |name: &str| {
        mac.as_array()
            .unwrap()
            .iter()
            .find(|finding| finding["name"] == name)
            .unwrap()["occurrences"]
            .as_array()
            .unwrap()
            .len()
    };
    assert_eq!(count("HMAC-SHA-256"), 5, "{answer}");
    assert_eq!(count("HMAC-SHA3-256"), 1, "{answer}");

    let answer = go_source(
        r#"package p
import ("crypto/hmac"; "crypto/sha256"; "hash")
func Factory(func() hash.Hash) func() hash.Hash { return nil }
func mac(key []byte) { _ = hmac.New(Factory(sha256.New), key) }
"#,
    );
    assert!(unread(&answer).contains("chosen when it runs"), "{answer}");

    let answer = go_source(
        r#"package p
type factory func() int
type builder struct{}
func (builder) New(factory, []byte) int { return 0 }
func piece() int { return 0 }
func read(b builder) { _ = b.New(factory(piece), nil) }
"#,
    );
    assert!(names(&answer).is_empty(), "{answer}");
    assert_eq!(state(&answer), "covered", "{answer}");
}

#[test]
fn go_hkdf_extract_uses_the_first_argument() {
    let answer = go_source(
        r#"package p
import ("crypto/hkdf"; "crypto/sha256"; x "golang.org/x/crypto/hkdf"; "golang.org/x/crypto/pbkdf2"; "golang.org/x/crypto/sha3")
func derive(secret []byte) {
    _, _ = hkdf.Extract(sha256.New, secret, nil)
    _, _ = hkdf.Expand(sha256.New, secret, "", 32)
    _ = x.Extract(sha256.New, secret, nil)
    _ = pbkdf2.Key(secret, nil, 1, 32, sha3.New256)
}
"#,
    );
    assert_eq!(
        names(&answer),
        ["HKDF-SHA-256", "PBKDF2-SHA3-256", "SHA-256", "SHA3-256"]
    );
    let occurrences = &answer["findings"]["cryptography"][0]["occurrences"];
    assert!(
        occurrences
            .to_string()
            .contains("golang.org/x/crypto/hkdf.Extract"),
        "{answer}"
    );
}

#[test]
fn go_reuses_a_digest_forwarded_to_many_calls() {
    let source = format!(
        "package p\nimport (\"crypto/hmac\"; \"crypto/sha256\"; \"hash\")\n\
         func tag(h func() hash.Hash) {{ {} }}\nfunc tags() {{ {} }}",
        "hmac.New(h, nil);".repeat(1_000),
        "tag(sha256.New);".repeat(1_000),
    );
    let answer = go_source(&source);
    assert_eq!(names(&answer), ["HMAC-SHA-256", "SHA-256"], "{answer}");
    assert_eq!(state(&answer), "covered", "{answer}");
}

#[test]
fn go_limits_digest_work_without_discarding_plain_findings() {
    use std::fmt::Write as _;
    let mut source =
        String::from("package p\nimport (\"crypto/hmac\"; \"crypto/sha256\")\nfunc tag() {\n");
    for index in 0..140_000 {
        writeln!(source, "const n{index} = {index}").unwrap();
    }
    source.push_str("_ = hmac.New(sha256.New, nil)\n}\n");
    let answer = go_source(&source);
    assert_eq!(names(&answer), ["HMAC-SHA-256", "SHA-256"], "{answer}");
    assert!(
        unread(&answer).contains("digest arguments were not all followed"),
        "{answer}"
    );
}

#[test]
fn go_reports_one_reason_for_an_open_digest_in_a_package() {
    let mut detector = Cryptography::of_source([]);
    let detectors: &mut [&mut dyn Detector] = &mut [&mut detector];
    let one = br#"package p
import ("crypto/hmac"; "hash")
func Tag(h func() hash.Hash) hash.Hash { return hmac.New(h, nil) }
"#;
    let two = b"package p\n";
    let answer = walk::bytes(
        &zip(&[("tag.go", one), ("p.go", two)]),
        "p.zip",
        detectors,
        Limits::default(),
    );
    assert_eq!(
        unread(&answer).matches("chosen when it runs").count(),
        1,
        "{answer}"
    );
}

#[test]
fn a_large_go_wrapper_graph_takes_bounded_work() {
    use std::fmt::Write as _;
    let mut source = String::from(
        "package p\nimport (\"crypto/hmac\"; \"crypto/sha256\"; \"hash\")\n\
         func f0(h func() hash.Hash) { _ = hmac.New(h, nil) }\n",
    );
    for index in 1..=10_000 {
        let before = index - 1;
        writeln!(
            source,
            "func f{index}(h func() hash.Hash) {{ f{before}(h) }}"
        )
        .unwrap();
    }
    source.push_str("func Stamp() { f10000(sha256.New) }\n");
    let start = Instant::now();
    let answer = go_source(&source);
    assert!(start.elapsed() < limit::seconds(20));
    assert!(unread(&answer).contains("chosen when it runs"), "{answer}");
}

#[test]
fn an_import_that_is_not_followed_is_named() {
    let answer = |import: &str| go_source(&format!("\u{feff}package main\nimport {import}\n"));
    for import in [
        ". \"example.com/crypto/thing\"",
        "_ \"example.com/crypto/thing\"",
        "\"example.com/crypto/thing\"",
    ] {
        let answer = answer(import);
        assert!(
            unread(&answer).contains("cryptography of its own"),
            "{answer}"
        );
    }
    assert!(unread(&answer(r#""crypto/\x6dd5""#)).contains("not read"));
    assert_eq!(state(&answer("\"fmt\"")), "covered");
}

/// Each of these took minutes or gigabytes once.
#[test]
fn go_source_that_asks_for_too_much_ends_somewhere() {
    let many =
        |count: usize, one: &dyn Fn(usize) -> String| -> String { (0..count).map(one).collect() };
    let text = |import: &str, body: &str| {
        format!("package main\nimport (\n{import}\n)\nfunc f() {{\n{body}\n}}\n")
    };
    let aes = "a \"crypto/aes\"";
    let named = "a.NewCipher(k);".repeat(20_000);
    let long = format!(
        "package main\nimport {aes}\nfunc {}() {{{named}}}\n",
        "f".repeat(1 << 20)
    );
    let imports = many(50_000, &|index| format!("a{index} \"x/{index}\"\n"));
    let open = many(3_000, &|index| format!(". \"x/{index}\"\n"));
    let path = format!("a \"{}\"", "x".repeat(4 << 20));
    for (name, text) in [
        ("caller.go", long),
        ("signs.go", ";".repeat(40 << 20)),
        (
            "small.go",
            text(
                "a \"golang.org/x/crypto/salsa20/salsa\"",
                &"a.b(1);".repeat(4 << 20),
            ),
        ),
        ("method.go", text(&imports, &"b.ECDH(k);".repeat(50_000))),
        ("open.go", text(&open, &"b;".repeat(100_000))),
        ("path.go", text(&path, &"a.b;".repeat(20_000))),
        (
            "nested.go",
            text("h \"crypto/hmac\"", &"h.New(".repeat(8_000)),
        ),
    ] {
        is_cheap_source(name, text.as_bytes());
    }
    let own = many(20_000, &|index| {
        format!("a{index} \"x.y/crypto/{index}\"\n")
    });
    let own = text(&own, "");
    let modules: Vec<_> = (0..20_000)
        .map(|index| (format!("{index}/go.mod"), format!("module q/{index}")))
        .collect();
    let mut files: Vec<_> = modules
        .iter()
        .map(|(name, text)| (&name[..], text.as_bytes()))
        .collect();
    let module = format!("module {}", "m".repeat(8 << 20));
    let calls = text(aes, &"a.NewCipher(k);".repeat(50_000));
    files.extend([("a.go", own.as_bytes()), ("b/go.mod", module.as_bytes())]);
    files.push(("b/b.go", calls.as_bytes()));
    is_cheap_source("modules.zip", &zip(&files));
}

#[test]
fn many_uses_that_look_the_same_are_joined_in_time() {
    let calls = "md5.New()\n".repeat(50_000);
    let source = format!("package main\nimport \"crypto/md5\"\nfunc main() {{\n{calls}}}\n");
    let mut detector = Cryptography::of_source([]).naming_all();
    let detectors: &mut [&mut dyn Detector] = &mut [&mut detector];
    let mut source = walk::bytes(source.as_bytes(), "a.go", detectors, Limits::default());
    let mut built = source.clone();
    for place in built["findings"]["cryptography"][0]["occurrences"]
        .as_array_mut()
        .unwrap()
    {
        place["evidence"] = "own-call".into();
        place["source"] = "b.go:1".into();
    }
    let start = Instant::now();
    oyzu_cbom::join::join(&mut source, &mut [("b".to_owned(), &mut built)]);
    assert!(start.elapsed() < limit::seconds(20));
    assert!(source.to_string().contains("\"unknown\":50000"));
}

#[test]
fn deep_and_wide_rust_source_ends_somewhere() {
    const MANY: usize = 300_000;
    let sources = [
        "a::<".repeat(MANY),
        "mod a { use sha2::Sha256; fn f() { Sha256::new(); ".repeat(MANY / 10),
        format!("use {}b", "a::{".repeat(MANY)),
        format!("use {}::{{{}}};", "a".repeat(1 << 20), "b,".repeat(MANY)),
        "use sha2::Sha256; ".repeat(MANY / 10) + &"Sha256::new(); ".repeat(MANY / 10),
        "use sha2::*; use ring::digest::*; ".repeat(MANY / 10) + &"b; ".repeat(MANY),
        "type A = Hmac<A<A<A<A>>>>; ".repeat(MANY / 10),
        format!("r{}\"{}", "#".repeat(MANY), "#".repeat(MANY)),
        "impl A<B> for C { fn f() { md5::compute(1); } }".repeat(MANY / 10),
        "/*".repeat(MANY),
        format!("use ring::{}::*;{}", "a".repeat(100_000), "b;".repeat(MANY)),
        format!("use ring::{}::*;{}", "a".repeat(1_000), "b;".repeat(MANY)),
        "mod a{".repeat(MANY) + &"impl {}".repeat(MANY),
        "mod a{".repeat(100) + &"impl {}".repeat(MANY),
        "mod a{".repeat(60_000) + &"impl a{".repeat(60_000),
        format!("mod {}{{{}", "a".repeat(1 << 20), "impl b{".repeat(100_000)),
        format!("mod {}{{{}", "a".repeat(1_000), "impl b{}".repeat(MANY)),
        "type a ".repeat((2 << 20) - 1),
        "const a ".repeat((2 << 20) - 1),
        "a<".repeat(1 << 20),
        ";".repeat(60 << 20),
        format!("use {}{{{}", "a::".repeat(30), "ring::*,".repeat(MANY)),
        "a::from_name;".repeat(MANY),
    ];
    for source in sources {
        is_cheap("lib.rs", source.as_bytes());
    }
}

#[test]
fn rust_source_that_cannot_be_read_says_so() {
    for source in [
        "fn f() { /* sha2::Sha256::new()",
        "let a = \"",
        "\u{0}\u{1}'\\",
    ] {
        is_reported("lib.rs", source.as_bytes(), "could not be taken apart");
    }
    is_reported("lib.rs", b"use ring as r; \xff", "could not be taken apart");
    is_reported("lib.rs", b"pub use ring as mine;", "hands on");
    is_reported("lib.rs", b"use my_crypto::seal;", "my_crypto");
    for macros in [
        "macro_rules! h { ($t:ident) => { sha1::$t::new() } }",
        "macro_rules! h { ($t:ident) => { use sha1::$t; } }",
        "use sha2 as s; macro_rules! h { ($t:ident) => { s::$t::new() } }",
    ] {
        is_reported("lib.rs", macros.as_bytes(), "by what it is given");
    }
    for call in [
        "fn f() { openssl::hash::MessageDigest::from_name(\"md5\"); }",
        "use openssl::symm::Cipher; fn f(n: Nid) { Cipher::from_nid(n); }",
    ] {
        is_reported("lib.rs", call.as_bytes(), "by its name or number");
    }
    is_reported("lib.rs", b"include!(\"other.inc\");", "another file");
    let manifest = b"[package]\nname = \"a\"\n[dependencies]\nb = { package = \"sha2\" }";
    is_reported("Cargo.toml", manifest, "another name");
}

#[test]
fn rust_library_tls_reports_dynamic_addresses_and_calls() {
    for source in [
        "async fn f(url: String) { tokio_tungstenite::connect_async(url).await; }",
        "fn f() { let connect = redis::Client::open; }",
        "fn f() { redis::Client::open::<String>(address()); }",
    ] {
        is_reported("lib.rs", source.as_bytes(), "only known when it runs");
    }
    is_reported(
        "lib.rs",
        b"use lettre::transport::smtp::client::TlsParameters; fn f(flag: bool) { TlsParameters::builder(String::new()).dangerous_accept_invalid_certs(flag); }",
        "may turn the check of certificates off",
    );
}

const LETTRE: &str = "use lettre::transport::smtp::client::TlsParametersBuilder;
struct Own { b: u8 }
impl Own {
    fn dangerous_accept_invalid_certs(self, _: bool) -> Self { self }
    fn conv(self) -> TlsParametersBuilder { todo!() }
    fn n() -> Self { todo!() }
}
struct H { o: TlsParametersBuilder }
struct P { c: TlsParametersBuilder }
";

/// Whether a file says that the check of certificates is off.
fn turns_off(source: &str) -> bool {
    let answer = scan("lib.rs", source.as_bytes(), Limits::default());
    answer["findings"].to_string().contains("\"off\"")
}

#[test]
fn a_rust_variable_hides_one_of_the_same_name() {
    for body in [
        "fn f(c: Own, o: Option<TlsParametersBuilder>) { if let Some(c) = o { c.CALL; } }",
        "fn f(c: Own, o: Option<TlsParametersBuilder>) { match o { Some(c) => { c.CALL; } None => {} } }",
        "fn f(c: Own, o: TlsParametersBuilder) { match o { P { .. } => {} c @ _ => c.CALL, } }",
        "fn f(c: Own, o: P) { match o { P { c } => c.CALL, } }",
        "fn f(c: Own, o: Vec<TlsParametersBuilder>) { for c in o { c.CALL; } }",
        "fn f(c: Own, o: (TlsParametersBuilder, u8)) { let (c, d) = o; c.CALL; }",
        "fn f(c: Own, p: P) { let P { c } = p; c.CALL; }",
        "fn f(c: Own, o: Option<TlsParametersBuilder>) { let Some(c) = o else { return }; c.CALL; }",
        "fn f(c: Own, mut o: Vec<TlsParametersBuilder>) { while let Some(c) = o.pop() { c.CALL; } }",
        "fn f(c: Own, o: Option<TlsParametersBuilder>) { o.map(|c| c.CALL); }",
        "fn g() { let c = Own::n(); fn h((c, _): (TlsParametersBuilder, u8)) { c.CALL; } }",
    ] {
        let body = body.replace("CALL", "dangerous_accept_invalid_certs(true)");
        assert!(turns_off(&format!("{LETTRE}{body}")), "{body}");
    }
    // After the block it's the type of its own again.
    for body in [
        "fn f(c: Own, o: Option<u8>) { if let Some(c) = o { g(c); } c.CALL; }",
        "fn f(c: Own, o: Option<u8>) { match o { Some(c) => g(c), None => {} } c.CALL; }",
        "fn f(c: Own, o: Vec<u8>) { for c in o { g(c); } c.CALL; }",
        "fn f(c: Own, o: Option<u8>) { o.map(|c| g(c)); c.CALL; }",
        "fn f() { let c = Own { b: 1 }; c.CALL; }",
        "fn f() { let c = Own::n(); c.CALL; }",
        "fn f(o: Own) { let c = o; c.CALL; }",
        "impl Own { fn g(self) { self.CALL; } }",
    ] {
        let body = body.replace("CALL", "dangerous_accept_invalid_certs(true)");
        let answer = scan(
            "lib.rs",
            format!("{LETTRE}{body}").as_bytes(),
            Limits::default(),
        );
        assert_eq!(names(&answer), [""; 0], "{body}");
        assert_eq!(state(&answer), "covered", "{body}: {answer}");
    }
}

#[test]
fn what_follows_a_rust_value_decides_its_type() {
    for body in [
        "fn f(c: Own) { let d = c.conv(); d.CALL; }",
        "fn f() { let d = Own::n().conv(); d.CALL; }",
        "fn f() { let d = Own { b: 1 }.conv(); d.CALL; }",
        "fn f(h: H) { let d = h.o; d.CALL; }",
        "fn f(b: TlsParametersBuilder) { let d = H { o: b }.o; d.CALL; }",
        "impl Own { fn a(self) { trait E { fn i(self); } impl E for TlsParametersBuilder { fn i(self) { self.CALL; } } } }",
        "struct A; fn f<A: std::ops::Deref<Target = TlsParametersBuilder>>(c: A) { c.CALL; }",
        "fn conv() -> Own { todo!() } fn f() { use other::conv; let d = conv(); d.CALL; }",
    ] {
        let body = body.replace("CALL", "dangerous_accept_invalid_certs(true)");
        assert!(turns_off(&format!("{LETTRE}{body}")), "{body}");
    }
}

#[test]
fn addresses_that_rust_libraries_take_in_other_ways() {
    for (source, is_off) in [
        ("async fn f() { sqlx::MySqlPool::connect(\"mysql://h/d?sslmode=VERIFY_IDENTITY\").await; }", false),
        ("async fn f() { sqlx::MySqlPool::connect(\"mysql://h/d?ssl-mode=verify_identity&sslmode=required\").await; }", true),
        ("fn f() { let o: sqlx::postgres::PgConnectOptions = \"postgres://a/b\".parse().unwrap(); }", true),
        ("fn f() { let i: redis::ConnectionInfo = \"rediss://a/#insecure\".parse().unwrap(); }", true),
        ("fn f() { let i: redis::ConnectionInfo = \"rediss://a\".parse().unwrap(); }", false),
    ] {
        let answer = scan("lib.rs", source.as_bytes(), Limits::default());
        let is_told = names(&answer) == ["TLS"] || unread(&answer).contains("only known when it runs");
        assert!(is_told, "{source}: {answer}");
        assert!(is_off || !turns_off(source), "{source}: {answer}");
    }
    let disabled =
        "async fn f() { sqlx::MySqlPool::connect(\"mysql://h/d?sslmode=DISABLED\").await; }";
    let answer = scan("lib.rs", disabled.as_bytes(), Limits::default());
    assert_eq!(names(&answer), [""; 0], "{answer}");
    for source in [
        "fn f() -> redis::ConnectionAddr { redis::ConnectionAddr::TcpTls { host: h(), port: 1, insecure: true, tls_params: None } }",
        "fn f() { redis::Client::build_with_tls(address(), c()); }",
        "fn f() { redis::sentinel::SentinelClient::build(vec![\"rediss://a\"], n(), None, t()); }",
        "async fn f(connect_async: u8) { use tokio_tungstenite::connect_async; connect_async(address()).await; }",
        "struct GreeterClient; mod m { use crate::pb::greeter_client::GreeterClient; async fn f() { GreeterClient::connect(address()).await; } }",
    ] {
        is_reported("lib.rs", source.as_bytes(), "only known when it runs");
    }
}

#[test]
fn what_rust_tls_costs_loses_no_other_finding() {
    let calls = "Some(TlsParameters::builder(a)).map(|b|b.x());".repeat(18_000);
    let source = format!(
        "use lettre::transport::smtp::client::TlsParameters;\nfn f() {{ {calls} }}\nfn g() {{ openssl::hash::MessageDigest::md5(); }}\n"
    );
    let answer = scan("lib.rs", source.as_bytes(), Limits::default());
    assert!(names(&answer).contains(&"MD5".to_owned()), "{answer}");
    assert!(unread(&answer).contains("too much work"), "{answer}");
}

#[test]
fn repeated_rust_library_tls_calls_are_bounded() {
    let bytes = b"redis::Client::open::<String>(address());\n".repeat(300_000);
    let said = is_cheap_source("lib.rs", &bytes);
    assert!(
        said.contains("only known when it runs") || said.contains("could not be"),
        "{said}"
    );
}

fn rust_tls_case(source: &str, checks: Option<&str>, reason: Option<&str>, tls: bool) {
    let answer = scan("lib.rs", source.as_bytes(), Limits::default());
    let findings = answer["findings"]["cryptography"].as_array().unwrap();
    let protocols: Vec<_> = findings.iter().filter(|row| row["name"] == "TLS").collect();
    assert_eq!(protocols.len(), usize::from(tls), "{source}\n{answer}");
    if let Some(protocol) = protocols.first() {
        assert_eq!(
            protocol["certificate_check"].as_str(),
            checks,
            "{source}\n{answer}"
        );
    }
    if let Some(reason) = reason {
        assert!(unread(&answer).contains(reason), "{source}\n{answer}");
        assert_ne!(state(&answer), "covered", "{source}\n{answer}");
    } else {
        assert_eq!(state(&answer), "covered", "{source}\n{answer}");
    }
    if !tls {
        assert!(findings.is_empty(), "{source}\n{answer}");
    }
}

#[test]
fn rust_tls_builder_types_and_settings() {
    let mail = "use lettre::transport::smtp::client::{TlsParameters, TlsParametersBuilder};";
    let decoy = "struct Other; impl Other { fn dangerous_accept_invalid_certs(self, _: bool) {} }";
    for code in [
        "fn f(b: TlsParametersBuilder) -> TlsParametersBuilder { b.dangerous_accept_invalid_certs(true) }",
        "fn f() { let b: TlsParametersBuilder = make(); b.dangerous_accept_invalid_certs(true); }",
        "fn f() { let b = make(); b.dangerous_accept_invalid_certs(true); } fn make() -> TlsParametersBuilder { todo!() }",
        "fn f() { let b; b = TlsParameters::builder(String::new()); b.dangerous_accept_invalid_certs(true); }",
    ] {
        rust_tls_case(&format!("{mail} {decoy} {code}"), Some("off"), None, true);
    }
    rust_tls_case(
        &format!("{mail} fn f() {{ Some(TlsParameters::builder(String::new())).map(|b| b.dangerous_accept_invalid_certs(true)); }}"),
        Some("off"), None, true,
    );
    rust_tls_case(
        &format!("{mail} fn f(b: TlsParametersBuilder, flag: bool) {{ b.dangerous_accept_invalid_certs(flag); }}"),
        None, Some("may turn the check"), false,
    );
    let own_in_module = "mod project {
        struct TlsParametersBuilder;
        impl TlsParametersBuilder { fn dangerous_accept_invalid_certs(self, _: bool) {} }
        fn configure(b: TlsParametersBuilder) { b.dangerous_accept_invalid_certs(true); }
    }";
    rust_tls_case(&format!("{mail} {own_in_module}"), None, None, false);
    rust_tls_case(
        &format!("{mail} {own_in_module} fn configure(b: TlsParametersBuilder) {{ b.dangerous_accept_invalid_certs(true); }}"),
        Some("off"), None, true,
    );
    for code in [
        "fn f(b: Builder) { b.dangerous_accept_invalid_certs(true); }",
        "fn f() { let b: Builder = make(); b.dangerous_accept_invalid_certs(true); }",
        "fn f() { let b = make(); b.dangerous_accept_invalid_certs(true); }",
        "fn f() { let b; b = Builder::new(); b.dangerous_accept_invalid_certs(true); }",
        "fn f() { Some(Builder::new()).map(|b| b.dangerous_accept_invalid_certs(true)); }",
    ] {
        let own = "struct Builder; impl Builder { fn new() -> Self { Self } fn dangerous_accept_invalid_certs(self, _: bool) {} } fn make() -> Builder { Builder }";
        rust_tls_case(&format!("{mail} {own} {code}"), None, None, false);
    }
    for (source, check) in [
        ("use lettre::SmtpTransport; fn f(b: Builder) { b.dangerous_accept_invalid_hostnames(true); }", Some("hostname-off")),
        ("use redis::Client; fn f(b: Builder) { b.danger_accept_invalid_hostnames(true); }", Some("hostname-off")),
        ("use sqlx::postgres::{PgConnectOptions, PgSslMode}; struct App { options: PgConnectOptions } impl App { fn f(self) { self.options.ssl_mode(PgSslMode::Prefer); } }", Some("off")),
        ("use sqlx::postgres::{PgConnectOptions, PgSslMode}; fn f() { let g = |b: PgConnectOptions| b.ssl_mode(PgSslMode::VerifyCa); }", Some("hostname-off")),
        ("use rumqttc::{MqttOptions, Transport}; fn f(b: MqttOptions) { b.set_transport(Transport::tls_with_default_config()); }", None),
    ] {
        rust_tls_case(source, check, None, true);
    }
    rust_tls_case(
        "use tonic::transport::Endpoint; fn f(b: Builder) { b.tls_config_with_verifier(config(), verifier()); }",
        None, Some("may turn the check"), true,
    );
    rust_tls_case(
        "use rumqttc::{MqttOptions, Transport}; fn f(mut b: MqttOptions, t: Transport) { b.set_transport(t); }",
        None, Some("may turn the check"), false,
    );
    for (library, method, args) in [
        (
            "lettre::SmtpTransport",
            "dangerous_accept_invalid_hostnames",
            "true",
        ),
        ("sqlx::PgPool", "ssl_mode", "()"),
        (
            "tonic::transport::Endpoint",
            "tls_config_with_verifier",
            "()",
        ),
        ("rumqttc::MqttOptions", "set_transport", "()"),
    ] {
        rust_tls_case(
            &format!("use {library}; struct Builder; impl Builder {{ fn {method}<T>(self, _: T) {{}} }} struct App {{ options: Builder }} impl App {{ fn f(self) {{ self.options.{method}({args}); }} }}"),
            None, None, false,
        );
    }
}

#[test]
fn rust_tls_calls_inside_named_wrappers() {
    rust_tls_case(
        "use sqlx::PgPool;
        pub struct Db { url: String }
        impl Db { pub async fn connect(&self) { crate::options().connect(&self.url).await; } }
        struct Other;
        impl Other { fn connect(&self) {} }",
        None,
        Some("only known when it runs"),
        false,
    );
    rust_tls_case(
        "use sqlx::PgPool;
        struct Builder;
        impl Builder { fn connect(&self, _: &str) {} }
        struct Db { url: String }
        impl Db {
            fn connect(&self) {}
            fn open(&self, b: Builder) { self.connect(); b.connect(&self.url); }
        }",
        None,
        None,
        false,
    );
    rust_tls_case(
        "use sqlx::postgres::PgSslMode;
        struct Db;
        impl Db { fn ssl_mode(&self) { crate::options().ssl_mode(PgSslMode::Prefer); } }",
        Some("off"),
        None,
        true,
    );
    rust_tls_case(
        "use sqlx::postgres::PgSslMode;
        struct Builder;
        impl Builder { fn ssl_mode(self, _: PgSslMode) {} }
        struct Db { builder: Builder }
        impl Db { fn ssl_mode(self) { self.builder.ssl_mode(PgSslMode::Prefer); } }",
        None,
        None,
        false,
    );
    rust_tls_case(
        "use lettre::transport::smtp::client::TlsParametersBuilder;
        struct Mail;
        impl Mail {
            fn dangerous_accept_invalid_certs(&self) {
                crate::builder().dangerous_accept_invalid_certs(true);
            }
        }",
        Some("off"),
        None,
        true,
    );
    rust_tls_case(
        "use lettre::transport::smtp::client::TlsParametersBuilder;
        struct Builder;
        impl Builder { fn dangerous_accept_invalid_certs(self, _: bool) {} }
        fn builder() -> Builder { Builder }
        struct Mail;
        impl Mail {
            fn dangerous_accept_invalid_certs(&self) {
                builder().dangerous_accept_invalid_certs(true);
            }
        }",
        None,
        None,
        false,
    );
}

#[test]
fn rust_tls_typed_addresses() {
    for code in [
        r#"Endpoint::from(Uri::from_static("https://example.org"))"#,
        r#"Endpoint::try_from("https://example.org")"#,
        r#""https://example.org".parse::<Endpoint>()"#,
    ] {
        rust_tls_case(
            &format!("use tonic::transport::Endpoint; use http::Uri; fn f() {{ {code}; }}"),
            None,
            None,
            true,
        );
    }
    rust_tls_case(
        "use tonic::transport::Endpoint; fn f(uri: Uri) { let e: Endpoint = uri.into(); }",
        None,
        Some("only known when it runs"),
        false,
    );
    rust_tls_case(
        r#"use tonic::transport::{Endpoint, Uri}; fn f() { let uri = Uri::from_static("https://example.org"); let endpoint: Endpoint = uri.into(); }"#,
        None,
        None,
        true,
    );
    for (source, checks) in [
        (
            r#"use sqlx::postgres::PgPoolOptions; async fn f(o: PgPoolOptions) -> Result<(), sqlx::Error> { o.connect_with("postgres://example.org/db?sslmode=require".parse()?).await?; Ok(()) }"#,
            Some("off"),
        ),
        (
            r#"use sqlx::postgres::PgPoolOptions; async fn f(o: PgPoolOptions) { o.connect("postgres://example.org/db?sslmode=verify-ca").await; }"#,
            Some("hostname-off"),
        ),
        (
            r#"use redis::Client as Store; fn f() { let client: Store = Store::open("rediss://example.org").unwrap(); }"#,
            None,
        ),
    ] {
        rust_tls_case(source, checks, None, true);
    }
    for code in [
        "fn f(x: Builder) { x.connect(url()); }",
        "fn f(x: Builder) { x.connect_with(options()); }",
        "fn f(x: Builder) { x.connect_lazy(url()); }",
    ] {
        rust_tls_case(
            &format!("use sqlx::PgPool; {code}"),
            None,
            Some("only known when it runs"),
            false,
        );
    }
    for method in ["connect", "connect_with", "connect_lazy", "open"] {
        rust_tls_case(
            &format!("use sqlx::PgPool; struct Builder; impl Builder {{ fn {method}(self, _: &str) {{}} }} fn f(b: Builder) {{ b.{method}(\"https://example.org\"); }}"),
            None, None, false,
        );
    }
    for code in [
        r#"Local::from(Uri::from_static("https://example.org"));"#,
        r#"Local::try_from("https://example.org");"#,
        r#""https://example.org".parse::<Local>();"#,
        "let e: Local = uri.into();",
    ] {
        let own = "struct Local;
            impl Local { fn from(_: Uri) -> Self { Self } fn try_from(_: &str) -> Self { Self } }
            impl From<Uri> for Local { fn from(_: Uri) -> Self { Self } }
            impl std::str::FromStr for Local {
                type Err = ();
                fn from_str(_: &str) -> Result<Self, Self::Err> { Ok(Self) }
            }";
        rust_tls_case(
            &format!("use tonic::transport::{{Endpoint, Uri}}; {own} fn f(uri: Uri) {{ {code} }}"),
            None,
            None,
            false,
        );
    }
    rust_tls_case(
        r#"use tonic::transport::Endpoint; fn f() { Endpoint::from_static("https:example.org"); }"#,
        None,
        Some("only known when it runs"),
        false,
    );
    rust_tls_case(
        r#"use sqlx::PgPool; fn f() { PgPool::connect("postgres://example.org/db?sslmode=disable"); }"#,
        None,
        None,
        false,
    );
}

#[test]
fn rust_tls_generated_client_paths() {
    for source in [
        r#"mod proto { tonic::include_proto!("hello"); } use proto::greeter_client::GreeterClient; async fn f() { GreeterClient::connect("https://example.org").await; }"#,
        r#"mod proto { tonic::include_proto!("hello"); } async fn f() { proto::greeter_client::GreeterClient::connect("https://example.org").await; }"#,
        r#"use crate::proto::greeter_client::GreeterClient as Client; async fn f() { Client::connect("https://example.org").await; }"#,
    ] {
        rust_tls_case(source, None, None, true);
    }
    rust_tls_case(
        r#"mod local_client { pub struct LocalClient; impl LocalClient { pub fn connect(_: &str) {} } } fn f() { local_client::LocalClient::connect("https://example.org"); }"#,
        None,
        None,
        false,
    );
}

#[test]
fn rust_tls_builders_in_another_file() {
    for (source, dynamic) in [
        (
            &b"mod options; use sqlx::PgPool; fn f() { options::builder().connect(\"postgres://example.org/db\"); }"[..],
            true,
        ),
        (
            &b"mod options; use sqlx::PgPool; struct Builder; impl Builder { fn connect(self, _: &str) {} } fn f(b: Builder) { b.connect(\"postgres://example.org/db\"); }"[..],
            false,
        ),
    ] {
        let package = zip(&[
            ("src/lib.rs", source),
            (
                "src/options.rs",
                b"pub fn builder() -> sqlx::postgres::PgPoolOptions { sqlx::postgres::PgPoolOptions::new() }",
            ),
        ]);
        let mut detector = Cryptography::of_source([]);
        let answer = walk::bytes(&package, "source.zip", &mut [&mut detector], Limits::default());
        let findings = answer["findings"]["cryptography"].as_array().unwrap();
        assert!(findings.is_empty(), "{answer}");
        assert_eq!(unread(&answer).contains("only known when it runs"), dynamic, "{answer}");
        assert_eq!(state(&answer) == "covered", !dynamic, "{answer}");
    }
}

#[test]
fn rust_tls_in_other_forms() {
    let mail = "use lettre::transport::smtp::client::TlsParametersBuilder; struct Own;";
    let off = "b.dangerous_accept_invalid_certs(true)";
    for body in [
        "g(&|b| CALL);",
        "let c = async |b| CALL;",
        "let c = { |b| CALL };",
        "let c = S { h: |b| CALL };",
        "x(); |b| CALL",
        "if let X { b } = (g(S { a: 1 })) { CALL; }",
        "if let Some(b) = v.iter().find(|x| { x.y }) { CALL; }",
        "if let Some(b) = match q { A => 1 } { CALL; }",
        "for b in { g() } { CALL; }",
        "match g() { Some(b) if { let z = 1; z > 0 } => CALL, _ => x };",
    ] {
        let source = format!("{mail} fn f(b: Own) {{ {} }}", body.replace("CALL", off));
        assert!(turns_off(&source), "{source}");
    }
    // Lettre's builder comes from another file, and only its method says so.
    let source = format!("use super::*; fn f(b: TlsParametersBuilder) {{ {off}; }}");
    assert!(turns_off(&source), "{source}");

    let runs = Some("only known when it runs");
    for (source, checks, reason, tls) in [
        ("#[cfg(not(test))] use sqlx::PgPool; #[cfg(test)] struct PgPool; fn f(u: &str) { PgPool::connect(u); }", None, runs, false),
        ("#[cfg(not(test))] use redis::Client; #[cfg(test)] struct Client; fn f() { Client::open(\"rediss://h/\"); }", None, None, true),
        ("use tonic::transport::{Server, ServerTlsConfig}; fn f() { Server::builder().tls_config(ServerTlsConfig::new()); }", None, None, true),
        ("use tonic::transport::Server; fn f() { let mut b = Server::builder(); b = b.tls_config(c); }", None, None, true),
        ("use tonic::transport::Server; fn f() { Server::builder().add_service(s).serve(a); }", None, None, false),
        ("use sqlx::postgres::PgListener; fn f() { PgListener::connect(\"postgres://h/db\"); }", Some("off"), None, true),
        ("use tonic::Request; use crate::pb::GreeterClient; fn f() { GreeterClient::connect(\"https://h\"); }", None, None, true),
        ("use tonic::Request; use crate::pb::GreeterClient; fn f(u: String) { GreeterClient::connect(u); }", None, runs, false),
        ("use tonic::Request; struct OwnClient; impl OwnClient { fn connect(u: &str) {} } fn f() { OwnClient::connect(\"https://h\"); }", None, None, false),
        ("use tonic::codegen::*; fn f() {}", None, None, false),
        ("use sqlx::PgPool; fn f(p: PgPool, a: u8, b: u8) -> u8 { a | b | 1 }", None, None, false),
    ] {
        rust_tls_case(source, checks, reason, tls);
    }
}

#[test]
fn rust_types_of_one_name_in_many_modules_are_paid_for() {
    let modules: String = (0..30_000)
        .map(|at| format!("mod a{at}{{struct C;}}\n"))
        .collect();
    let source = format!(
        "use sqlx::PgPool;\n{modules}fn f(){{{}}}",
        "y::C::q;".repeat(30_000)
    );
    let limits = Limits {
        work: 8 << 20,
        ..Limits::default()
    };
    let answer = scan("lib.rs", source.as_bytes(), limits);
    assert!(unread(&answer).contains("too much work"), "{answer}");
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
    let name = "a\x1b[2K\nfake.jar: read completely, 0 findings\u{202e}.swift";
    let said = is_cheap("odd.zip", &zip(&[(name, b"x")]));
    assert_eq!(said.lines().count(), 2, "{said}");
    assert!(!said.contains(['\x1b', '\u{202e}']), "{said:?}");
}

#[cfg(unix)]
#[test]
fn terminal_names_distinguish_literal_text_from_controls() {
    let control = is_cheap("unit\x1b.pyx", b"x");
    let literal = is_cheap(r"unit\u{1b}.pyx", b"x");
    assert!(control.starts_with(r"unit\u{1b}.pyx:"));
    assert!(literal.starts_with(r"unit\\u{1b}.pyx:"));
    assert_ne!(control, literal);
}

#[test]
fn a_text_report_keeps_hostile_archive_names_short_and_on_one_line() {
    let folder = folder("text-names");
    let file = folder.join("many.zip");
    let names: Vec<_> = (0..2_000).map(|n| format!("part-{n:04}.pyx")).collect();
    let long = format!("odd\x1b\n\u{202e}{}.pyx", "界".repeat(500));
    let hash = b"#!/bin/sh\ncurl -k https://example.org\nmd5sum f\nsha1sum f\nsha224sum f\nsha256sum f\nsha384sum f\nsha512sum f\nb2sum f\n";
    let files: Vec<_> = [
        (long.as_str(), &b"x"[..]),
        ("a\x1b[2K\n\u{202e}.sh", &hash[..]),
    ]
    .into_iter()
    .chain(names.iter().map(|name| (name.as_str(), &b"x"[..])))
    .collect();
    fs::write(&file, zip(&files)).unwrap();
    let ran = Command::new(env!("CARGO_BIN_EXE_oyzu-cbom"))
        .args(["scan", "--format", "text"])
        .arg(&file)
        .output()
        .unwrap();
    fs::remove_dir_all(folder).unwrap();
    assert!(
        ran.status.success(),
        "{}",
        String::from_utf8_lossy(&ran.stderr)
    );
    let said = String::from_utf8(ran.stdout).unwrap();
    assert!(
        said.starts_with("many.zip: not read completely\n"),
        "{said}"
    );
    let (coverage, rest) = said.split_once("TLS certificate check is off").unwrap();
    assert!(coverage.lines().count() <= 3, "{said}");
    let coverage = coverage.split_whitespace().collect::<Vec<_>>().join(" ");
    assert_eq!(
        coverage.matches("Cython is not read yet").count(),
        1,
        "{said}"
    );
    assert!(coverage.contains("2001 times"), "{said}");
    assert!(
        rest.contains("Hashes\n") && rest.contains("Protocols\n"),
        "{said}"
    );
    assert!(
        rest.contains(r"many.zip!/a\u{1b}[2K\u{a}\u{202e}.sh:2"),
        "{said}"
    );
    assert!(said.contains("Also there: SHA-384, SHA-512"), "{said}");
    assert!(coverage.contains("chars omitted"), "{said}");
    assert!(said.lines().all(|line| line.len() <= 80), "{said}");
    assert!(!said.contains(['\x1b', '\u{202e}']), "{said:?}");
}

#[test]
fn a_bill_shows_invisible_letters_and_keeps_paths_distinct() {
    let hidden = "odd.zip!/é\u{202e}\u{e0041}\u{7f}.pyx";
    let literal = r"odd.zip!/é\u{202e}\u{e0041}\u{7f}.pyx";
    let mut answer = scan("odd.zip", &zip(&[("A.class", &md5())]), Limits::default());
    answer["unread_paths"] = json!([hidden, literal]);
    answer["detectors"][0]["parts"] = json!([hidden, literal]);
    let place = &mut answer["findings"]["cryptography"][0]["occurrences"][0];
    place["symbol"] = json!("call\u{2066}");
    place["caller"] = json!("owner\u{200b}");
    let bill = cyclonedx::bill(&[Artifact {
        name: "odd.zip",
        sha256: None,
        is_source: false,
        answer: &answer,
    }]);
    let json = String::from_utf8(cyclonedx::encode(&bill).unwrap()).unwrap();
    assert!(!json.contains(['\u{202e}', '\u{e0041}', '\u{7f}', '\u{2066}', '\u{200b}']));
    assert!(json.contains(r"é\u202e\udb40\udc41\u007f"), "{json}");
    let decoded: Value = serde_json::from_str(&json).unwrap();
    assert_eq!(decoded, bill);
    let components = decoded["components"].as_array().unwrap();
    let properties = components[0]["properties"].as_array().unwrap();
    let values = |name: &str| {
        properties
            .iter()
            .filter(|item| item["name"] == name)
            .map(|item| item["value"].as_str().unwrap())
            .collect::<Vec<_>>()
    };
    assert_eq!(values("oyzu-cbom:unread-path"), [hidden, literal]);
    assert_eq!(
        values("oyzu-cbom:not-read"),
        [literal, r"odd.zip!/é\\u{202e}\\u{e0041}\\u{7f}.pyx"]
    );
    let place = &components[1]["evidence"]["occurrences"][0];
    assert_eq!(place["symbol"], "call\u{2066}");
    assert!(json.contains(r"call\u2066"));
    assert!(place["additionalContext"]
        .as_str()
        .unwrap()
        .contains(r"owner\u{200b}"));
}

#[test]
fn report_names_distinguish_literal_escapes_from_invisible_characters() {
    let report = |suffix: &str| {
        let mut answer = scan("app.jar", &zip(&[("A.class", &md5())]), Limits::default());
        answer["unread_paths"] = json!([]);
        let place = &mut answer["findings"]["cryptography"][0]["occurrences"][0];
        place["caller"] = json!(format!("owner{suffix}"));
        place["source"] = json!(format!("file{suffix}.java:4"));
        let artifacts = [Artifact {
            name: "app.jar",
            sha256: None,
            is_source: false,
            answer: &answer,
        }];
        let bill = cyclonedx::bill(&artifacts);
        let place = &bill["components"][1]["evidence"]["occurrences"][0];
        assert!(place["bom-ref"]
            .as_str()
            .unwrap()
            .contains(&format!("owner{suffix}")));
        let log = sarif::log(&artifacts);
        (
            place["additionalContext"].clone(),
            log["runs"][0]["results"][0]["message"]["text"].clone(),
        )
    };
    let hidden = report("\u{200b}");
    let literal = report(r"\u{200b}");
    assert_ne!(hidden.0, literal.0);
    assert_ne!(hidden.1, literal.1);
    assert!(literal
        .0
        .as_str()
        .unwrap()
        .contains(r"owner\\u{200b} at file\\u{200b}.java:4"));
}

#[test]
fn names_stay_plain_text_in_sarif() {
    let name = "../../../a [b](https://example.com) {0}.swift";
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
        is_source: false,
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

/// GitHub refuses a list with more than 25,000 results, asks for a line of each and
/// knows one again by its fingerprint.
#[test]
fn a_list_for_github_is_one_that_it_takes() {
    let class = |names: usize| -> Vec<u8> {
        let all: Vec<_> = (0..names)
            .map(|at| {
                (
                    format!("A{at}.class"),
                    asks(&format!("A{at}"), DIGEST, "MD5"),
                )
            })
            .collect();
        let all: Vec<_> = all
            .iter()
            .map(|(name, class)| (name.as_str(), &class[..]))
            .collect();
        zip(&all)
    };
    let answer = scan("a.jar", &class(10), Limits::default());
    let more = scan("a.jar", &class(11), Limits::default());
    let artifact = |answer| Artifact {
        name: "a.jar",
        sha256: None,
        is_source: false,
        answer,
    };
    let prints = |log: &Value| -> BTreeSet<String> {
        let results = log["runs"][0]["results"].as_array().unwrap();
        let of = |result: &Value| {
            let place = &result["locations"][0]["physicalLocation"];
            assert!(place["region"]["startLine"].as_u64() > Some(0), "{result}");
            assert_eq!(result["level"], "note");
            let print = &result["partialFingerprints"]["primaryLocationLineHash"];
            print.as_str().unwrap().to_owned()
        };
        let all: BTreeSet<_> = results.iter().map(of).collect();
        assert_eq!(all.len(), results.len());
        all
    };
    let (old, new) = (
        prints(&sarif::log(&[artifact(&answer)])),
        prints(&sarif::log(&[artifact(&more)])),
    );
    assert!(old.is_subset(&new));
    let many: Vec<_> = (0..3_000).map(|_| artifact(&answer)).collect();
    let log = sarif::log(&many);
    assert_eq!(prints(&log).len(), 25_000);
    let said = log["runs"][0]["invocations"][0]["toolExecutionNotifications"].to_string();
    assert!(said.contains("more places are not in this list"));
}

/// A checkout by itself, with the paths that GitHub knows its files by.
#[test]
fn source_is_read_without_an_artifact() {
    let folder = folder("only-source").join("repository");
    fs::create_dir_all(folder.join("lib")).unwrap();
    let text = "class A { Object a = java.security.MessageDigest.getInstance(\"MD5\"); }";
    fs::write(folder.join("lib/A.java"), text).unwrap();
    let run = |arguments: &[&str]| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_oyzu-cbom"));
        let ran = command
            .current_dir(&folder)
            .arg("scan")
            .args(arguments)
            .output();
        let ran = ran.unwrap();
        (
            ran.status.code(),
            String::from_utf8(ran.stdout).unwrap() + &String::from_utf8_lossy(&ran.stderr),
        )
    };
    let (code, said) = run(&["--source", ".", "--format", "sarif"]);
    assert_eq!(code, Some(0), "{said}");
    assert!(said.contains(r#""uri": "lib/A.java""#), "{said}");
    let (code, said) = run(&["--source", "lib"]);
    assert_eq!(code, Some(0), "{said}");
    assert!(
        said.contains(r#""name": "MD5""#) && !said.contains("ships"),
        "{said}"
    );
    let (code, said) = run(&[]);
    assert_eq!(code, Some(2), "{said}");
    fs::remove_dir_all(folder.parent().unwrap()).unwrap();
}

fn digest(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// A jar in a compressed layer in an image, each with the digest that whoever
/// made it knows it by.
#[test]
fn what_is_around_a_finding_has_the_digest_of_its_own_bill() {
    let jar = zip(&[("a/A.class", &md5()), ("notes.txt", b"nothing")]);
    let mut layer = entry("app/x.jar", b'0', &jar);
    layer.extend(entry("empty.zip", b'0', &zip(&[("a.txt", b"nothing")])));
    layer.extend(END);
    let packed = gzip(&layer);
    let program = Assembly::default().build();
    let image = zip(&[("layer.tar.gz", &packed), ("a.dll", &program)]);
    let answer = scan("image", &image, Limits::default());
    let archive = |path: &str, bytes: &[u8]| json!({"path": path, "kind": "archive", "sha256": digest(bytes)});
    let mut layer_answer = archive("image!/layer.tar.gz", &packed);
    layer_answer["unpacked_sha256"] = json!(digest(&layer));
    let mut expected = vec![
        json!({"path": "image!/a.dll", "kind": "program", "sha256": digest(&program)}),
        layer_answer,
        archive("image!/layer.tar.gz!/app/x.jar", &jar),
    ];
    assert_eq!(answer["containers"], json!(expected));

    let artifact = Artifact {
        name: "image",
        sha256: None,
        answer: &answer,
        is_source: false,
    };
    let bill = cyclonedx::bill(&[artifact]);
    let inner = &bill["components"][0]["components"];
    assert_eq!(inner[0]["name"], "a.dll");
    let jar = &inner[1]["components"][0];
    assert_eq!(jar["name"], "app/x.jar");
    assert_eq!(
        jar["hashes"][0]["content"],
        expected.pop().unwrap()["sha256"]
    );
    let edges = |from: &str| {
        let all = bill["dependencies"].as_array().unwrap();
        let mut one = all.iter().filter(|one| one["ref"] == from);
        one.next().unwrap()["dependsOn"].clone()
    };
    let layer = "artifact:1:image!/layer.tar.gz";
    let jar = format!("{layer}!/app/x.jar");
    let md5 = "crypto:algorithm:md5";
    assert_eq!(
        edges("artifact:1:image"),
        json!(["artifact:1:image!/a.dll", layer, md5])
    );
    assert_eq!(edges(layer), json!([jar]));
    assert_eq!(edges(&jar), json!([md5]));
}

#[test]
fn a_digest_that_is_not_certain_is_not_given() {
    // Two files with the same path, and which of them the class is in can't be
    // told.
    let one = zip(&[("a/A.class", &md5())]);
    let other = zip(&[("a/B.class", &md5())]);
    let mut twice = entry("x.jar", b'0', &one);
    twice.extend(entry("x.jar", b'0', &other));
    twice.extend(END);
    let answer = scan("twice.tar", &twice, Limits::default());
    let expected = json!([{"path": "twice.tar!/x.jar", "kind": "archive"}]);
    assert_eq!(answer["containers"], expected);
    // A name that only looks like the path of something in an archive.
    let named = zip(&[("b.jar!/A.class", &md5())]);
    let answer = scan("a.jar", &named, Limits::default());
    assert_eq!(answer["containers"], json!([]));
    // A layer that ends in the middle.
    let mut layer = entry("A.class", b'0', &md5());
    layer.extend(END);
    let packed = gzip(&layer);
    let cut = zip(&[("layer.gz", &packed[..packed.len() - 4])]);
    let answer = scan("cut.zip", &cut, Limits::default());
    assert_ne!(answer["containers"][0]["sha256"], json!(digest(&packed)));
}

#[test]
fn an_android_file_that_ends_early_or_late_is_not_read() {
    let whole = within("android-debug.apk", "classes.dex");
    is_found("classes.dex", &whole);
    let reason = "does not end where it says it does";
    is_reported("classes.dex", &whole[..whole.len() - 1], reason);
    is_reported("classes.dex", &[&whole[..], b"x"].concat(), reason);
    // The newest form has several of them in one file.
    let mut several = whole;
    several[0x24] = 0x78;
    is_reported("classes.dex", &several, "several Android files in one");
}

#[test]
fn an_app_without_the_list_of_what_its_names_were_says_so() {
    let answer = scan("a.apk", &built("android-release.apk"), Limits::default());
    assert!(unread(&answer).contains("shortened names"), "{answer}");
    let named = |name| {
        let dex = Dex {
            name,
            ..Dex::default()
        };
        dex.build()
    };
    let bundle = built("android.aab");
    let answer = scan("a.aab", &bundle, Limits::default());
    assert!(!unread(&answer).contains("shortened names"), "{answer}");
    // This is a class that Android's own tools make.
    let answer = scan("a.dex", &named(b"La/R;"), Limits::default());
    assert_eq!(state(&answer), "covered", "{answer}");
    let answer = scan("a.dex", &named(b"La/b;"), Limits::default());
    assert!(unread(&answer).contains("shortened names"), "{answer}");
    // One that is beside another app says nothing about this one.
    let (dex, map) = (
        within("android-release.apk", "classes.dex"),
        b"ex.Planted -> a.a:\n" as &[u8],
    );
    let both = zip(&[
        ("a/classes.dex", &dex),
        ("b.zip", &zip(&[("mapping.txt", map)])),
    ]);
    let answer = scan("both.zip", &both, Limits::default());
    assert!(unread(&answer).contains("shortened names"), "{answer}");
}

#[test]
fn many_of_the_same_in_an_android_file_end_somewhere() {
    repeated_android(false);
}

#[test]
#[ignore = "full-size Android fixtures"]
fn repeated_android_at_full_size() {
    repeated_android(true);
}

fn repeated_android(full: bool) {
    let count = |small, large| if full { large } else { small };
    let nothing = |count: usize| [vec![0; count], vec![0x0e]].concat();
    let cases = [
        (
            "code",
            Dex {
                methods: count(16_000, 400_000),
                code: nothing(count(65_536, 1_000_000)),
                ..Dex::default()
            },
        ),
        (
            "classes",
            Dex {
                classes: count(10_000, 100_000),
                methods: count(10_000, 100_000),
                ..Dex::default()
            },
        ),
        (
            "lines",
            Dex {
                methods: count(16_000, 400_000),
                lines: [vec![1, 0], vec![10; count(300_000, 4_000_000)], vec![0]].concat(),
                ..Dex::default()
            },
        ),
        (
            "handlers",
            Dex {
                methods: count(10_000, 100_000),
                code: nothing(count(65_536, 1_000_000)),
                handled: (0..60_000).map(|at| (at, 1)).collect(),
                handlers: [
                    // The number of handlers, less than nothing for one more.
                    vec![0x80, 0x80, 0x7c],
                    vec![0; 2 * 65_536 + 1],
                ]
                .concat(),
                ..Dex::default()
            },
        ),
        (
            "registers",
            Dex {
                methods: 1_000,
                registers: u16::MAX,
                // Go on, or go to the next one.
                code: [[0x38, 2].repeat(count(10_000, 100_000)), vec![0x0e]].concat(),
                ..Dex::default()
            },
        ),
        (
            "jumps",
            Dex {
                methods: 1_000,
                // All of them have the same places to go to.
                code: (0..30_000_u32)
                    .flat_map(|at| {
                        let to = 90_002 - at * 3;
                        [0x2b, to as u16, (to >> 16) as u16]
                    })
                    .chain([0x0e, 0, 0x100, 60_000, 0, 0])
                    .chain([3, 0].repeat(60_000))
                    .collect(),
                ..Dex::default()
            },
        ),
    ];
    let answer = scan("a.dex", &Dex::default().build(), Limits::default());
    assert_eq!(state(&answer), "covered", "{answer}");
    for (name, dex) in cases {
        let said = is_cheap(name, &zip(&[("classes.dex", &dex.build())]));
        assert!(said.contains("too much work"), "{name}: {said}");
    }
}

#[test]
fn long_names_in_an_android_file_end_somewhere() {
    let long = [b"L", &*vec![b'n'; 4_000_000], b";"].concat();
    let types = Dex {
        texts: vec![&long],
        kinds: vec![&[2; 60_000]; 60_000],
        ..Dex::default()
    };
    // Each instruction takes the same text.
    let text = Dex {
        texts: vec![&long],
        methods: 100,
        code: [[0x1a, 3].repeat(1_000_000), vec![0x0e]].concat(),
        ..Dex::default()
    };
    // Few of these are needed, since each takes room for the long one.
    let back = Dex {
        texts: vec![&long],
        kinds: vec![&[]; 3300],
        back: 2,
        ..Dex::default()
    };
    for (name, dex, why) in [
        ("types", types, "more types of methods"),
        ("back", back, "more types of methods"),
        ("text", text, "too much work"),
    ] {
        let said = is_cheap(name, &zip(&[("classes.dex", &dex.build())]));
        assert!(said.contains(why), "{name}: {said}");
    }
}

/// An app with a library in it whose classes have other names now.
fn hidden(map: Option<&[u8]>) -> Vec<u8> {
    hidden_with(map, true)
}

/// Some shrinkers don't say in the app which list of names they made.
fn hidden_with(map: Option<&[u8]>, has_id: bool) -> Vec<u8> {
    let app = within("android-hidden.zip", "app.apk");
    let mut dex = within_bytes(&app, "classes.dex");
    if !has_id {
        let id = b"pg-map-id";
        let at = dex.windows(id.len()).position(|part| part == id).unwrap();
        dex[at] = b'x';
    }
    let mut files: Vec<(&str, &[u8])> = vec![("classes.dex", &dex)];
    files.extend(map.map(|map| ("mapping.txt", map)));
    zip(&files)
}

#[test]
fn a_library_with_other_names_is_still_one() {
    let map = within("android-hidden.zip", "mapping.txt");
    for answer in [
        // The list can come before the app or behind it.
        scan("a.apk", &hidden(Some(&map)), Limits::default()),
        scan(
            "a.zip",
            &zip(&[("mapping.txt", &map), ("b/a.apk", &hidden(None))]),
            Limits::default(),
        ),
    ] {
        let said = unread(&answer);
        assert!(said.contains("is a cryptography library"), "{answer}");
        assert!(!said.contains("shortened names"), "{answer}");
        for name in ["DES", "MD5"] {
            let name = format!("\"name\":\"{name}\"");
            assert!(answer.to_string().contains(&name), "{name}: {answer}");
        }
    }
    let answer = scan("a.apk", &hidden(None), Limits::default());
    assert!(unread(&answer).contains("no mapping file"), "{answer}");
}

#[test]
fn a_mapping_of_something_else_is_none() {
    let map = String::from_utf8(within("android-hidden.zip", "mapping.txt")).unwrap();
    let id = "# pg_map_id: ";
    // Another app, one that has classes with the same short names, and one with
    // the same names for all but which says that it is another build.
    let same: String = map
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(|line| line.to_owned() + "\n")
        .collect();
    let few: String = same
        .lines()
        .filter(|line| !line.starts_with(' '))
        .take(4)
        .map(|line| line.to_owned() + "\n")
        .collect();
    let other = map.replace(id, "# pg_map_id: 0000000");
    // Every app has classes called `a` and `b`, but not with the same methods.
    let classes = |line: &&str| !line.starts_with(' ');
    let short: Vec<_> = same.lines().filter(classes).collect();
    let short = short.iter().map(|line| line.split_once(" -> ").unwrap().1);
    let mut next = short.clone().skip(1).chain(short.take(1));
    let moved: String = same
        .lines()
        .map(|line| match line.split_once(" -> ") {
            Some((name, _)) if classes(&line) => format!("{name} -> {}\n", next.next().unwrap()),
            _ => format!("{line}\n"),
        })
        .collect();
    for (map, has_id) in [
        ("other.Thing -> a:\n", true),
        (&few, true),
        (&other, true),
        // A shrinker that gives a number writes it to both.
        (&same, true),
        ("other.Thing -> a:\n", false),
        (&few, false),
        (&moved, false),
    ] {
        let app = hidden_with(Some(map.as_bytes()), has_id);
        let answer = scan("a.apk", &app, Limits::default());
        let said = unread(&answer);
        assert!(said.contains("is about something else"), "{answer}");
        assert!(!said.contains("is a cryptography library"), "{answer}");
    }
    // Some give no number, and then the names and what has them have to do.
    let app = hidden_with(Some(same.as_bytes()), false);
    let answer = scan("a.apk", &app, Limits::default());
    assert!(!unread(&answer).contains("shortened names"), "{answer}");
    assert!(unread(&answer).contains("is a cryptography library"));
    // A text can have any name.
    for text in [
        "algorithm: MD5\ncipher: DES-ECB\n",
        "a.B -> a:\nalgorithm: MD5\n",
    ] {
        let file = zip(&[("mapping.txt", text.as_bytes())]);
        let answer = scan("a.zip", &file, Limits::default());
        let said = unread(&answer);
        assert!(said.contains("text that names cryptography"), "{answer}");
    }
    let twice = zip(&[
        ("mapping.txt", map.as_bytes()),
        ("proguard.map", b"a.B -> a:\n"),
    ]);
    let answer = scan("a.zip", &twice, Limits::default());
    assert!(unread(&answer).contains("is a second list"), "{answer}");
}

#[test]
fn a_copy_of_a_library_under_another_name_is_one() {
    for name in [
        &b"Lex/shaded/org/bouncycastle/A;"[..],
        b"Lcom/android/org/conscrypt/Native;",
        b"Lcom/google/crypto/tink/Aead;",
    ] {
        let dex = Dex {
            name,
            ..Dex::default()
        };
        let answer = scan("a.dex", &dex.build(), Limits::default());
        let said = unread(&answer);
        assert!(said.contains("is a cryptography library"), "{answer}");
    }
}

#[test]
fn an_android_file_that_is_never_loaded_is_named() {
    let dex = Dex::default().build();
    let app = |names: &[&str]| {
        let files: Vec<(&str, &[u8])> = names.iter().map(|name| (*name, &*dex)).collect();
        zip(&files)
    };
    let whole = app(&["classes.dex", "classes2.dex", "classes3.dex"]);
    let answer = scan("a.apk", &whole, Limits::default());
    assert_eq!(state(&answer), "covered", "{answer}");
    let answer = scan(
        "a.apk",
        &app(&["classes.dex", "classes3.dex"]),
        Limits::default(),
    );
    let said = unread(&answer);
    assert!(said.contains("classes3.dex: is never loaded"), "{answer}");
}

#[test]
fn names_that_are_no_proper_text_do_not_end_an_android_file() {
    // How Android writes a letter that takes four bytes elsewhere, and a zero.
    let dex = Dex {
        name: b"Lex/\xed\xa0\xbd\xed\xb8\x80\xc0\x80;",
        ..Dex::default()
    };
    let answer = scan("a.dex", &dex.build(), Limits::default());
    assert_eq!(state(&answer), "covered", "{answer}");
    let broken = Dex {
        name: b"Lex/\xff\xe0\x80;",
        ..Dex::default()
    };
    scan("a.dex", &broken.build(), Limits::default());
    let long = [&b"L"[..], &[0xff; 60_000], b";"].concat();
    let many = Dex {
        texts: vec![&long; 60_000],
        ..Dex::default()
    };
    // All of them are the same one there.
    is_cheap("a.apk", &zip(&[("classes.dex", &many.build())]));
}

#[test]
fn unknown_parts_of_a_signature_give_one_reason() {
    let sized = |bytes: Vec<u8>| [&(bytes.len() as u32).to_le_bytes()[..], &bytes].concat();
    let algorithms = (0x10000..0x10000 + 500_000_u32).flat_map(|id| {
        let id = id.to_le_bytes();
        [&[8, 0, 0, 0][..], &id, &[0; 4]].concat()
    });
    // No digests, certificates or attributes.
    let signer = [sized(vec![0; 12]), sized(algorithms.collect()), vec![0; 4]].concat();
    let signers = sized(sized(signer));
    let dex = Dex::default().build();
    let parts: Vec<(u32, &[u8])> = (1..500).map(|id| (id, &[][..])).collect();
    let parts = [&[(0x7109_871a, &*signers)][..], &parts].concat();
    let app = signed(&[("classes.dex", &dex)], &parts);
    let said = is_cheap("a.apk", &app);
    assert!(said.contains("0x10000, and 499999 others"), "{said}");
    assert!(said.contains("0x1, and 498 others"), "{said}");
    assert!(said.lines().count() < 5, "{said}");
    // What only fills up has nothing in it.
    for (filler, is_fine) in [(&[0; 9][..], true), (&dex, false)] {
        let app = signed(&[("classes.dex", &dex)], &[(0x4272_6577, filler)]);
        let answer = scan("a.apk", &app, Limits::default());
        assert_eq!(state(&answer) == "covered", is_fine, "{answer}");
    }
}

/// A certificate as DER.
fn certificate() -> Vec<u8> {
    let mut packed = Vec::new();
    let archive = built("keys.tar.gz");
    let mut archive = flate2::read::GzDecoder::new(&archive[..]);
    archive.read_to_end(&mut packed).unwrap();
    let mut blocks = packed.chunks(512);
    blocks
        .find(|block| block.starts_with(b"./ec.der\0"))
        .unwrap();
    let certificate = blocks.next().unwrap();
    // It says how long it is, which is more than 255.
    let size = 4 + usize::from(u16::from_be_bytes([certificate[2], certificate[3]]));
    certificate[..size].to_vec()
}

/// A value that says how long it is.
fn closed(tag: u8, content: &[u8]) -> Vec<u8> {
    let size = (content.len() as u32).to_be_bytes();
    [&[tag, 0x84], &size[..], content].concat()
}

/// One that ends with two zeros instead (BER).
fn open(tag: u8, content: &[u8]) -> Vec<u8> {
    [&[tag, 0x80], content, &[0, 0]].concat()
}

/// A program for a Mac with this in its signature.
fn signed_with(message: &[u8]) -> Vec<u8> {
    let size = message.len() as u32;
    let mut program = [0xfeed_facf_u32, 0x0100_000c, 0, 2, 1, 16, 0, 0]
        .iter()
        .chain(&[0x1d, 16, 48, size + 28])
        .flat_map(|number| number.to_le_bytes())
        .collect::<Vec<_>>();
    let block = [
        0xfade_0cc0,
        size + 28,
        1,
        0x10000,
        20,
        0xfade_0b01,
        size + 8,
    ];
    program.extend(block.iter().flat_map(|number: &u32| number.to_be_bytes()));
    [&program, message].concat()
}

/// The fingerprints of what was found.
fn certificates(answer: &Value) -> Vec<String> {
    let findings = answer["findings"].to_string();
    let found = findings.split("\"fingerprint\":\"").skip(1);
    found.map(|rest| rest[..64].to_owned()).collect()
}

/// Apple's signatures and many key stores don't say how long their outer parts
/// are. Those end with two zeros.
#[test]
fn a_key_store_with_open_lengths_is_read() {
    let keys = &certificate()[..];
    let texts = |size: usize| {
        let parts = keys.chunks(size).flat_map(|part| closed(4, part));
        parts.collect::<Vec<_>>()
    };
    let whole = open(0x30, &open(0xa0, &open(0x30, keys)));
    // A text can be in parts, too.
    let one = open(0x30, &open(0x24, &texts(keys.len())));
    let many = open(0x30, &open(0x24, &texts(100)));
    // And those as well, and what is in them can be open again.
    let deep = open(0x30, &open(0x24, &open(0x24, &texts(100))));
    let again = open(0x30, &open(0x24, &closed(4, &many)));
    let real = certificates(&scan("a.p7b", &closed(0x30, keys), Limits::default()));
    for store in [&whole, &one, &many, &deep, &again] {
        let answer = scan("a.p7b", store, Limits::default());
        assert_eq!(certificates(&answer), real, "{answer}");
        assert_eq!(state(&answer), "covered", "{answer}");
        // One that doesn't end.
        let answer = scan("a.p7b", &store[..store.len() - 2], Limits::default());
        assert_eq!(state(&answer), "not-covered", "{answer}");
    }
}

/// One certificate that is found must not hide that another could not be.
#[test]
fn a_certificate_behind_a_part_that_is_wrong_is_told() {
    let first = certificate();
    let mut second = first.clone();
    *second.last_mut().unwrap() ^= 1;
    let both = |second: &[u8]| closed(0x30, &[&first, second].concat());
    let text = |content: &[u8]| closed(4, content);
    let (start, end) = second.split_at(10);
    let wrong = |start: &[u8]| both(&[start, &second].concat());
    let mut deep = second.clone();
    for _ in 0..30 {
        deep = closed(0x30, &deep);
    }
    // At the last level is a text whose second part is an open one.
    let behind = |levels: usize| {
        let inner = text(&[&[0x30, 0][..], &open(0x30, &second)].concat());
        (0..levels).fold(inner, |inner, _| closed(0x30, &inner))
    };
    // The key and what it is signed with are in pieces.
    let bits = {
        let body = &second[4..];
        let size = 4 + usize::from(u16::from_be_bytes([body[2], body[3]]));
        let (inner, rest) = body.split_at(size);
        let (kind, signed) = rest.split_at(2 + usize::from(rest[1]));
        let (one, two) = signed[3..].split_at(9);
        let pieces = [[&[0], one].concat(), [&[0], two].concat()];
        let pieces = pieces.map(|piece| closed(3, &piece)).concat();
        closed(0x30, &[inner, kind, &open(0x23, &pieces)].concat())
    };
    let stores = [
        ("both", 2, both(&second)),
        (
            "nested",
            2,
            both(&closed(0x24, &closed(0x24, &text(&second)))),
        ),
        (
            "deep",
            2,
            both(&closed(0x24, &closed(0x30, &closed(0x24, &text(&second))))),
        ),
        (
            "two texts",
            2,
            both(&closed(0x24, &[text(&[5, 0]), text(&second)].concat())),
        ),
        (
            "nested pieces",
            2,
            both(&open(0x24, &[text(start), open(0x24, &text(end))].concat())),
        ),
        (
            "another part between",
            1,
            both(&open(0x24, &[text(start), vec![5, 0], text(end)].concat())),
        ),
        (
            "a text that begins like another",
            1,
            both(&closed(0x24, &[text(&[0x30, 5]), text(&second)].concat())),
        ),
        ("22 levels, open behind another", 1, both(&behind(22))),
        ("23 levels, open behind another", 1, both(&behind(23))),
        ("bits", 2, both(&bits)),
        ("no end", 1, wrong(&[0x30, 0x80, 5, 0])),
        ("an open number", 1, wrong(&[4, 0x80, 1, 0, 0])),
        ("too long", 1, wrong(&[0x30, 0x84, 0xff, 0xff, 0xff, 0xff])),
        ("a long tag", 2, wrong(&[0x3f, 0x80, 0x01, 2, 5, 0])),
        ("too deep", 1, both(&deep)),
        (
            "too deep in texts",
            1,
            both(&(0..30).fold(second.clone(), |inner, _| closed(0x30, &text(&inner)))),
        ),
    ];
    for (what, count, store) in &stores {
        for (name, bytes) in [("a.p7b", store.clone()), ("tool", signed_with(store))] {
            let answer = scan(name, &bytes, Limits::default());
            let found = certificates(&answer).len();
            let told = unread(&answer).contains("a part of it could not be read");
            // It can be a program without code, which is told for itself.
            assert_eq!(told, *count == 1, "{what} in {name}: {answer}");
            assert!(found >= *count, "{what} in {name}: {answer}");
        }
    }
}

/// A text that begins like a structure by chance is no part that is missing.
#[test]
fn any_bytes_beside_a_certificate_are_no_part_of_it() {
    let mut digest = [7; 32];
    (digest[0], digest[1]) = (0x30, 9);
    for text in [closed(4, &digest), closed(0x24, &closed(4, b"some text"))] {
        let store = closed(0x30, &[certificate(), text].concat());
        let answer = scan("a.p7b", &store, Limits::default());
        assert_eq!(state(&answer), "covered", "{answer}");
    }
}

#[test]
fn structures_that_ask_for_much_end_soon() {
    const MB: usize = 1 << 20;
    let around = |start: &[u8], levels: usize, inner: &[u8]| {
        let ends = vec![0; levels * start.len()];
        [&start.repeat(levels), inner, &ends].concat()
    };
    let wide = around(&[0x30, 0x80], 23, &[5, 0].repeat(8 * MB - 100));
    // Each text holds the next one, and all are kept while the last is read.
    let mut copies = closed(4, &vec![0; 40 * MB]);
    for _ in 0..25 {
        copies = [&[0x30, 0][..], &open(0x24, &closed(4, &copies))].concat();
    }
    let stores = [
        [0x30, 0x80].repeat(4 * MB),
        around(&[0x30, 0x80], MB, &[]),
        around(&[0x30, 0x80], 60, &[5, 0].repeat(4 * MB)),
        open(0x30, &[0x24, 0x80, 0, 0].repeat(2 * MB)),
        open(0x30, &open(0x24, &[4, 1, 0x30].repeat(4 * MB))),
        open(0x30, &[4, 1, 0x30].repeat(4 * MB)),
        wide,
        copies,
    ];
    for (index, store) in stores.iter().enumerate() {
        let start = Instant::now();
        is_cheap("a.p7b", store);
        is_cheap("tool", &signed_with(store));
        let took = start.elapsed();
        assert!(took < limit::seconds(8), "{index}: {took:?}");
    }
}

#[test]
fn a_profile_is_one_to_its_end() {
    let dex = Dex::default().build();
    let profile = |data: &[u8]| {
        let size = (data.len() as u32).to_le_bytes();
        [b"pro\x00010\0\x01", &size[..], &size, data].concat()
    };
    let hides = [&b"pro\x00010\0"[..], &built("android-debug.apk")].concat();
    for (bytes, is_fine) in [
        (profile(b"\x78\x9c0"), true),
        (profile(b"\x78\x9c0")[..18].to_vec(), false),
        (profile(&dex), false),
        (hides, false),
    ] {
        let app = zip(&[
            ("classes.dex", &dex),
            ("assets/dexopt/baseline.prof", &bytes),
        ]);
        let answer = scan("a.apk", &app, Limits::default());
        assert_eq!(state(&answer) == "covered", is_fine, "{answer}");
    }
}

#[test]
fn many_names_of_a_shrinker_end_somewhere() {
    let dex = within("android-release.apk", "classes.dex");
    // One method that was a million, and a million lists of names.
    let mut map = String::from("ex.Planted -> a.a:\n");
    for line in 0..1_000_000 {
        map += &format!("    {line}:{line}:void n{line}():1:1 -> a\n");
    }
    is_cheap(
        "map.apk",
        &zip(&[("classes.dex", &dex), ("mapping.txt", map.as_bytes())]),
    );
    // A library of a million classes, each with one that was put into it.
    let mut map = String::from("ex.Planted -> a.a:\n");
    for n in 0..1_000_000 {
        map += &format!("org.conscrypt.A{n} -> b{n}:\n    void org.conscrypt.B{n}.c() -> a\n");
    }
    is_cheap(
        "library.apk",
        &zip(&[("classes.dex", &dex), ("mapping.txt", map.as_bytes())]),
    );
    let names: Vec<_> = (0..50_000).map(|n| format!("{n}/mapping.txt")).collect();
    let map = b"ex.Planted -> a.a:\n" as &[u8];
    let mut files: Vec<(&str, &[u8])> = names.iter().map(|name| (&**name, map)).collect();
    files.push(("classes.dex", &dex));
    is_cheap("maps.apk", &zip(&files));
}

#[test]
fn one_mapping_for_many_files_is_read_once() {
    let dex = Dex {
        name: b"La;",
        ..Dex::default()
    };
    let dex = dex.build();
    let names: Vec<_> = (2..302).map(|n| format!("classes{n}.dex")).collect();
    for (name, line) in [
        ("classes", "ex.Thing -> a:\n"),
        ("methods", "    void m() -> a\n"),
    ] {
        let map = format!("ex.Thing -> a:\n{}", line.repeat((60 << 20) / line.len()));
        let mut files: Vec<(&str, &[u8])> = vec![("mapping.txt", map.as_bytes())];
        files.push(("classes.dex", &dex));
        files.extend(names.iter().map(|name| (&**name, &*dex)));
        let start = Instant::now();
        is_cheap("maps.apk", &zip(&files));
        assert!(start.elapsed() < limit::seconds(15), "{name}");
    }
}

#[test]
fn a_method_that_is_looked_up_in_any_way_is_not_silent() {
    const TEXT: &str = "Ljava/lang/String;";
    const CLASS: &str = "Ljava/lang/Class;";
    // The class, and the name if one method is looked up.
    let look = |class: Option<&str>, is_written: bool, name: Option<Option<&str>>| {
        let mut made = Class::default();
        let anything = made.call("a/B", "n", &format!("(){TEXT}"));
        let mut code = match class {
            Some(class) if is_written => made.load_class(class),
            Some(class) => made.load(class),
            None => anything.clone(),
        };
        if !is_written {
            code.extend(made.call("java/lang/Class", "forName", &format!("({TEXT}){CLASS}")));
        }
        if let Some(name) = name {
            code.extend(name.map_or(anything, |name| made.load(name)));
            code.extend(made.call("a/B", "types", &format!("()[{CLASS}")));
            let kind = format!("({CLASS}{TEXT}[{CLASS})Ljava/lang/reflect/Method;");
            code.extend(made.call("java/lang/Class", "getMethod", &kind));
        } else {
            let kind = format!("({CLASS})[Ljava/lang/reflect/Method;");
            code.extend(made.call("java/lang/Class", "getDeclaredMethods", &kind));
        }
        code.extend([0x57, 0xb1]);
        let answer = scan("A.class", &made.build("a/A", &[code]), Limits::default());
        unread(&answer)
    };
    let (cipher, asks) = (Some("javax.crypto.Cipher"), Some("getInstance"));
    let (chosen, looked) = ("an algorithm is chosen", "looks up a method by a name");
    for (class, is_written, name, says) in [
        (cipher, false, Some(None), chosen),
        (cipher, false, None, chosen),
        (Some("javax/crypto/Cipher"), true, Some(None), chosen),
        (Some("javax/crypto/Cipher"), true, Some(asks), chosen),
        (None, false, Some(asks), chosen),
        (None, false, Some(None), looked),
        (None, false, None, looked),
    ] {
        let said = look(class, is_written, name);
        assert!(said.contains(says), "{class:?} {name:?}: {said}");
    }
    // These can't be one.
    for (class, is_written, name) in [
        (None, false, Some(Some("toString"))),
        (Some("a.B"), false, Some(None)),
        (Some("a/B"), true, Some(None)),
        (Some("a/B"), true, None),
        (cipher, false, Some(Some("doFinal"))),
    ] {
        let said = look(class, is_written, name);
        assert_eq!(said, "null", "{class:?} {name:?}");
    }
}

#[test]
fn a_block_mode_goes_to_each_key_that_gets_it() {
    const TEXT: &str = "Ljava/lang/String;";
    const SPEC: &str = "Ljava/security/spec/AlgorithmParameterSpec;";
    let builder = "android/security/keystore/KeyGenParameterSpec$Builder";
    let answer = |makers: &[(&str, &str, &str, &str)], signs: bool| {
        let mut made = Class::default();
        let (array, mode) = (made.array(), made.load("ECB"));
        let padding = made.load("PKCS1");
        let start = made.call("a/B", "start", &format!("()L{builder};"));
        let kind = format!("([{TEXT})L{builder};");
        let modes = made.call_on(builder, "setBlockModes", &kind);
        let paddings = made.call_on(builder, "setSignaturePaddings", &kind);
        let build = made.call_on(builder, "build", &format!("(){SPEC}"));
        // The builder is still there for the next call on it.
        let padded = [
            &[0x04][..],
            &array,
            &[0x59, 0x03],
            &padding,
            &[0x53, 0x4d, 0x2c],
            &paddings,
        ]
        .concat();
        let mut code = [
            &[0x04][..],
            &array,
            &[0x59, 0x03],
            &mode,
            &[0x53, 0x4c],
            &start,
            &[0x2b],
            &modes,
            if signs { &padded } else { &[] },
            &build,
            &[0x4d],
        ]
        .concat();
        for (owner, name, algorithm, class) in makers {
            code.extend(made.load(algorithm));
            code.extend(made.call(owner, name, &format!("({TEXT})L{class};")));
            code.push(0x2c);
            let init = match class.ends_with("KeyGenerator") {
                true => "init",
                false => "initialize",
            };
            code.extend(made.call_on(class, init, &format!("({SPEC})V")));
        }
        code.push(0xb1);
        let answer = scan("A.class", &made.build("a/A", &[code]), Limits::default());
        let all = answer["findings"]["cryptography"].as_array().unwrap();
        let names = all
            .iter()
            .map(|one| one["name"].as_str().unwrap().to_owned());
        (names.collect::<Vec<_>>(), unread(&answer))
    };
    let (one, two) = (
        "javax/crypto/KeyGenerator",
        "java/security/KeyPairGenerator",
    );
    let aes = (one, "getInstance", "AES", one);
    let triple = (one, "getInstance", "DESede", one);
    let pair = (two, "getInstance", "RSA", two);
    // The name is not for the generator that this one gives.
    let other = ("a/B", "make", "AES", one);
    for (makers, names, is_told) in [
        (&[aes][..], &["AES", "AES-ECB"][..], true),
        (&[pair], &["RSA"], true),
        (&[aes, pair], &["AES", "AES-ECB", "RSA"], true),
        (&[pair, aes], &["AES", "AES-ECB", "RSA"], true),
        (
            &[aes, triple],
            &["3DES", "3DES-ECB", "AES", "AES-ECB"],
            true,
        ),
        (&[other], &[], false),
        (&[aes, other], &["AES", "AES-ECB"], false),
    ] {
        let (found, said) = answer(makers, false);
        assert_eq!(found, names, "{makers:?}");
        assert_eq!(!said.contains("without saying"), is_told, "{said}");
    }
    // Only pairs of keys sign, but it can depend on a condition that this one does.
    for (makers, names, is_told) in [
        (&[aes][..], &["AES", "AES-ECB", "RSASSA-PKCS1"][..], true),
        (&[pair], &["RSA", "RSASSA-PKCS1"], true),
        (
            &[aes, pair],
            &["AES", "AES-ECB", "RSA", "RSASSA-PKCS1"],
            true,
        ),
        // A helper for keys of every kind.
        (&[], &["RSASSA-PKCS1"], false),
    ] {
        let (found, said) = answer(makers, true);
        assert_eq!(found, names, "{makers:?}");
        assert_eq!(!said.contains("without saying"), is_told, "{said}");
    }
}

#[test]
fn messages_in_messages_end_somewhere() {
    let mut bytes = [8, 1].repeat(500_000);
    for _ in 0..200 {
        bytes = [vec![10], leb(bytes.len()), bytes].concat();
    }
    is_cheap("a.aab", &zip(&[("base/resources.pb", &bytes)]));
    // Texts that name something, more than any app has.
    let names = [b"\x0a\x03MD5" as &[u8], b"\x0a\x04DESX"].concat();
    is_cheap(
        "b.aab",
        &zip(&[("base/resources.pb", &names.repeat(1_000_000))]),
    );
}

#[test]
fn many_texts_of_a_page_that_are_the_same_end_somewhere() {
    let count = 4_000_000_usize;
    let text = [&[127, 127][..], &[b'A'; 127], &[0]].concat();
    let start = 28 + count * 4;
    let mut chunk = [1_u16, 28].map(u16::to_le_bytes).concat();
    let numbers = [start + text.len(), count, 0, 0x100, start, 0];
    chunk.extend(numbers.iter().flat_map(|n| (*n as u32).to_le_bytes()));
    chunk.resize(start, 0);
    chunk.extend(text);
    let mut page = [3_u16, 8].map(u16::to_le_bytes).concat();
    page.extend((chunk.len() as u32 + 8).to_le_bytes());
    page.extend(chunk);
    let said = is_cheap("a.apk", &zip(&[("res/a.xml", &page)]));
    assert!(said.contains("not read"), "{said}");
}

#[test]
fn damaged_scripts() {
    survives("node-esbuild.mjs", 1500);
    survives("node-webpack.js", 1500);
    survives("web.ts", 1500);
    survives("page.html", 500);
}

/// What is found in one file with this code: names, and what isn't read.
fn script(name: &str, code: &str) -> (Vec<String>, String) {
    let answer = scan(name, code.as_bytes(), Limits::default());
    let found = answer["findings"]["cryptography"].as_array().unwrap();
    let used = found.iter().filter(|finding| {
        let places = finding["occurrences"].as_array().unwrap();
        places
            .iter()
            .any(|place| place["evidence"] != "library-name")
    });
    let names = used.map(|finding| finding["name"].as_str().unwrap().to_owned());
    (names.collect(), unread(&answer))
}

#[test]
fn node_rsa_pss_padding_overrides_the_signature_digest_alias() {
    let program = "import * as crypto from 'node:crypto';
import {constants as opts, verify as check} from 'node:crypto';
crypto.sign('RSA-SHA256', payload, {key, padding: crypto.constants.RSA_PKCS1_PSS_PADDING});
crypto.verify('RSA-SHA256', payload, {key, padding: crypto.constants.RSA_PKCS1_PSS_PADDING}, proof);
crypto.sign('RSA-SHA256', payload, ({key, padding: crypto.constants.RSA_PKCS1_PSS_PADDING}));
check('RSA-SHA256', payload, ((({key, padding: (((opts.RSA_PKCS1_PSS_PADDING)))}))), proof);
crypto.sign('RSA-SHA256', payload, {key, padding: (crypto.constants.RSA_PKCS1_PSS_PADDING)});
crypto.verify('RSA-SHA256', payload, {key, padding: opts.RSA_PKCS1_PADDING}, proof);
crypto.verify('RSA-SHA256', payload, ({key, padding: (opts.RSA_PKCS1_PSS_PADDING), padding: opts.RSA_PKCS1_PADDING}), proof);
const unrelated = {padding: (opts.RSA_PKCS1_PSS_PADDING)};";
    let answer = scan("a.mjs", program.as_bytes(), Limits::default());
    let findings = answer["findings"]["cryptography"].as_array().unwrap();
    let places = |name| {
        findings
            .iter()
            .filter(move |finding| finding["name"] == name)
            .flat_map(|finding| finding["occurrences"].as_array().unwrap())
            .map(|place| {
                (
                    place["line"].as_u64().unwrap(),
                    place["symbol"].as_str().unwrap(),
                )
            })
            .collect::<BTreeSet<_>>()
    };
    assert_eq!(
        places("SHA-256"),
        BTreeSet::from([
            (3, "crypto.sign"),
            (4, "crypto.verify"),
            (5, "crypto.sign"),
            (6, "crypto.verify"),
            (7, "crypto.sign"),
            (8, "crypto.verify"),
            (9, "crypto.verify"),
        ])
    );
    assert_eq!(
        places("RSASSA-PSS"),
        (3..=7)
            .map(|line| (line, "RSA_PKCS1_PSS_PADDING"))
            .collect()
    );
    assert_eq!(
        places("RSASSA-PKCS1"),
        BTreeSet::from([(8, "crypto.verify"), (9, "crypto.verify")]),
        "{answer}"
    );
}

#[test]
fn node_rsa_pss_padding_leaves_other_signature_calls_intact() {
    let imported = "import * as crypto from 'node:crypto';\n";
    let pss = "crypto.constants.RSA_PKCS1_PSS_PADDING";
    let pkcs1 = "crypto.constants.RSA_PKCS1_PADDING";
    let (found, unread) = script(
        "a.mjs",
        &format!("{imported}crypto.sign('sha256', payload, {{key, padding: {pss}}});"),
    );
    assert_eq!(found, ["RSASSA-PSS", "SHA-256"]);
    assert!(unread.contains("its kind is not told"), "{unread}");
    for code in [
        format!("crypto.sign('RSA-SHA256', payload, {{key, padding: {pkcs1}}});"),
        format!("const unused = {{key, padding: {pss}}}; crypto.sign('RSA-SHA256', payload, {{key, padding: {pkcs1}}});"),
        format!("crypto.sign('RSA-SHA256', payload, {{key, ...options, padding: {pkcs1}}});"),
        format!("crypto.verify('RSA-SHA256', payload, {{key, padding: {pss}, padding: {pkcs1}}}, proof);"),
        format!("crypto.verify('RSA-SHA256', payload, {{key, padding: {pss}, '\\u0070adding': {pkcs1}}}, proof);"),
        format!("crypto.createSign('RSA-SHA256').sign({{key, padding: {pkcs1}}}); crypto.createVerify('RSA-SHA256').verify({{key, padding: {pkcs1}}}, proof);"),
    ] {
        let (found, _) = script("a.mjs", &format!("{imported}{code}"));
        assert!(found.iter().any(|name| name == "RSASSA-PKCS1"), "{code}: {found:?}");
        assert!(found.iter().any(|name| name == "SHA-256"), "{code}: {found:?}");
    }
}

#[test]
fn node_padding_needs_evidence_of_an_rsa_operation_or_a_padding_option() {
    for (file, operation) in [
        (
            "identity.ts",
            "sign(null, body, identity.tokenSigning.privateKey);",
        ),
        (
            "attest.js",
            "sign(null, record, pair.privateKey); verify(null, record, pair.publicKey, signature);",
        ),
    ] {
        let text = format!("import {{sign, verify}} from 'node:crypto';\n{operation}");
        let (names, gaps) = script(file, &text);
        assert!(names.is_empty(), "{file}: {names:?}");
        assert!(gaps.contains("its kind is not told"), "{file}: {gaps}");
        assert!(!gaps.contains("signature padding"), "{file}: {gaps}");
    }
    let (names, gaps) = script(
        "explicit.js",
        "import {sign} from 'node:crypto'; sign(null, data, {key, padding: chosen});",
    );
    assert!(names.is_empty(), "{names:?}");
    assert!(gaps.contains("signature padding"), "{gaps}");
}

#[test]
fn node_padding_remains_unresolved_on_changed_options_without_an_rsa_alias() {
    for (file, operation, expected) in [
        (
            "changed.js",
            "o.padding = other; c.sign('sha256', data, o);",
            vec!["SHA-256"],
        ),
        (
            "escaped.ts",
            "replace(o); c.verify(null, data, o, proof);",
            vec![],
        ),
    ] {
        let program = format!("import * as c from 'node:crypto';\nconst o = {{key, padding:c.constants.RSA_PKCS1_PSS_PADDING}};\n{operation}");
        let (found, gaps) = script(file, &program);
        assert_eq!(found, expected, "{file}: {gaps}");
        assert!(gaps.contains("signature padding"), "{file}: {gaps}");
        assert!(gaps.contains("its kind is not told"), "{file}: {gaps}");
    }
}

#[test]
fn node_padding_needs_an_unchanged_operation_and_options() {
    let source = "const c = require('node:crypto'); const {constants} = require('node:crypto');";
    let call = "c.sign('RSA-SHA256', payload, {key,padding:(constants).RSA_PKCS1_PSS_PADDING});";
    let (found, _) = script("changed.cjs", &format!("{source} c.sign=()=>0; {call}"));
    assert!(found.is_empty(), "{found:?}");
    let options = "const options = { key, padding:c.constants.RSA_PKCS1_PSS_PADDING };";
    let call = "c.sign('RSA-SHA256', payload, options);";
    let (found, _) = script("opts.cjs", &format!("{source} {options} {call}"));
    assert_eq!(found, ["RSASSA-PSS", "SHA-256"]);
    for mutation in ["replace(options);", "options.padding = other;"] {
        let (found, gaps) = script("opts.cjs", &format!("{source} {options} {mutation} {call}"));
        assert_eq!(found, ["SHA-256"], "{mutation}");
        assert!(gaps.contains("signature padding"), "{mutation}: {gaps}");
    }
}

#[test]
fn node_padding_at_the_streaming_signature_overrides_the_digest_alias() {
    for operation in [
        "createSign('RSA-SHA256').sign(options);",
        "createVerify('RSA-SHA256').update(bytes).verify(options, proof);",
        "const s = createSign('RSA-SHA256'); s.update(bytes); s.sign(options);",
        "const v = createVerify('RSA-SHA256'); v.verify(options, proof);",
    ] {
        let call = operation.replace(
            "options",
            "{key, padding:(constants).RSA_PKCS1_PSS_PADDING}",
        );
        let source =
            format!("const {{createSign, createVerify, constants}} = require('crypto');\n{call}");
        let (names, _) = script("stream.cjs", &source);
        assert_eq!(names, ["RSASSA-PSS", "SHA-256"], "{operation}");
    }
}

#[test]
fn node_padding_follows_the_bound_constants_object_through_groups() {
    for (file, imports, receiver) in [
        (
            "a.ts",
            "import {constants as opts, sign} from 'node:crypto';",
            "opts",
        ),
        (
            "a.mjs",
            "import * as c from 'crypto'; const {sign} = c;",
            "(c).constants",
        ),
        (
            "a.cjs",
            "const {sign, constants: opts} = require('crypto',);",
            "opts",
        ),
        (
            "a.cjs",
            "const {sign, constants: opts} = require(('node:crypto'));",
            "opts",
        ),
        (
            "a.cjs",
            "const {sign} = require('crypto'); const opts = (require('node:crypto').constants);",
            "opts",
        ),
    ] {
        for value in [
            format!("({receiver}).RSA_PKCS1_PSS_PADDING"),
            format!("(((({receiver}))).RSA_PKCS1_PSS_PADDING)"),
        ] {
            let program = format!("{imports}\nfunction issue() {{\n sign('RSA-SHA256', bytes, {{key,\n padding: {value}}});\n}}");
            let answer = scan(file, program.as_bytes(), Limits::default());
            let findings = answer["findings"]["cryptography"].as_array().unwrap();
            assert_eq!(
                answer["detectors"][0]["state"], "covered",
                "{program}: {answer}"
            );
            let places: Vec<_> = findings
                .iter()
                .flat_map(|finding| {
                    finding["occurrences"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(move |place| {
                            assert_eq!(place["caller"], "issue");
                            assert_eq!(place["evidence"], "own-call");
                            (
                                finding["name"].as_str().unwrap(),
                                place["line"].as_u64().unwrap(),
                                place["symbol"].as_str().unwrap(),
                            )
                        })
                })
                .collect();
            assert_eq!(
                places,
                [
                    ("RSASSA-PSS", 4, "RSA_PKCS1_PSS_PADDING"),
                    ("SHA-256", 3, "crypto.sign")
                ],
                "{program}: {answer}"
            );
        }
    }
}

#[test]
fn node_padding_requires_the_original_loader_and_constants() {
    for setup in [
        "require = other; const {constants: opts} = require('node:crypto');",
        "((require)) = other; const {constants: opts} = require('node:crypto');",
        "function require() { return other; } const opts = require('crypto').constants;",
        "const opts = crypto.constants;",
        "const {constants: opts} = require('other');",
        "let {constants: opts} = require('crypto'); opts = other;",
        "import {constants as opts} from 'crypto'; opts.RSA_PKCS1_PSS_PADDING = 1;",
        "import {constants as opts} from 'crypto'; replace(opts);",
        "import {constants as opts} from 'crypto'; replace((opts));",
        "import {constants as opts} from 'crypto'; ((opts).RSA_PKCS1_PSS_PADDING) = 1;",
        "import {constants as opts} from 'crypto'; ++opts.RSA_PKCS1_PSS_PADDING;",
        "import {constants as opts} from 'crypto'; opts.RSA_PKCS1_PSS_PADDING *= 2;",
        "import {constants as opts} from 'crypto'; const copy = opts; replace(copy);",
        "import {constants as opts} from 'crypto'; const copy = opts; copy[key] = 1;",
    ] {
        let program = format!("import {{sign}} from 'node:crypto';\n{setup}\nsign('RSA-SHA256', bytes, {{key, padding: (opts).RSA_PKCS1_PSS_PADDING}});");
        let (found, gaps) = script("a.js", &program);
        assert_eq!(found, ["SHA-256"], "{program}");
        assert!(gaps.contains("signature padding"), "{program}: {gaps}");
    }
}

#[test]
fn node_padding_checks_the_operation_before_the_constant() {
    let (found, _) = script(
        "a.cjs",
        "function require() { return {sign() {}, constants: { RSA_PKCS1_PSS_PADDING: 1 }}; }
const {sign, constants} = require('node:crypto');
sign('RSA-SHA256', payload, {key, padding: (constants).RSA_PKCS1_PSS_PADDING});",
    );
    assert!(found.is_empty(), "{found:?}");
    let (found, _) = script(
        "a.mjs",
        "import {constants as opts, sign} from 'node:crypto';
sign('RSA-SHA256', payload, {key, padding: (opts).RSA_PKCS1_PSS_PADDING});
opts.RSA_PKCS1_PSS_PADDING = 1;",
    );
    assert_eq!(found, ["RSASSA-PSS", "SHA-256"]);
}

#[test]
fn names_in_scripts_are_followed_to_what_they_stand_for() {
    for (code, expected) in [
        // Every way to get to the module.
        ("import {createHash as a} from 'crypto'; a('md5')", "MD5"),
        ("import a from 'node:crypto'; a.createHash('md5')", "MD5"),
        ("import * as a from 'crypto'; a.hash('md5', b)", "MD5"),
        ("(await import('crypto')).createHash('md5')", "MD5"),
        (
            "const a = __importStar(require('crypto')); a.hash('md5', b)",
            "MD5",
        ),
        ("var a = require('crypto'); (0, a.createHash)('md5')", "MD5"),
        (
            "var a = require('crypto'); Object(a.createHash)('md5')",
            "MD5",
        ),
        (
            "process.getBuiltinModule('crypto').createHash('md5')",
            "MD5",
        ),
        (
            "const a = b ? require('crypto') : c; a['createHash']('md5')",
            "MD5",
        ),
        (
            "const a = require('util').promisify(require('crypto').scrypt); a(b)",
            "scrypt",
        ),
        (
            "({7(e){e.exports=require('crypto')},8(e,t,n){const{hash:r}=n(7);r('md5',t)}})",
            "MD5",
        ),
        (
            "({7:function(e){e.exports=require('bcrypt')},8:(e,t,n)=>{n(7).hash(t)}})",
            "bcrypt",
        ),
        (
            "const {subtle: a} = window.crypto; a.digest('SHA-1', b)",
            "SHA-1",
        ),
        // Every way to write a name.
        ("const a = 'md'; crypto.createHash(a + 5)", "MD5"),
        ("const a = 5; crypto.createHash(`md${a}`)", "MD5"),
        ("crypto.createHash('\\x6dd5')", "MD5"),
        ("const a = {b: ['md5']}; crypto.createHash(a.b[0])", "MD5"),
        (
            "const {a = 'md5'} = {}; crypto.createHash('MD5'.toLowerCase())",
            "MD5",
        ),
        (
            "function a(b, c) { return crypto.createHash(c) } a(1, 'md5')",
            "MD5",
        ),
        ("const a = (b) => crypto.createHash(b); a('md5')", "MD5"),
        (
            "const a = async function (b) { crypto.createHash(b) }; a('md5')",
            "MD5",
        ),
        (
            "class A { b = 'md5'; c() { crypto.createHash(this.b) } }",
            "MD5",
        ),
        ("exports.a = 'md5'; crypto.createHash(exports.a)", "MD5"),
        ("let a\na = 'md5'\ncrypto.createHash(a)", "MD5"),
        ("eval('crypto.createHash(\"md5\")')", "MD5"),
        ("window.eval('crypto.createHash(\"md5\")')", "MD5"),
        ("setTimeout('crypto.createHash(\"md5\")', 1)", "MD5"),
        (
            "require('vm').runInThisContext('crypto.createHash(\"md5\")')",
            "MD5",
        ),
        // A value that is given later, by any name of the thing that gets it.
        (
            "const a = {b: 'sha1'}; a.b = 'md5'; crypto.createHash(a.b)",
            "MD5",
        ),
        (
            "const a = {}; a['b'] = 'md5'; crypto.createHash(a.b)",
            "MD5",
        ),
        (
            "const a = {b: 'sha1'}; Object.assign(a, {b: 'md5'}); crypto.createHash(a.b)",
            "MD5",
        ),
        (
            "const a = {b: 'sha1'}; function c(d) { d.b = 'md5' } c(a); crypto.createHash(a.b)",
            "MD5",
        ),
        (
            "class A { b = 'sha1'; c() { crypto.createHash(this.b) } } const a = new A; a.b = 'md5'",
            "MD5",
        ),
        (
            "function a() { b = 'md5' } let b = 'sha1'; a(); crypto.createHash(b)",
            "MD5",
        ),
        (
            "const a = {}; a.algorithm = 'HS512'; require('jsonwebtoken').sign(b, c, a)",
            "HMAC-SHA-512",
        ),
        // What stands beside it.
        (
            "const a = <p title='it\\'>don't {crypto.createHash('md5')}</p>",
            "MD5",
        ),
        (
            "a = b / c; crypto.createHash('md5') / /['\"]/.exec(d)",
            "MD5",
        ),
        ("jwt.sign(a, b, {algorithm: 'HS256'})", "HMAC-SHA-256"),
        ("require('jsonwebtoken').sign(a, b)", "HMAC-SHA-256"),
        ("require('crypto-js').AES.encrypt(a, b)", "AES-CBC"),
        ("require('crypto-js/hmac-sha1')(a, b)", "HMAC-SHA-1"),
        (
            "new (require('elliptic').ec)('secp256k1')",
            "ECDSA-secp256k1",
        ),
        (
            "import {sha256} from '@noble/hashes/sha2.js'; sha256(a)",
            "SHA-256",
        ),
        ("require('tls').connect(a)", "TLS"),
        // A key that is saved with a password.
        (
            "a.export({type: 'pkcs8', cipher: 'aes-256-cbc', passphrase: b})",
            "AES-CBC-256",
        ),
        (
            "const {generateKeyPairSync: a} = require('crypto'); a('ed25519', {privateKeyEncoding: {passphrase: b, format: 'pem', cipher: 'des-ede3-cbc'}})",
            "3DES-CBC",
        ),
    ] {
        let (found, missed) = script("a.js", code);
        assert!(found.contains(&expected.to_owned()), "{code}: {found:?}");
        assert_eq!(missed, "null", "{code}");
    }
    for (code, reason) in [
        (
            "require('crypto').createPrivateKey(a).export({cipher: b.c, passphrase: d})",
            "chosen when it runs",
        ),
        (
            "require('crypto').Certificate.verifySpkac(a)",
            "its kind is not told",
        ),
    ] {
        let (_, missed) = script("a.js", code);
        assert!(missed.contains(reason), "{code}: {missed}");
    }
    // Without a password, `cipher` can be anything.
    let (found, missed) = script(
        "a.js",
        "createHash; a({cipher: 'aes-256-cbc'}, {passphrase: b})",
    );
    assert_eq!((found.len(), &*missed), (0, "null"));
    let (found, missed) = script(
        "a.ts",
        "const a = <T,>(b: T): T => b; x.createHash('md5' as Name)",
    );
    assert_eq!((found, &*missed), (vec!["MD5".to_owned()], "null"));
}

#[test]
fn scripts_are_found_wherever_they_are() {
    for (name, code) in [
        (
            "a.html",
            "<html><ScRiPt>crypto.createHash('md5')</ScRiPt></html>",
        ),
        (
            "a.html",
            "<body\nonLoad = \"crypto.createHash('md5')\"></body>",
        ),
        (
            "a.html",
            "<a href='JavaScript:crypto.createHash(\"md5\")'>x</a>",
        ),
        (
            "a.html",
            "<p onclick='a &amp;&amp; crypto.createHash(&quot;md5&quot;)'>",
        ),
        (
            "a.html",
            "<script src='a.js' onload=\"crypto.createHash('md5')\"></script>",
        ),
        (
            "a.svg",
            "<svg><script><![CDATA[crypto.createHash('md5')]]></script></svg>",
        ),
        // It begins like a picture, or is called a declaration.
        ("a.js", "GIF89a=1;crypto.createHash('md5')\n"),
        (
            "a.d.ts",
            "#!/usr/bin/env node\nrequire('crypto').createHash('md5')\n",
        ),
        (
            "a",
            "#!/usr/bin/env node\nrequire('crypto').createHash('md5')\n",
        ),
    ] {
        let (found, missed) = script(name, code);
        assert_eq!(
            (found, &*missed),
            (vec!["MD5".to_owned()], "null"),
            "{code}"
        );
    }
    let typed = gzip(b"const a = <T,>(b: T): T => b; crypto.createHash('md5' as Name)");
    is_found("a.ts.gz", &typed);
    for (name, code) in [
        ("a.svg", "<svg:script>crypto.subtle</svg:script>"),
        ("a.html", "<p onclick=crypto.createHash(a)>"),
        ("a.html", "<p onclick='c&#114;ypto.a()'>"),
        ("a.html", "<a href='javascript:c%72ypto.a()'>x</a>"),
        ("a.html", "<script>crypto.createHash('md5')"),
        ("a.html", "<script src='https://a.example/b.js'></script>"),
    ] {
        let (_, missed) = script(name, code);
        assert!(missed.contains("script"), "{code}: {missed}");
    }
}

/// Where in the source the only find of a script comes from, and its evidence.
fn traced(files: &[(&str, u8, &[u8])]) -> (String, String) {
    let answer = scan("a.tgz", &gzip(&tar(files)), Limits::default());
    let found = answer["findings"]["cryptography"].as_array().unwrap();
    assert_eq!(found.len(), 1, "{answer}");
    let place = &found[0]["occurrences"][0];
    assert_eq!(found[0]["seen"], 1, "{answer}");
    let [source, evidence] = ["source", "evidence"].map(|key| place[key].to_string());
    (source, evidence)
}

#[test]
fn a_source_map_says_where_a_script_comes_from() {
    let code = b"crypto.createHash('md5')";
    let linked = |link: &str| format!("crypto.createHash('md5')\n//# sourceMappingURL={link}\n");
    let map = br#"{"version":3,"sources":["../src/a.ts"],"names":[],"mappings":"AAEA"}"#;
    let own = ("\"src/a.ts:3\"".to_owned(), "\"own-call\"".to_owned());
    for files in [
        // It can come before the script or after it, and be somewhere else.
        &[("d/a.js", b'0', &code[..]), ("d/a.js.map", b'0', map)][..],
        &[("d/a.js.map", b'0', map), ("d/a.js", b'0', code)],
        &[
            ("d/a.js", b'0', linked("../maps/b.js.map?1").as_bytes()),
            ("maps/b.js.map", b'0', map),
        ],
        &[(
            "a.js",
            b'0',
            linked("data:application/json;charset=utf-8;base64,eyJ2ZXJzaW9uIjozLCJzb3VyY2VzIjpbIi4uL3NyYy9hLnRzIl0sIm5hbWVzIjpbXSwibWFwcGluZ3MiOiJBQUVBIn0=").as_bytes(),
        )],
    ] {
        assert_eq!(traced(files), own);
    }
    let map = br#"{"version":3,"sources":["webpack://a/./node_modules/b/c.js"],"mappings":"AAAA"}"#;
    let files = [("a.js", b'0', &code[..]), ("a.js.map", b'0', map)];
    let expected = ["\"node_modules/b/c.js:1\"", "\"dependency-call\""].map(str::to_owned);
    assert_eq!(traced(&files), expected.into());
    // One that is damaged takes nothing away.
    let deep = [&b"{\"sources\":"[..], &b"[".repeat(1 << 20)].concat();
    for map in [&b"{\"mappings\":\"!\"}"[..], b"{", b"", b"crypto", &deep] {
        let files = [("a.js", b'0', &code[..]), ("a.js.map", b'0', map)];
        assert_eq!(traced(&files).1, "\"own-call\"");
        let files = [("a.js.map", b'0', map), ("a.js", b'0', &code[..])];
        assert_eq!(traced(&files).1, "\"own-call\"");
    }
    let map = br#"{"sources":["../node_modules/crypto-js/core.js"],"mappings":"AAAA"}"#;
    for files in [
        [("a.js", b'0', &b"a()"[..]), ("a.js.map", b'0', &map[..])],
        [("a.js.map", b'0', &map[..]), ("a.js", b'0', &b"a()"[..])],
    ] {
        let answer = scan("a.tgz", &gzip(&tar(&files)), Limits::default());
        assert!(
            unread(&answer).contains("cryptography library in it"),
            "{answer}"
        );
    }
}

#[test]
fn source_maps_that_ask_for_much_work_end_soon() {
    let code = "crypto.createHash('md5');".repeat(50_000);
    let sections: Vec<_> = (0..16_000)
        .map(|at| {
            let map = r#"{"sources":["a"],"mappings":"AAAA"}"#;
            format!(r#"{{"offset":{{"line":0,"column":{at}}},"map":{map}}}"#)
        })
        .collect();
    for map in [
        // The name of a file is needed for each of the places.
        format!(
            r#"{{"sources":["{}"],"mappings":"{}"}}"#,
            "a/".repeat(15_000_000),
            "AAAA,yBAAA,".repeat(20_000)
        ),
        format!(r#"{{"sections":[{}]}}"#, sections.join(",")),
        format!(
            r#"{{"sources":[{}"a"],"mappings":"{}"}}"#,
            "\"a\",".repeat(1_000_000),
            "AAAA;".repeat(5_000_000)
        ),
    ] {
        let files = [
            ("a.js", b'0', code.as_bytes()),
            ("a.js.map", b'0', map.as_bytes()),
        ];
        is_cheap("a.tgz", &gzip(&tar(&files)));
    }
}

#[test]
fn long_names_around_many_uses_are_cheap() {
    let uses = "c.createHash('md5');".repeat(100_000);
    let around: String = ('a'..='h')
        .map(|letter| format!("function {}(){{", letter.to_string().repeat(1 << 20)))
        .collect();
    for (before, after) in [
        (format!("function {}(){{", "x".repeat(5 << 20)), "}"),
        (around, "}}}}}}}}"),
    ] {
        let code = format!("const c=require('crypto');{before}{uses}{after}");
        is_cheap("a.js", code.as_bytes());
        is_cheap_source("a.js", code.as_bytes());
        let map = br#"{"sources":["a.ts"],"mappings":"AAAA"}"#;
        let files = [("a.js", b'0', code.as_bytes()), ("a.js.map", b'0', map)];
        is_cheap("a.tgz", &gzip(&tar(&files)));
    }
}

#[test]
fn components_have_scripts_and_code_around_them() {
    let code = "<script setup lang=\"ts\">const a = <T,>(b: T): T => b; crypto.createHash('md5' as Name)</script>";
    for name in ["a.vue", "a.svelte"] {
        let (found, missed) = script(name, &format!("<p>{{{{ b }}}}</p>\n{code}"));
        assert_eq!((found, &*missed), (vec!["MD5".to_owned()], "null"));
        let bare = code.replace("\"ts\"", "ts");
        let (found, missed) = script(name, &bare);
        assert_eq!((found, &*missed), (vec!["MD5".to_owned()], "null"));
        let (_, missed) = script(name, &format!("{code}<p @click=\"sha256(b)\"></p>"));
        assert!(missed.contains("names cryptography"), "{missed}");
    }
}

#[test]
fn a_script_in_a_page_keeps_its_line() {
    let page = "<p>\n<script>\n\n  crypto.createHash('md5')\n</script>\n\
                <script>crypto.createHash('sha1')</script>\n";
    let answer = scan("a.html", page.as_bytes(), Limits::default());
    let lines: Vec<_> = answer["findings"]["cryptography"]
        .as_array()
        .unwrap()
        .iter()
        .map(|finding| (&finding["name"], &finding["occurrences"][0]["line"]))
        .map(|(name, line)| format!("{name} {line}"))
        .collect();
    assert_eq!(lines, ["\"MD5\" 4", "\"SHA-1\" 6"]);
}

#[test]
fn a_script_that_is_not_understood_says_so() {
    for (code, reason) in [
        ("a = (", "is not JavaScript"),
        ("<%= a %>", "is not JavaScript"),
        ("cr\\u0079pto.createHash('md5')", "written as numbers"),
        ("crypto.createHash(a)", "chosen when it runs"),
        (
            "exports.a = (b) => crypto.createHash(b)",
            "chosen when it runs",
        ),
        (
            "export function a(b) { crypto.createHash(b) } a('md5')",
            "chosen when it runs",
        ),
        ("crypto[a]('md5')", "is not known"),
        // Something else can be in it by then.
        (
            "const a = ['sha1']; a[0] = 'md5'; crypto.createHash(a[0])",
            "chosen when it runs",
        ),
        (
            "const a = ['sha1']; function b(c) { c.unshift('md5') } b(a); crypto.createHash(a[0])",
            "chosen when it runs",
        ),
        (
            "const a = {b: 'sha1'}; c.d(a); crypto.createHash(a.b)",
            "chosen when it runs",
        ),
        (
            "let a = 'sha1'; [a] = ['md5']; crypto.createHash(a)",
            "chosen when it runs",
        ),
        (
            "let a = 'sha1'; ({b: a} = {b: 'md5'}); crypto.createHash(a)",
            "chosen when it runs",
        ),
        (
            "let a = 'sha1'; for (a of ['md5']) crypto.createHash(a)",
            "chosen when it runs",
        ),
        (
            "class A { b = 'sha1'; constructor(c) { Object.assign(this, c); crypto.createHash(this.b) } }",
            "chosen when it runs",
        ),
        (
            "function a(b) { arguments[0] = 'md5'; crypto.createHash(b) } a('sha1')",
            "chosen when it runs",
        ),
        ("window.eval(a)", "puts together"),
        ("setTimeout('a' + b, 1)", "puts together"),
        ("crypto.createHash('md55')", "md55"),
        ("a(crypto.createHash)", "chosen when it runs"),
        ("a(crypto)", "hands on crypto"),
        ("a(crypto.subtle)", "hands on crypto.subtle"),
        ("a(require('crypto'))", "asks for"),
        ("module.exports = require('bcrypt')", "asks for"),
        ("crypto.sign(null, a, b)", "its kind is not told"),
        ("eval(a)", "puts together"),
        ("new Function('a', b)", "puts together"),
        ("eval('(')", "could not be read"),
        ("a = 'AGFzbQEAAAA*'", "a form that could not be read"),
        ("a = 'AGFzbQEAAAACBw=='", "could not be read to its end"),
        ("a = '\\0asm\\u0100'", "a form that could not be read"),
        ("a = 'data:application/wasm,a'", "a form that could not be read"),
        ("WebAssembly.instantiate(a(b))", "where that comes from"),
        (
            "require('tls').connect({ciphers: 'RC4'})",
            "what TLS may use",
        ),
        (
            "require('jsonwebtoken').verify(a, b)",
            "chosen when it runs",
        ),
        ("require('node-forge').ssh.a(b)", "is not known"),
    ] {
        let (_, missed) = script("a.js", code);
        assert!(missed.contains(reason), "{code}: {missed}");
    }
    let page = "<script>a = (</script>";
    assert!(script("a.html", page).1.contains("could not be read"));
    let package = r#"{"name": "crypto-js", "scripts": {"a": "openssl rand 8"}}"#;
    let (_, missed) = script("package.json", package);
    assert!(missed.contains("is a cryptography library"), "{missed}");
    assert!(missed.contains("names cryptography"), "{missed}");
}

#[test]
fn a_name_that_looks_like_cryptography_is_not_enough() {
    for code in [
        "const crypto = {createHash(a) { return a }}; b(crypto.createHash)",
        "function createHash(a) { return a } createHash('md5')",
        "function a(crypto) { return crypto.sign(1) }",
        "math.sign(-1); a.verify('md5'); a.hash('sha1'); a.scrypt(b)",
        "// crypto.createHash('md5')\n'crypto.createHash(\"md5\")'",
        "/crypto.createHash('md5')/.test(a)",
        "if (typeof crypto === 'object' && crypto.randomUUID) a()",
        "const id = require('crypto').randomBytes(8).toString('hex')",
    ] {
        let (found, missed) = script("a.js", code);
        assert_eq!((found, &*missed), (Vec::new(), "null"), "{code}");
    }
}

#[test]
fn numbers_show_an_algorithm_without_its_name() {
    let code = "a=[-680876936,-389564586,606105819];b=[99,124,119,123,242,107,111,197,48]";
    let answer = scan("a.js", code.as_bytes(), Limits::default());
    let found = answer["findings"]["cryptography"].as_array().unwrap();
    let names: Vec<_> = found.iter().map(|finding| &finding["name"]).collect();
    assert_eq!(names, ["AES", "MD5"]);
    for finding in found {
        assert_eq!(finding["occurrences"][0]["evidence"], "library-name");
    }
}

#[test]
fn cipher_marks_stay_linked_when_code_uses_indirect_calls() {
    let source = "let t=[1634760805,857760878,2036477234,1797285236];(function(f){f()})(()=>t);";
    let answer = scan("indirect.js", source.as_bytes(), Limits::default());
    let found = answer["findings"]["cryptography"].as_array().unwrap();
    assert_eq!(found.len(), 1, "{answer}");
    assert_eq!(found[0]["name"], "ChaCha20 or Salsa20");
    assert_eq!(found[0]["occurrences"][0]["evidence"], "linked");
    assert_eq!(state(&answer), "partial", "{answer}");
    assert!(unread(&answer).contains("which is not told"), "{answer}");
}

#[test]
fn cipher_marks_in_rust_source_are_told_from_the_source() {
    let source = "pub const A: [u32; 4] = [0x61707865, 0x3320646e, 0x79622d32, 0x6b206574];
pub const B: [u64; 4] = [0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1];
pub const C: [u8; 16] = [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3];";
    let answer = scan("lib.rs", source.as_bytes(), Limits::default());
    let found = answer["findings"]["cryptography"].as_array().unwrap();
    for name in ["BLAKE2b", "ChaCha20 or Salsa20"] {
        let one = found.iter().find(|one| one["name"] == name);
        let one = one.unwrap_or_else(|| panic!("{name}: {answer}"));
        assert_eq!(one["occurrences"][0]["evidence"], "source", "{answer}");
    }
}

#[test]
fn a_rotate_helper_is_followed_only_to_its_own_binding() {
    let read = |code: &str, expected| {
        let code = format!("let t=[0x65787061,0x6e642033,0x322d6279,0x7465206b];{code}");
        let answer = scan("rotates.js", code.as_bytes(), Limits::default());
        let found = answer["findings"]["cryptography"].as_array().unwrap();
        assert_eq!(found.len(), 1, "{answer}");
        assert_eq!(found[0]["name"], expected);
        assert_eq!(found[0]["occurrences"][0]["evidence"], "linked");
    };
    read(
        "function f(x){return r(x,16)^r(x,12)^r(x,8)^r(x,7)}function r(x,n){return x<<n|x>>>32-n}",
        "ChaCha20",
    );
    read(
        "function f(x,r){return r(x,16)^r(x,12)^r(x,8)^r(x,7)}function r(x,n){return x<<n|x>>>32-n}",
        "ChaCha20 or Salsa20",
    );
}

#[test]
fn javascript_cipher_marks_read_parenthesized_distances() {
    for source in [
        "let t='expand 32-byte k';function f(u){u=u<<7|u>>>(32-7);u=u<<9|u>>>(32-9);u=u<<13|u>>>(32-13);return u<<18|u>>>(32-18)}",
        "let t='expand 32-byte k';function f(u){return r(u,7)^r(u,9)^r(u,13)^r(u,18)}function r(v,c){return v<<c|v>>>(32-c)}",
    ] {
        let answer = scan("rotates.js", source.as_bytes(), Limits::default());
        let found = answer["findings"]["cryptography"].as_array().unwrap();
        assert_eq!(found.len(), 1, "{answer}");
        assert_eq!(found[0]["name"], "Salsa20", "{answer}");
        assert_eq!(found[0]["occurrences"][0]["evidence"], "linked", "{answer}");
        assert_eq!(state(&answer), "covered", "{answer}");
    }
}

#[test]
fn javascript_blake_marks_read_both_halves_of_initial_words() {
    let source = "let v=[0xf3bcc908,0x6a09e667,0x84caa73b,0xbb67ae85,0xfe94f82b,0x3c6ef372,0x5f1d36f1,0xa54ff53a];let s=[14,10,4,8,9,15,13,6,1,12,0,2,11,7,5,3];";
    let answer = scan("permutations.js", source.as_bytes(), Limits::default());
    let found = answer["findings"]["cryptography"].as_array().unwrap();
    assert_eq!(found.len(), 1, "{answer}");
    assert_eq!(found[0]["name"], "BLAKE2b", "{answer}");
    assert_eq!(found[0]["occurrences"][0]["evidence"], "linked", "{answer}");
}

#[test]
fn repeated_cipher_marks_take_bounded_work() {
    let source = "x=[1634760805,857760878,2036477234,1797285236];".repeat(15_000);
    let started = Instant::now();
    let answer = scan("constants.js", source.as_bytes(), Limits::default());
    let found = answer["findings"]["cryptography"].as_array().unwrap();
    assert!(found.len() <= 1, "{answer}");
    assert!(started.elapsed() < limit::seconds(20));
}

#[test]
fn scripts_that_ask_for_much_work_end_soon() {
    let twice = |n: usize| {
        let names = (1..n).map(|i| format!("let a{i}=a{0}+a{0};", i - 1));
        format!(
            "let a0='x';{}crypto.createHash(a{})",
            names.collect::<String>(),
            n - 1
        )
    };
    let circle: String = (0..2000)
        .map(|i| {
            let (next, other) = ((i + 1) % 2000, i * 7 % 2000);
            format!("function f{i}(a){{f{next}(a);f{other}(a)}}f{i}('md5');")
        })
        .collect();
    let values: String = (0..100_000).map(|i| format!("a='h{i}';")).collect();
    let uses = "crypto.createHash(a);".repeat(100_000);
    let long: String = (0..64)
        .map(|i| format!("a='{i:03}{}';", "z".repeat(287)))
        .collect();
    let long = format!("let a;{long}");
    let names: Vec<_> = (0..500_000).map(|i| format!("a{i}=1")).collect();
    for (name, code) in [
        (
            "brackets.js",
            "(".repeat(2_000_000) + &")".repeat(2_000_000),
        ),
        ("arrows.js", "a=>".repeat(1_000_000) + "1"),
        (
            "templates.js",
            "`${".repeat(500_000) + "1" + &"}`".repeat(500_000),
        ),
        (
            "elements.jsx",
            "<a>".repeat(500_000) + &"</a>".repeat(500_000),
        ),
        ("small.js", "a;".repeat(11_900_000)),
        ("same.js", "a=".repeat(2_000_000) + "1"),
        (
            "choice.js",
            format!("crypto.createHash({}1)", "a?'md5':".repeat(500_000)),
        ),
        (
            "parts.js",
            "let ".to_owned() + &"{a:".repeat(100_000) + "b" + &"}".repeat(100_000) + "=c",
        ),
        ("twice.js", twice(60)),
        (
            "circle.js",
            circle + "function g(a){crypto.createHash(a)}g(f1)",
        ),
        ("values.js", format!("let a;{values}{uses}")),
        // A few long texts for one name, put together and looked at in many ways.
        (
            "padded.js",
            format!(
                "/*{}*/{long}crypto.createHash({}a)",
                " ".repeat(40_000_000),
                "a+".repeat(700_000)
            ),
        ),
        (
            "sums.js",
            format!(
                "{long}let b=a;{}",
                "crypto.createHash(a+b);".repeat(150_000)
            ),
        ),
        (
            "members.js",
            format!(
                "{long}{}",
                format!("crypto.createHash(a{});", ".b".repeat(400)).repeat(3_000)
            ),
        ),
        (
            "long.js",
            "{".repeat(50_000)
                + &format!("{};", "q".repeat(1_000)).repeat(2_000)
                + &"}".repeat(50_000),
        ),
        ("names.js", format!("let {}", names.join(","))),
        ("typed.ts", "(a):b".repeat(1_000_000)),
        (
            "classes.js",
            "class A{".repeat(500_000) + &"}".repeat(500_000),
        ),
        (
            "uses.js",
            "let c=crypto;".to_owned() + &"c;".repeat(1_000_000),
        ),
    ] {
        is_cheap(name, code.as_bytes());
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

/// GCC 14 -O2, storing the first four RFC 1321 round constants to volatile
/// unsigned words. Interleaving, endianness and instruction widths vary.
#[test]
fn split_constants_survive_independent_register_writes() {
    // Reuse the four ELF objects, replacing only their 48-byte .text sections.
    let tells = |template: &[u8], offset: usize, code: &[u8]| {
        let mut bytes = template.to_vec();
        bytes[offset..offset + 48].fill(0);
        bytes[offset..offset + code.len()].copy_from_slice(code);
        names(&scan("program.o", &bytes, Limits::default()))
            .iter()
            .any(|s| s == "MD5")
    };
    let arm = [
        0xe30a3478u32,
        0xe34d376a,
        0xe30b1756,
        0xe34e18c7,
        0xe5803000,
        0xe30720db,
        0xe3422420,
        0xe5801004,
        0xe30c3eee,
        0xe34c31bd,
    ];
    let mips = [
        0x3c02d76au32,
        0x3442a478,
        0xac820000,
        0x3c02e8c7,
        0x3442b756,
        0xac820004,
        0x3c022420,
        0x244270db,
        0xac820008,
        0x3c02c1bd,
        0x3442ceee,
    ];
    let power = [
        0x3ce0d76au32,
        0x3d00e8c7,
        0x3d402420,
        0x3d20c1bd,
        0x60e7a478,
        0x6108b756,
        0x614a70db,
        0x6129ceee,
    ];
    let riscv = [
        0xa7b7u16, 0xd76a, 0x8713, 0x4787, 0xb7b7, 0xe8c7, 0xc118, 0x8793, 0x7567, 0x7737, 0x2420,
        0xc15c, 0x0713, 0x0db7, 0xd7b7, 0xc1bd, 0xc518, 0x8793, 0xeee7,
    ];
    let rv = include_bytes!("made/immediates/RISCV.o");
    let mut moved = riscv.to_vec();
    moved.insert(2, 0x855a); // c.mv a0,s6 preserves a5.
    let bytes = |words: &[u16]| {
        words
            .iter()
            .flat_map(|w| w.to_le_bytes())
            .collect::<Vec<_>>()
    };
    assert!(tells(rv, 64, &bytes(&moved)));
    moved[2] = 0x87da; // c.mv a5,s6 overwrites it.
    assert!(!tells(rv, 64, &bytes(&moved)));
    for (template, offset, code) in [
        (
            include_bytes!("made/immediates/ARM.o").as_slice(),
            52,
            arm.map(u32::to_le_bytes).concat(),
        ),
        (
            include_bytes!("made/immediates/Mips.o").as_slice(),
            64,
            mips.map(u32::to_be_bytes).concat(),
        ),
        (
            include_bytes!("made/immediates/PowerPC.o").as_slice(),
            52,
            power.map(u32::to_be_bytes).concat(),
        ),
        (rv.as_slice(), 64, bytes(&riscv)),
    ] {
        assert!(tells(template, offset, &code));
        assert!(!tells(template, offset, &code[..code.len() - 4]));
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
fn a_header_in_a_layer_says_whose_functions_its_source_calls() {
    let source =
        b"#include \"own.h\"\nvoid f(void) { sha256_init(&m); blake2bmac_init(&m, 32, k, 16); }";
    let layer = tar(&[
        ("app/a.c", b'0', source),
        ("app/own.h", b'0', b"#include <tomcrypt.h>\n"),
    ]);
    let other = tar(&[("app/b.txt", b'0', b"b")]);
    let bytes = image(
        &[("a/layer.tar", &layer), ("b/layer.tar", &other)],
        &["a/layer.tar", "b/layer.tar"],
    );
    let answer = scan("image.tar", &bytes, Limits::default());
    assert_eq!(names(&answer), ["SHA-256"], "{answer}");
    assert!(answer.to_string().contains("blake2bmac_init"), "{answer}");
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
fn cipher_constants_in_c_and_cpp_are_source_evidence() {
    let source =
        "const unsigned long long iv[] = { 0x6a09e667f3bcc908ULL, 0xbb67ae8584caa73bULL };";
    for name in ["hash.c", "hash.cpp"] {
        assert_eq!(asked(name, source), ["BLAKE2b - 1"]);
    }
}

#[test]
fn source_of_c_is_read_as_a_compiler_would() {
    for (source, expected) in [
        ("int f() { return EVP_md5() != 0; }", &["MD5 f 1"][..]),
        ("CryptoPP::SHA256 hash;", &["SHA-256 - 1"]),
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
        // What only makes room for a signature isn't a use, and what checks one is.
        (
            "#include <nettle/dsa-compat.h>\nint f() {\nnettle_dsa_signature_init(&s);\ndsa_sha1_verify_digest(&k, d, &s);\n}",
            &["DSA f 4"],
        ),
        (
            "#include \"dsa-compat.h\"\nint f() {\nnettle_dsa_signature_init(&s);\ndsa_sha256_sign_digest(&k, d, &s);\n}",
            &["DSA f 4"],
        ),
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
    let long = "a".repeat(1_000_000);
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
        // Long names, which each use inside of them has.
        format!("void {long}() {{ {} }}", "MD5_Init(&c); ".repeat(many / 4)),
        format!(
            "namespace {long} {{ {} }}",
            "void MD5_Init() {} ".repeat(many / 4)
        ),
        format!("namespace {} {{ ", &long[..900]).repeat(5000) + &"void f() {} ".repeat(many / 4),
        // Many tokens, and many sides of what is open.
        ";".repeat(20_000_000),
        format!(
            "int f() {{ {} {}",
            "{".repeat(9_000),
            "\n#if 0\n#endif".repeat(many)
        ),
        format!(
            "int f() {{ {} {}",
            "{".repeat(9_000),
            "\n#if 1".repeat(many)
        ),
    ] {
        is_cheap("a.c", text.as_bytes());
    }
}

/// Each of these builds, and calls it.
#[test]
fn no_way_to_write_a_function_hides_what_it_calls() {
    let call = "g(EVP_md5());";
    let body = |body| format!("#define BODY(x) {{ x }}\nint f(int n) {body}");
    let begin = |body| format!("#define BEGIN {{\n#define END }}\nint f(int n) BEGIN {body} END");
    for (name, text) in [
        (
            "a.c",
            format!("int f() {{\n#ifdef NEVER\n}}\n#endif\n{call} }}"),
        ),
        ("a.c", format!("int f() <% {call} %>")),
        ("a.c", format!("int f() ??< {call} ??>")),
        (
            "a.c",
            format!("#define BEGIN {{\n#define END }}\nint f() BEGIN {call} END"),
        ),
        (
            "a.c",
            format!("int f() {{\n#if 0\n#elifdef OLD\n{call}\n#endif\n}}"),
        ),
        (
            "a.c",
            format!("int f() {{\n#if 0\n#elifndef NEW\n{call}\n#endif\n}}"),
        ),
        (
            "a.c",
            format!("%:if 0\n%:else\nint f() {{ {call} }}\n%:endif"),
        ),
        (
            "a.c",
            "int f() {\n#ifdef NEVER\n}\n#endif\nif (x) g(1); else EVP_md5(); }".into(),
        ),
        ("a.c", begin("EVP_md5(); return 0;")),
        ("a.c", begin("(void)EVP_md5();")),
        ("a.c", begin("if (UNLIKELY(n)) EVP_md5();")),
        ("a.c", begin("return CAST(const EVP_MD *) EVP_md5();")),
        ("a.c", begin("__extension__ EVP_md5();")),
        // Functions that are handed on, and have no `_`.
        (
            "a.c",
            "int f() { hash *h = MD5; return h(d, n, o); }".into(),
        ),
        ("a.c", "static hash *table[] = { SHA1, MD5 };".into()),
        ("a.c", "int f() { return run(MD5); }".into()),
        ("a.c", "static void *p = (void *)&MD5;".into()),
        (
            "a.cpp",
            "namespace a { static H h(k * MD5_Init(&c)); }".into(),
        ),
        (
            "a.cpp",
            "namespace a { static H h(AS(const void *) EVP_md5()); }".into(),
        ),
        // Braces that are in another file, or in one macro.
        ("a.c", body("BODY(int a = n; a * MD5_Init(&c); return a;)")),
        (
            "a.c",
            body("BODY(int a = n; ok && MD5_Init(&c); return a;)"),
        ),
        ("a.c", body("BODY(int a = n; a * MD5_Init(c); return a;)")),
        (
            "a.c",
            body("OPEN int a = n; a * MD5_Init(&c); return a; CLOSE"),
        ),
        (
            "a.c",
            body("OPEN int ok = n; ok && MD5_Init(&c); return ok; CLOSE"),
        ),
        (
            "a.c",
            body("OPEN int a = n; a * MD5_Init(c); return a; CLOSE"),
        ),
        (
            "a.c",
            body("OPEN int i; EACH(i, n) MD5_Init(c); return i; CLOSE"),
        ),
        (
            "a.c",
            body("OPEN int i; EACH(i, n) MD5(d, 2 * n, o); return i; CLOSE"),
        ),
        (
            "a.c",
            body("OPEN int a = n; a * MD5_Init(at(*c) * 1); return a; CLOSE"),
        ),
        (
            "a.c",
            body("\n#include \"open.inc\"\nint a = n; a * MD5_Init(&c);\n#include \"close.inc\""),
        ),
        (
            "a.c",
            body("OPEN int a = n; EACH(i, n) MD5_Final(s.o, s.c); return a; CLOSE"),
        ),
        (
            "a.c",
            body("OPEN int a = n; a * MD5_Final(s.o, s.c); return a; CLOSE"),
        ),
        (
            "a.c",
            body("OPEN int a = n; a * MD5_Final(s->o, s->c); return a; CLOSE"),
        ),
        (
            "a.c",
            body("OPEN int a = n; a * MD5_Init(size * of(c)); return a; CLOSE"),
        ),
        (
            "a.c",
            body("OPEN int a = n; a * MD5(d, n - 2 * n, o); return a; CLOSE"),
        ),
        (
            "a.cpp",
            body("OPEN int a = n; a * MD5_Init(reinterpret_cast<MD5_CTX *>(p)); CLOSE"),
        ),
        (
            "a.cpp",
            body("OPEN int a = n; a * MD5_Init(as<MD5_CTX *>(p)); CLOSE"),
        ),
        (
            "a.c",
            "#define HASH MD5\nint f() { return HASH(d, 1, o); }".into(),
        ),
        ("a.c", "int f(hash *h) { return MD5 == h; }".into()),
        // A line ends here too.
        ("a.c", "int f() { // a\rg(EVP_md5()); }".into()),
        ("a.cpp", "// a\r\r\nint f() { g(EVP_md5()); }".into()),
        ("a.php", "<?php // a\rmd5('a');".into()),
        ("a.php", "<?php # a\rmd5('a');\r".into()),
        ("a.lua", "-- a\rngx.md5('a')".into()),
        (
            "a.ps1",
            "# a\r[System.Security.Cryptography.MD5]::Create()\n".into(),
        ),
        ("a.js", "// a\rrequire('crypto').createHash('md5');".into()),
        (
            "a.ts",
            "// a\u{2028}require('crypto').createHash('md5');".into(),
        ),
        (
            "a.js",
            "// a\u{2029}require('crypto').createHash('md5');".into(),
        ),
        (
            "a.js",
            "f()\r--> a\rrequire('crypto').createHash('md5');".into(),
        ),
        // Compilers put lines together before they look at anything.
        ("a.c", "int f() { g(EVP_\\\nmd5()); }".into()),
        ("a.c", "int f() { g(EVP_\\ \r\nmd5()); }".into()),
        ("a.c", format!("int f() {{ /* a *\\\n/ {call} /* b */ }}")),
        ("a.c", format!("int f() {{ /* a *\\\r\n/ {call} /* b */ }}")),
        (
            "a.c",
            "int f(int n) <\\\n% if (UNLIKELY(n)) EVP_md5(); %\\\n>".into(),
        ),
        ("a.cpp", "static H h(EVP_md5());".into()),
        ("a.cpp", "static H h(EVP_md5);".into()),
        (
            "a.cpp",
            format!(
                "const EVP_MD *m = {}EVP_md5(){};",
                "(".repeat(40),
                ")".repeat(40)
            ),
        ),
        ("a.cpp", format!("std::vector<::app::Key> f() {{ {call} }}")),
    ] {
        let answer = scan(name, text.as_bytes(), Limits::default());
        assert!(finds(&answer, "MD5"), "{text}: {answer}");
        assert_eq!(state(&answer), "covered", "{text}");
    }
    // What only declares it is no use of it.
    for text in [
        "const EVP_MD *EVP_md5(void);",
        "API(const EVP_MD *) EVP_md5(void);",
        "struct Table { const EVP_MD *(*EVP_md5)(void); };",
        "extern \"C\" { int MD5_Init(MD5_CTX *c); }",
        "namespace a { class MD5 { MD5(); ~MD5(); }; }",
        "class MD5 { public: MD5(); }; inline MD5::MD5(); MD5::~MD5();",
        "typedef enum hash { MD5, SHA1 } hash;",
        "typedef int (*MD5_Init)(void *c);",
        "int MD5_Init(MD5_CTX *); int MD5_Final(unsigned char *out, MD5_CTX *c);",
        "unsigned char *MD5(const unsigned char *d, size_t n, unsigned char *out);",
        "int EVP_md5(int (*each)(void *, int), ...);",
        "int EVP_md5(MD5_CTX *c __attribute__((unused)), key (*each)(void), char name[2 * 8]);",
        "int EVP_md5(const Text &text = get(1) + 2, std::function<void(int)> each = nullptr);",
        "int f(int MD5) { return p->MD5 + a.MD5 + Hash::MD5; }",
        "__attribute__((cold)) extern int MD5_Init(MD5_CTX *c);",
        "[[nodiscard]] static inline std::vector<int> a::MD5(const Text &text);",
    ] {
        let answer = scan("a.h", text.as_bytes(), Limits::default());
        assert!(!finds(&answer, "MD5"), "{text}: {answer}");
        assert_eq!(state(&answer), "covered", "{text}");
    }
}

#[test]
fn a_local_initializer_can_reveal_missing_function_braces() {
    for name in ["a.c", "a.cpp"] {
        for call in ["MD5_Init(b * c)", "MD5_Init(CTX p)"] {
            let source =
                format!("#define CTX (MD5_CTX *)\nvoid f(int n) OPEN int a = n; a * {call}; CLOSE");
            let answer = scan(name, source.as_bytes(), Limits::default());
            assert_eq!(state(&answer), "partial", "{source}: {answer}");
            assert!(
                unread(&answer).contains("initializer outside visible braces"),
                "{answer}"
            );
            assert!(!finds(&answer, "MD5"), "{answer}");
        }
    }
    for header in [
        "ALIGN(16) API int global = 0; T * MD5_Init(T *c);",
        "void f(int n) OPEN int a = n; CLOSE int MD5_Init(MD5_CTX *c);",
        "void f(int n) API; int a = 0; int MD5_Init(MD5_CTX *c);",
        "void f(int n) OPEN int a = n; do_work(a); CLOSE",
        "void f(int n) { int a = n; } int MD5_Init(MD5_CTX *c);",
        "int MD5_Init(MD5_CTX *c); void f(int n) OPEN int a = n; CLOSE",
    ] {
        let answer = scan("a.h", header.as_bytes(), Limits::default());
        assert_eq!(state(&answer), "covered", "{header}: {answer}");
        assert!(!finds(&answer, "MD5"), "{answer}");
    }
}

#[test]
fn a_return_can_reveal_a_function_whose_braces_are_elsewhere() {
    for name in ["a.c", "a.cpp"] {
        for call in ["MD5_Init(b * c)", "MD5_Init(CTX p)"] {
            let source = format!(
                "#define CTX (MD5_CTX *)\nint f(int n) OPEN int a = n; a * {call}; return a; CLOSE"
            );
            let answer = scan(name, source.as_bytes(), Limits::default());
            assert_eq!(state(&answer), "partial", "{source}: {answer}");
            assert!(
                unread(&answer).contains("return outside visible braces"),
                "{answer}"
            );
        }
    }
    let header = "#define DONE return 0\nint MD5_Init(MD5_CTX *c);";
    let answer = scan("a.h", header.as_bytes(), Limits::default());
    assert_eq!(state(&answer), "covered", "{answer}");
    assert!(!finds(&answer, "MD5"), "{answer}");
}

#[test]
fn source_that_compilers_read_in_two_ways_says_so() {
    let raw = "auto s = R\"x(a)x\\\n\"); g(0); )x\"; int f() { g(EVP_md5()); } // \"";
    let answer = scan("a.cpp", raw.as_bytes(), Limits::default());
    assert_eq!(state(&answer), "partial", "{answer}");
    for text in [
        "#define H(x) EVP_##x()\nint f() { g(H(md5)); }",
        "#define H(x) x##_sha256()\nint f() { g(H(EVP)); }",
        "#define R\nint f() { const char *s = R\"x(\";\ng(EVP_md5()); //)x\";\n}",
        "int f() { h(\"a??/\"); g(EVP_md5()); h(\"\"); }",
        "#ifdef NEVER\n}\n#endif\nLIKELY MD5_Init(b * c);",
    ] {
        let answer = scan("a.c", text.as_bytes(), Limits::default());
        assert_eq!(state(&answer), "partial", "{text}: {answer}");
    }
}

#[test]
fn names_in_source_and_programs_are_safe_to_show() {
    let source = "int f\u{202e}evil\u{202c}() { g(EVP_md5()); }";
    let answer = scan("a.c", source.as_bytes(), Limits::default());
    assert!(finds(&answer, "MD5"));
    let table = line_table(1, "\u{1b}[2J\u{202e}evil\0\0".as_bytes(), 1);
    let program = scan("a", &with_lines(&table), Limits::default());
    for answer in [answer, program] {
        let answer = answer.to_string();
        assert!(answer.contains("evil"), "{answer}");
        assert!(
            !answer.contains('\u{202e}') && !answer.contains("\\u001b"),
            "{answer}"
        );
    }
}

/// The program that is planted with its lines, with another table of them.
fn with_lines(table: &[u8]) -> Vec<u8> {
    let mut program = built("c-shipped.zst");
    let number = |program: &[u8], at: usize| {
        u64::from_le_bytes(program[at..at + 8].try_into().unwrap()) as usize
    };
    let half = |program: &[u8], at: usize| {
        usize::from(u16::from_le_bytes(program[at..at + 2].try_into().unwrap()))
    };
    let (sections, count, names) = (number(&program, 40), half(&program, 60), half(&program, 62));
    let names = number(&program, sections + names * 64 + 24);
    let section = (0..count).map(|index| sections + index * 64).find(|at| {
        let name = u32::from_le_bytes(program[*at..at + 4].try_into().unwrap()) as usize;
        program[names + name..].starts_with(b".debug_line\0")
    });
    let (section, end) = (section.unwrap(), program.len() as u64);
    // Not packed, and behind everything else.
    program[section + 8..section + 16].fill(0);
    program[section + 24..section + 32].copy_from_slice(&end.to_le_bytes());
    program[section + 32..section + 40].copy_from_slice(&(table.len() as u64).to_le_bytes());
    program.extend(table);
    program
}

/// A table of DWARF 5 with this many files, whose bytes are a name and the
/// number of a folder, that goes over all addresses as often as it's told.
fn line_table(files: u32, names: &[u8], rounds: usize) -> Vec<u8> {
    let mut count = Vec::new();
    let mut rest = files;
    while rest > 127 {
        count.push(rest as u8 | 128);
        rest >>= 7;
    }
    count.push(rest as u8);
    // One folder, `.`. Without a folder a name has one byte, which is no text.
    let form: &[u8] = if files == 1 {
        &[2, 1, 8, 2, 15]
    } else {
        &[1, 1, 11]
    };
    let sizes = [1, 1, 1, 0xfb, 14, 13, 0, 1, 1, 1, 1, 0, 0, 0, 1, 0, 0, 1];
    let header = [&sizes[..], &[1, 1, 8, 1, b'.', 0], form, &count, names].concat();
    let mut round = vec![4, 0, 0, 9, 2];
    round.extend(1_u64.to_le_bytes());
    // A row, one far behind it, and the end.
    round.extend([1, 2, 0x80, 0x80, 0x80, 0x80, 1, 1, 0, 1, 1]);
    let mut body = vec![5, 0, 8, 0];
    body.extend((header.len() as u32).to_le_bytes());
    body.extend(header);
    body.extend(round.repeat(rounds));
    [&(body.len() as u32).to_le_bytes()[..], &body].concat()
}

#[test]
fn tables_of_lines_that_ask_for_much_end_soon() {
    let long = [&vec![b'a'; 4000][..], &[0, 0]].concat();
    for table in [
        // A byte for each file, and a hundred in memory.
        line_table(1_000_000, &vec![1; 1_000_000], 1),
        line_table(40_000_000, &vec![1; 40_000_000], 1),
        line_table(1, &long, 1_000_000),
        // More than any header may have, in one that doesn't say so.
        vec![0xff; 1_000_000],
    ] {
        let mut program = with_lines(&table);
        // A large file may ask for more.
        program.resize(program.len() + 50_000_000, 0);
        let said = is_cheap("a", &program);
        assert!(!said.contains("too much work"), "{said}");
    }
}

#[test]
fn a_choice_that_source_only_tells_in_part_is_reported() {
    let state_of = |code: &str| {
        let answer = scan("a.c", code.as_bytes(), Limits::default());
        assert!(finds(&answer, "SHA-384"), "{answer}");
        state(&answer).to_owned()
    };
    let used = "return EVP_get_digestbyname(name); }";
    let rest = "const char *name = \"SHA384\";";
    assert_eq!(state_of(&format!("int f() {{ {rest} {used}")), "covered");
    let empty = "const char *name = NULL; name = \"SHA384\";";
    assert_eq!(state_of(&format!("int f() {{ {empty} {used}")), "covered");
    // Settings can change it, or a caller of another function gives it.
    let other = format!("int f() {{ {rest} name = setting(\"hash\"); {used}");
    assert_eq!(state_of(&other), "partial");
    let given = format!("int f(const char *name) {{ {used} int g() {{ {rest} }}");
    assert_eq!(state_of(&given), "partial");
    let many = "name = \"SHA384\"; ".repeat(9);
    assert_eq!(state_of(&format!("int f() {{ {many} {used}")), "partial");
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
fn native_signature_imports_require_exact_external_symbols() {
    for (symbol, name) in [
        ("mbedtls_lms_verify", "LMS"),
        ("mbedtls_lms_sign", "LMS"),
        ("mbedtls_lms_generate_private_key", "LMS"),
        ("_ZN5Botan17Ed25519_PublicKeyD1Ev", "Ed25519"),
        ("_ZN5Botan18Ed25519_PrivateKeyD2Ev", "Ed25519"),
        ("_ZN5Botan14XMSS_PublicKeyD0Ev", "XMSS"),
        ("_ZN5Botan15XMSS_PrivateKeyD1Ev", "XMSS"),
    ] {
        let bytes = with_names(&[symbol], &[], b"text\0");
        let answer = scan("app", &bytes, Limits::default());
        let item = &answer["findings"]["cryptography"][0];
        assert_eq!(item["name"], name, "{symbol}: {answer}");
        let site = &item["occurrences"][0];
        assert_eq!(site["symbol"], symbol, "{answer}");
        assert_eq!(site["evidence"], "own-call", "{answer}");
        let bytes = with_names(&[], &[symbol], symbol.as_bytes());
        let answer = scan("app", &bytes, Limits::default());
        assert!(
            !answer["findings"]["cryptography"]
                .as_array()
                .unwrap()
                .iter()
                .any(|item| item["name"] == name),
            "{symbol}: {answer}"
        );
    }
    let bytes = with_names(
        &[
            "mbedtls_lms_verify_local",
            "_ZN5Other17Ed25519_PublicKeyD1Ev",
            "_ZN5Other5Botan17Ed25519_PublicKeyD1Ev",
            "_ZN5Botan16Ed25519_PublicKeyD1Ev",
            "_ZN5Botan17Ed25519_PublicKeyD1Evjunk",
            "_ZN5Botan15XMSS_PrivateKey",
            "_ZN5Botan15Kyber_PublicKeyD1Ev",
        ],
        &[],
        b"mbedtls_lms_verify\0_ZN5Botan17Ed25519_PublicKeyD1Ev\0",
    );
    let answer = scan("app", &bytes, Limits::default());
    assert_eq!(
        answer["findings"]["cryptography"],
        serde_json::json!([]),
        "{answer}"
    );
}

#[test]
fn native_signature_imports_need_a_resolved_versioned_provider() {
    // The same loaded symbol and version tables, with and without section
    // headers. Only the provider name and imported symbol spelling change.
    for (original, symbol, provider, algorithm) in [
        (
            "EVP_EncryptInit_ex",
            "mbedtls_lms_verify",
            "mbedcrypto.so",
            "LMS",
        ),
        (
            "EVP_PKEY_CTX_set_rsa_keygen_bits",
            "_ZN5Botan17Ed25519_PublicKeyD1Ev",
            "libbotan-3.so",
            "Ed25519",
        ),
    ] {
        let image = made::renamed(built("c-linux-names.zst"), original, symbol);
        for library in ["libproject.so", provider] {
            let mut bytes = made::renamed(image.clone(), "libcrypto.so.3", &format!("{library}\0"));
            let reports = |answer: &Value| {
                answer["findings"]["cryptography"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|item| {
                        item["name"] == algorithm
                            && item["occurrences"]
                                .as_array()
                                .unwrap()
                                .iter()
                                .any(|site| site["symbol"] == symbol)
                    })
            };
            let named = scan("app", &bytes, Limits::default());
            assert_eq!(reports(&named), library == provider, "{library}: {named}");
            let versions = linux(&bytes)[0]
                .iter()
                .copied()
                .find(|row| word(&bytes, row + 4) == 0x6fff_ffff)
                .unwrap();
            let start = word(&bytes, versions + 24);
            let size = word(&bytes, versions + 32);
            bytes[40..48].fill(0);
            bytes[60..64].fill(0);
            let unresolved = scan("app", &bytes, Limits::default());
            assert!(!reports(&unresolved), "{library}: {unresolved}");
            assert_eq!(state(&unresolved), "partial", "{unresolved}");
            assert!(
                unread(&unresolved).contains("versioned import"),
                "{unresolved}"
            );
            if library == provider {
                // The version table still exists, but these symbols use VER_NDX_GLOBAL.
                for slot in bytes[start..start + size]
                    .as_chunks_mut::<2>()
                    .0
                    .iter_mut()
                    .skip(1)
                {
                    slot.copy_from_slice(&1_u16.to_le_bytes());
                }
                let global = scan("app", &bytes, Limits::default());
                assert!(reports(&global), "{global}");
            }
        }
    }
}

#[test]
fn native_signature_imports_respect_the_library_that_provides_them() {
    for (library, symbol, name, expected) in [
        ("mbedcrypto.dll", "mbedtls_lms_verify", "LMS", true),
        (
            "botan-3.dll",
            "_ZN5Botan17Ed25519_PublicKeyD1Ev",
            "Ed25519",
            true,
        ),
        ("other.dll", "mbedtls_lms_verify", "LMS", false),
        ("botan-3.dll", "mbedtls_lms_verify", "LMS", false),
        (
            "other.dll",
            "_ZN5Botan17Ed25519_PublicKeyD1Ev",
            "Ed25519",
            false,
        ),
        (
            "mbedcrypto.dll",
            "_ZN5Botan17Ed25519_PublicKeyD1Ev",
            "Ed25519",
            false,
        ),
    ] {
        let bytes = loads_late(|at| {
            let mut out = late_row(at + 64, at + 80);
            out.extend([0; 32]);
            out.extend(library.as_bytes());
            out.resize(80, 0);
            out.extend(u64::from(at + 96).to_le_bytes());
            out.extend([0; 10]);
            out.extend(symbol.bytes().chain([0]));
            out
        });
        let answer = scan("app.exe", &bytes, Limits::default());
        let found = answer["findings"]["cryptography"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["name"] == name);
        assert_eq!(found, expected, "{library} {symbol}: {answer}");
    }
}

#[test]
fn functions_that_are_handed_an_algorithm_say_that_it_is_not_told() {
    for name in ["BCryptCreateHash", "CRYPTO_gcm128_encrypt"] {
        let bytes = with_names(&[name], &[], b"text\0");
        is_reported("tool", &bytes, "chooses an algorithm when it runs");
    }
    is_found("tool", &with_names(&["EVP_md5"], &[], b"text\0"));
    let bytes = with_names(&["BCryptDeriveKeyPBKDF2"], &[], b"text\0");
    let answer = scan("tool", &bytes, Limits::default());
    assert!(finds(&answer, "PBKDF2"), "{answer}");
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
    // Rust and Go write texts without an end between them.
    for (text, found) in [
        (&b"crypto_sign_open\0"[..], true),
        (&b"crypto_sign_openis_used_elsewhere\0"[..], false),
    ] {
        let answer = scan(
            "tool",
            &with_names(&["dlopen", "dlsym"], &[], text),
            Limits::default(),
        );
        assert_eq!(finds(&answer, "Ed25519"), found, "{answer}");
    }
    // The same texts in one that can't load anything say nothing.
    let answer = scan(
        "tool",
        &with_names(&["puts"], &[], texts),
        Limits::default(),
    );
    assert!(!finds(&answer, "MD5"), "{answer}");
    // In Rust, texts of 16 bytes can be next to each other, and are not a function.
    for (text, is_there) in [
        ("crypto_shorthashHashAlgorithmNamurce", false),
        ("crypto_sign_opengnutls_hmac_fast", false),
        ("crypto_secretbox", false),
        ("crypto_secretbox_easy", true),
        ("crypto_auth_hmacsha256", true),
        ("a\0crypto_sign_open", true),
    ] {
        // Where such a text can be, which is every 16 bytes.
        let bytes = (0..16)
            .map(|more| {
                let start = "a".repeat(more);
                let texts = format!("rustc version 1.99.1 (000000000)\0{start}\0{text}\0");
                with_names(&["dlsym"], &[], texts.as_bytes())
            })
            .find(|bytes| {
                let at = bytes
                    .windows(text.len())
                    .position(|part| part == text.as_bytes());
                at.unwrap() % 16 == 0
            })
            .unwrap();
        let answer = scan("tool", &bytes, Limits::default());
        let names = ["SipHash", "Ed25519", "XSalsa20-Poly1305", "HMAC-SHA-256"];
        let found = names.iter().any(|name| finds(&answer, name));
        assert_eq!(found, is_there, "{text}: {answer}");
    }
    for (text, name) in [
        ("s2n_negotiate", "TLS"),
        ("SECKEY_CreateECPrivateKey", "EC"),
        ("SECKEY_CreateDHPrivateKey", "DH"),
    ] {
        for alignment in [16, 8, 32] {
            let bytes = (0..64)
                .map(|more| {
                    let start = "a".repeat(more);
                    let texts = format!("rustc version 1.99.1 (000000000)\0{start}\0{text}\0");
                    with_names(&["dlsym"], &[], texts.as_bytes())
                })
                .find(|bytes| {
                    bytes
                        .windows(text.len())
                        .position(|part| part == text.as_bytes())
                        .is_some_and(|at| at % 64 == alignment)
                })
                .unwrap();
            let answer = scan("tool", &bytes, Limits::default());
            let found = answer["findings"]["cryptography"].as_array().unwrap();
            assert!(
                found.iter().any(|one| one["name"] == name),
                "{text} at {alignment}: {answer}"
            );
        }
    }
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
        is_source: false,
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

/// A link has no contents, and is there instead of what it takes the place of.
#[test]
fn a_link_in_a_layer_replaces_a_file_or_its_folder() {
    let app = tar(&[("app/A.class", b'0', &md5())]);
    for (name, is_replaced) in [("app/A.class", true), ("app", true), ("ap", false)] {
        let link = tar(&[(name, b'2', b"")]);
        let images: [(&str, &[&[u8]]); 1] = [("amd64", &[&app, &link])];
        let text = told(&packed(&layout(&images, &json!([]))));
        assert_eq!(text.contains("replaced in layer 2"), is_replaced, "{text}");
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
        answer["images"].to_string().contains("COPY (cut)"),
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
        assert_eq!(images.contains("COPY (cut)"), part != 0, "{images}");
    }
    // The same part twice, and not the same.
    let mut parts = whole.clone();
    parts.insert(0, (whole[1].0.clone(), b"other".to_vec()));
    is_reported("image.tar", &packed(&parts), "digest could not be checked");
    // `docker save` has the digests of its layers in the settings, and an image
    // can have them in both places.
    let named = format!("blobs/sha256/{}", digest(&app));
    let wrong = format!("sha256:{}", "0".repeat(64));
    for (given, path, right) in [
        (&layer, "a/layer.tar", true),
        (&wrong, "a/layer.tar", false),
        (&layer, &*named, true),
        (&wrong, &*named, false),
    ] {
        let config = json!({"rootfs": {"diff_ids": [given]}}).to_string();
        let name = format!("{}.json", digest(config.as_bytes()));
        let manifest = json!([{"Config": name, "Layers": [path]}]).to_string();
        let bytes = tar(&[
            (path, b'0', &app),
            (&name, b'0', config.as_bytes()),
            ("manifest.json", b'0', manifest.as_bytes()),
        ]);
        let answer = scan("image.tar", &bytes, Limits::default());
        assert_eq!(unread(&answer).contains(changed), !right, "{answer}");
        assert_eq!(
            answer["images"].to_string().contains(&layer),
            right || path == named,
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
        "COPY /tok_SECRET_IN_PATH /x",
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
    for cut in [
        "hunter2",
        "tok_SECRET",
        "correcthorse",
        "evil.example/",
        "](",
        "\u{202e}",
        "\\u001b",
    ] {
        assert!(!text.contains(cut), "{cut}: {text}");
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
    assert!(start.elapsed() < limit::seconds(10));
}

/// The lists of sections and of segments of a program for Linux, by where the
/// row of each starts.
fn linux(bytes: &[u8]) -> [Vec<usize>; 2] {
    let short = |at: usize| word(bytes, at) & 0xffff;
    let rows = |start: usize, size: usize, count: usize| -> Vec<usize> {
        let start = word(bytes, start);
        (0..short(count))
            .map(|row| start + row * short(size))
            .collect()
    };
    [rows(0x28, 0x3a, 0x3c), rows(0x20, 0x36, 0x38)]
}

/// Sections that say that there is no code, and nothing about libraries. Who starts
/// the program doesn't look at them.
fn without_sections(bytes: &mut [u8]) {
    let [sections, _] = linux(bytes);
    for row in sections {
        let kind = match word(bytes, row + 4) {
            1 if bytes[row + 8] & 4 != 0 => 8,
            2 | 6 | 11 => 0,
            kind => kind as u8,
        };
        bytes[row + 4] = kind;
    }
}

#[test]
fn libraries_are_listed_where_the_one_who_loads_them_looks() {
    let mut bytes = built("c-linux-names.zst");
    without_sections(&mut bytes);
    let [_, rows] = linux(&bytes);
    let row_of = |kind: usize| rows.iter().position(|row| word(&bytes, *row) == kind);
    let dynamic = row_of(2).unwrap();
    let list = word(&bytes, rows[dynamic] + 8);
    // Another list, of which only one can count: the last. What the row says of
    // the file never does.
    for (row, is_found) in [(0, true), (dynamic, true), (dynamic + 1, false)] {
        let mut bytes = bytes.clone();
        bytes[rows[row]] = 2;
        bytes[rows[row] + 8..][..8].copy_from_slice(&0x2000_u64.to_le_bytes());
        if row != dynamic {
            bytes[rows[row] + 16..][..8].copy_from_slice(&0x2000_u64.to_le_bytes());
        }
        let answer = scan("tool", &bytes, Limits::default());
        assert_eq!(finds(&answer, "MD5"), is_found, "{row}: {answer}");
    }
    // The name of a library that has none.
    bytes[list + 8..list + 16].fill(0);
    let answer = scan("tool", &bytes, Limits::default());
    let unread = unread(&answer);
    assert!(unread.contains("takes from libraries"), "{answer}");
    assert!(
        !unread.contains(": ,") && !unread.contains(": \""),
        "{answer}"
    );
}

#[test]
fn distinct_native_names_that_share_their_bytes_are_bounded() {
    // Suffixes of the same half-megabyte name, each one a different symbol.
    let mut names = vec![b'a'; 1 << 19];
    names[0] = 0;
    names.push(0);
    let mut rows = vec![0; 24];
    for at in 1..=300_u32 {
        rows.extend(at.to_le_bytes());
        rows.extend([0x12, 0, 0, 0]);
        rows.extend([0; 16]);
    }
    let parts = [(3, 0, &names[..], 0, 0), (11, 2, &rows[..], 1, 24)];
    let mut program = library(62, &parts);
    // Enough work is allowed to read all the names.
    program.resize(6 << 20, 0);
    let reason = "has more names than can be kept";
    is_reported("tool", &program, reason);

    // The CLI runs under the usual memory limit. A readable sibling must
    // leave a partial report that still names the program it could not read.
    let archive = zip(&[("tool", &program), ("later.sh", b"sha256sum file\n")]);
    let said = is_cheap("tools.zip", &archive);
    assert!(said.contains("read in part"), "{said}");
    assert!(
        said.contains(&format!("tools.zip!/tool: {reason}")),
        "{said}"
    );
}

/// Names that end late, or are not text, or don't end.
#[test]
fn many_symbols_with_one_long_name_end_somewhere() {
    let size = 8 << 20;
    let mut symbol = vec![1, 0, 0, 0, 0x12, 0, 0, 0];
    symbol.extend([0; 16]);
    let symbols = symbol.repeat(100_000);
    for (letter, end) in [(b'a', 0), (0xff, 0), (b'a', b'a')] {
        let mut names = vec![letter; size];
        (names[0], names[size - 1]) = (0, end);
        // What is wrong with it only shows at its end.
        names[size - 2] = letter.max(b'a');
        names[1..size - 2].fill(b'a');
        let parts = [(3, 0, &names[..], 0, 0), (11, 2, &symbols[..], 1, 24)];
        is_cheap("tool", &library(62, &parts));
    }
}

/// Sixteen processors with the same bytes, which have millions of symbols.
#[test]
fn processors_that_share_their_bytes_end_somewhere() {
    let count = 2_000_000_u32;
    let names = 4096 + 16 * count;
    let numbers = [
        0xfeed_facf,
        0x0100_0007,
        3,
        2,
        1,
        24,
        0,
        0,
        2,
        24,
        4096,
        count,
        names,
        1 << 20,
    ];
    let mut own: Vec<u8> = numbers
        .iter()
        .flat_map(|number: &u32| number.to_le_bytes())
        .collect();
    own.resize(4096, 0);
    for is_same in [true, false] {
        let mut own = own.clone();
        for index in 0..count {
            // Defined in the first part, and seen by others.
            let name = if is_same { 1 } else { 1 + index % (1 << 20) };
            own.extend(name.to_le_bytes());
            own.extend([0x0f, 1, 0, 0]);
            own.extend(u64::from(index).to_le_bytes());
        }
        let mut texts = b"\0".to_vec();
        texts.extend(b"_a_name\0".iter().cycle().take((1 << 20) - 2));
        texts.push(0);
        own.extend(texts);
        let mut fat = [0xcafe_babe_u32, 16].map(u32::to_be_bytes).concat();
        for index in 0..16 {
            let row = [0x0100_0007, 3 + index, 4096, own.len() as u32, 12];
            fat.extend(row.map(u32::to_be_bytes).concat());
        }
        fat.resize(4096, 0);
        fat.extend(&own);
        let start = Instant::now();
        let answer = is_cheap("tool", &fat);
        assert!(!answer.contains("\"covered\""), "{answer:.300}");
        assert!(start.elapsed() < limit::seconds(10));
    }
}

/// Reading its list three times would be too much.
#[test]
fn the_list_of_a_program_is_paid_for_once() {
    let mut bytes = built("c-linux-amd64.zst");
    let [_, rows] = linux(&bytes);
    let place = 0x10_0000_u64;
    let count = 2_000;
    let mut list = [1_u64, 0].repeat(count);
    list.extend([5, place + 16 * (count as u64 + 2), 0, 0]);
    let mut more: Vec<u8> = list.iter().flat_map(|value| value.to_le_bytes()).collect();
    more.extend([b'a'; 4_000]);
    more.push(0);
    for row in rows {
        let new = match word(&bytes, row) {
            // Notes become a part that is loaded.
            4 => [1 | 4 << 32, bytes.len() as u64],
            2 => [2, 0],
            _ => continue,
        };
        let size = more.len() as u64;
        let new = [new[0], new[1], place, place, size, size];
        for (index, value) in new.iter().enumerate() {
            bytes[row + 8 * index..][..8].copy_from_slice(&value.to_le_bytes());
        }
    }
    bytes.extend(more);
    let answer = scan("tool", &bytes, Limits::default());
    assert!(unread(&answer).contains("aaaa"), "{answer}");
    assert!(!unread(&answer).contains("too much work"), "{answer}");
}

#[test]
fn a_program_that_looks_like_notes_for_a_debugger_is_read() {
    looks_like_notes(b"");
    // A Rust path behind the program doesn't change which code is read.
    looks_like_notes(b"/library/core/src/\0");
}

fn looks_like_notes(trailer: &[u8]) {
    let mut whole = built("c-linux-names.zst");
    whole.extend(trailer);
    let mut bytes = made::renamed(whole, ".gnu.version_r", ".debug_info\0\0\0");
    without_sections(&mut bytes);
    let [_, segments] = linux(&bytes);
    let answer = scan("tool", &bytes, Limits::default());
    assert!(finds(&answer, "MD5"), "{answer}");
    assert_eq!(state(&answer), "partial", "{answer}");
    // It can start in a library, and have no code of its own.
    let without = |bytes: &mut [u8], is_kind: fn(usize, u8) -> bool| {
        for row in &segments {
            if is_kind(word(bytes, *row), bytes[row + 4]) {
                bytes[row + 32..row + 40].fill(0);
            }
        }
    };
    without(&mut bytes, |kind, flags| kind == 1 && flags & 1 != 0);
    let answer = scan("tool", &bytes, Limits::default());
    assert!(finds(&answer, "MD5"), "{answer}");
    assert_eq!(state(&answer), "partial", "{answer}");
    // The rows of what is loaded count by where they are in memory.
    let mut other = bytes.clone();
    without(&mut other, |kind, _| kind == 2 || kind == 3);
    let answer = scan("tool", &other, Limits::default());
    assert!(finds(&answer, "MD5"), "{answer}");
    // Who starts it is enough.
    let mut other = bytes.clone();
    without(&mut other, |kind, flags| {
        kind == 2 || kind == 1 && flags & 2 != 0
    });
    let answer = scan("tool", &other, Limits::default());
    assert_eq!(state(&answer), "partial", "{answer}");
    // What a debugger gets has none of these.
    without(&mut bytes, |kind, flags| {
        kind == 2 || kind == 3 || kind == 1 && flags & 2 != 0
    });
    let answer = scan("tool.debug", &bytes, Limits::default());
    if trailer.is_empty() {
        assert_eq!(state(&answer), "covered", "{answer}");
    } else {
        assert_eq!(state(&answer), "partial", "{answer}");
        assert!(
            unread(&answer).contains("unknown attachment behind the program"),
            "{answer}"
        );
        assert!(!finds(&answer, "MD5"), "{answer}");
    }
}

/// The program for Windows with this behind it, and the list of libraries that it
/// loads late there too. `make` gets the address of that.
fn loads_late(make: impl Fn(u32) -> Vec<u8>) -> Vec<u8> {
    let mut bytes = built("c-windows-amd64.exe.zst");
    let (list, _) = windows(&bytes);
    let start = word(&bytes, 60);
    let last = list + 40 * ((word(&bytes, start + 6) & 0xffff) - 1);
    let inside = bytes.len() - word(&bytes, last + 20);
    let address = (word(&bytes, last + 12) + inside) as u32;
    let more = make(address);
    let size = ((inside + more.len()) as u32).to_le_bytes();
    bytes[last + 8..last + 12].copy_from_slice(&size);
    bytes[last + 16..last + 20].copy_from_slice(&size);
    let directory = start + 24 + 112 + 13 * 8;
    bytes[directory..directory + 4].copy_from_slice(&address.to_le_bytes());
    bytes[directory + 4..directory + 8].copy_from_slice(&64_u32.to_le_bytes());
    bytes.extend(more);
    bytes
}

fn late_row(name: u32, functions: u32) -> Vec<u8> {
    let row = [1, name, 0, 0, functions, 0, 0, 0];
    row.iter()
        .flat_map(|value: &u32| value.to_le_bytes())
        .collect()
}

#[test]
fn what_a_program_for_windows_loads_late_is_read() {
    let expected = scan(
        "a.exe",
        &built("c-windows-amd64.exe.zst"),
        Limits::default(),
    );
    let count = |answer: &Value| answer["findings"]["cryptography"].as_array().unwrap().len();
    let loads = |function: u64| {
        loads_late(|at| {
            let mut out = late_row(at + 64, at + 80);
            out.extend([0; 32]);
            out.extend(b"ncrypt.dll\0\0\0\0\0\0");
            out.extend((function + u64::from(at) * u64::from(function < 1 << 63)).to_le_bytes());
            out.extend([0; 8]);
            out.extend(b"\0\0RSA_generate_key_ex\0");
            out
        })
    };
    let answer = scan("a.exe", &loads(96), Limits::default());
    assert!(finds(&answer, "RSA"), "{answer}");
    assert!(
        !unread(&answer).contains("takes from libraries"),
        "{answer}"
    );
    is_reported(
        "a.exe",
        &loads(1 << 63 | 5),
        "functions of ncrypt.dll by their numbers",
    );
    // A damaged list takes nothing from what the other one says.
    for damaged in [
        loads(1 << 30),
        loads_late(|_| late_row(u32::MAX, u32::MAX)),
        loads_late(|_| vec![0xff; 32]),
    ] {
        let answer = scan("a.exe", &damaged, Limits::default());
        assert!(unread(&answer).contains("takes from libraries"), "{answer}");
        assert_eq!(count(&answer), count(&expected), "{answer}");
    }
}

/// An Electron archive with this list and these files.
fn asar(list: &str, files: &[u8]) -> Vec<u8> {
    let length = u32::try_from(list.len()).unwrap();
    let sizes = [4, length + 8, length + 4, length].map(u32::to_le_bytes);
    [sizes.as_flattened(), list.as_bytes(), files].concat()
}

/// A program that Bun made of these files, each with a name and how its text is
/// kept.
fn bun(files: &[(&str, &[u8], u8)]) -> Vec<u8> {
    let (mut data, mut list) = (Vec::new(), Vec::new());
    for (name, bytes, letters) in files {
        for part in [name.as_bytes(), bytes] {
            list.extend([data.len(), part.len()].map(|size| u32::try_from(size).unwrap()));
            data.extend_from_slice(part);
        }
        list.extend([0; 8]);
        list.push(u32::from(*letters));
    }
    let at = u32::try_from(data.len()).unwrap();
    let length = u32::try_from(list.len() * 4).unwrap();
    data.extend(list.iter().flat_map(|number| number.to_le_bytes()));
    let size = (data.len() as u64).to_le_bytes();
    let mark = b"\n---- Bun! ----\n";
    let about = [at, length, 0, 0, 0, 0].map(u32::to_le_bytes);
    [
        b"\x7fELF",
        &mark[..],
        &data,
        &size,
        about.as_flattened(),
        mark,
    ]
    .concat()
}

/// A program that Deno made: its modules from elsewhere, the list of its files and
/// what they have in them.
fn deno(modules: &[u8], list: &str, data: &[u8]) -> Vec<u8> {
    let sized = |bytes: &[u8]| [&(bytes.len() as u64).to_le_bytes(), bytes].concat();
    let parts = [
        &sized(b"{}")[..],
        &sized(b""),
        modules,
        &sized(list.as_bytes()),
    ];
    let mark = b"d3n0l4nd";
    [b"\x7fELF", &mark[..], &parts.concat(), &sized(data), mark].concat()
}

fn node(flags: u32, more: &[u8], name: &str, code: &[u8], rest: &[u8]) -> Vec<u8> {
    let sized = |bytes: &[u8]| [&(bytes.len() as u64).to_le_bytes(), bytes].concat();
    let fuse = b"\x7fELF NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2:1\0";
    let start = [0x0143_da20, flags].map(u32::to_le_bytes);
    let parts = [
        &fuse[..],
        start.as_flattened(),
        more,
        &sized(name.as_bytes()),
    ];
    [&parts.concat(), &sized(code), rest].concat()
}

const NO_MODULES: [u8; 12] = [0; 12];

#[test]
fn scripts_packed_into_a_program_are_read() {
    let code = b"crypto.createHash('md5')";
    let wide: Vec<u8> = "/*\u{fc}\u{20ac}*/crypto.createHash('md5')"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    let short = [&b"/*\xfc*/"[..], code].concat();
    let asset = [&1_u64.to_le_bytes()[..], &4_u64.to_le_bytes(), b"b.js"].concat();
    let asset = [&asset[..], &24_u64.to_le_bytes(), code].concat();
    // One module whose source does nothing, and what runs in its place.
    let module = [1, 1, 7].map(u32::to_le_bytes);
    let mut module = module[..1].as_flattened().to_vec();
    for part in [
        &13_u32.to_le_bytes()[..],
        b"https://a.b/c",
        &7_u32.to_le_bytes(),
    ] {
        module.extend_from_slice(part);
    }
    for number in [0, 1, 7] {
        module.extend(u32::to_le_bytes(number));
    }
    module.extend(b"\x04\x01\0\0\0;\x01\x18\0\0\0");
    module.extend(code);
    for program in [
        asar(
            r#"{"files":{"a":{"files":{"b.js":{"size":24,"offset":"0"}}}}}"#,
            code,
        ),
        bun(&[("/$bunfs/root/a.js", code, 0)]),
        bun(&[("B:/~BUN/root/a.js", &short, 1), ("B:/~BUN/root/b", b"", 0)]),
        bun(&[("/$bunfs/root/a.js", &wide, 2)]),
        deno(
            &NO_MODULES,
            r#"[{"Dir":{"n":"a","e":[{"File":{"n":"b.js","o":[0,24]}}]}}]"#,
            code,
        ),
        deno(
            &NO_MODULES,
            r#"[{"File":{"n":"b.ts","o":[24,0],"m":[0,24]}}]"#,
            code,
        ),
        deno(&module, "[]", b""),
        node(0, b"", "/home/a/b.js", code, b""),
        node(1, b"\x01", "b", code, b""),
        node(8, b"\x01\x02", "b.mjs", b"a()", &asset),
        node(12, b"", "b.js", b"a()", &[&[0; 8], &asset[..]].concat()),
    ] {
        let answer = scan("app", &program, Limits::default());
        let found = answer["findings"]["cryptography"].as_array().unwrap();
        assert!(found.iter().any(|one| one["name"] == "MD5"), "{answer}");
        assert!(!unread(&answer).contains("taken out"), "{answer}");
    }
}

#[test]
fn many_libraries_with_one_long_name_end_somewhere() {
    let rows = 40_000;
    let bytes = loads_late(|at| {
        let mut out = late_row(at + 32 * (rows + 1), 0).repeat(rows as usize);
        out.extend([0; 32]);
        out.extend(vec![b'a'; 4 << 20]);
        out.push(0);
        out
    });
    let start = Instant::now();
    is_cheap("late.exe", &bytes);
    assert!(start.elapsed() < limit::seconds(10));
}

#[test]
fn settings_of_an_image_that_are_not_there_are_reported() {
    let layer = tar(&[("app/A.class", b'0', &md5())]);
    let bytes = image(&[("a/layer.tar", &layer)], &["a/layer.tar"]);
    is_reported("image.tar", &bytes, "none.json: is named as the settings");
}

#[test]
fn a_program_whose_scripts_are_not_taken_out_says_so() {
    let whole = |mut bytes: Vec<u8>, at: usize, byte: u8| {
        let at = bytes.len() - at;
        bytes[at] = byte;
        bytes
    };
    let one = || bun(&[("/$bunfs/root/a.js", b"a()", 0)]);
    let listed = |about: &str| asar(&format!(r#"{{"files":{{"a.js":{about}}}}}"#), b"a()");
    let file = |about: &str| deno(&NO_MODULES, &format!("[{about}]"), b"a()");
    for (program, reason) in [
        // The size of all, the place of the list, and the mark itself.
        (whole(one(), 48, 0xff), "made by Bun"),
        (whole(one(), 40, 0xff), "made by Bun"),
        (whole(one(), 1, b'x'), ""),
        (bun(&[("/elsewhere/a.js", b"a()", 0)]), "made by Bun"),
        (listed(r#"{"size":4,"offset":"0"}"#), "doesn't have"),
        (
            listed(r#"{"size":1,"offset":"18446744073709551615"}"#),
            "doesn't have",
        ),
        (
            listed(r#"{"size":18446744073709551615,"offset":"1"}"#),
            "doesn't have",
        ),
        (listed(r#"{"size":3,"offset":"-1"}"#), "doesn't say where"),
        (listed("[]"), "could not be read"),
        (
            listed(r#"{"size":3,"unpacked":true}"#),
            "beside its archive",
        ),
        (asar(r#"{"files":{}}"#, &[b'a'; 100]), "leaves out"),
        (deno(&NO_MODULES, "[]", &[b'a'; 100]), "leaves out"),
        (asar("{", b"a()"), "could not be read"),
        (file(r#"{"File":{"n":"a.js","o":[1,3]}}"#), "made by Deno"),
        (file(r#"{"File":{"n":"a.js"}}"#), "made by Deno"),
        (file(r#"{"Other":{"n":"a.js","o":[0,3]}}"#), "made by Deno"),
        (
            file(r#"{"Dir":{"n":"b","e":[]},"File":{"n":"a.js","o":[0,3]}}"#),
            "made by Deno",
        ),
        // Settings that don't start like JSON, or are longer than all there is.
        (whole(file(""), 44, b'?'), "made by Deno"),
        (whole(file(""), 47, 0xff), "made by Deno"),
        (deno(&[0xff; 12], "[]", b""), "made by Deno"),
        (whole(file(""), 1, b'x'), "made by Deno"),
        (
            b"\x7fELFd3n0l4nd\0\0\0\0ESZIP2.2".to_vec(),
            "old version of Deno",
        ),
        (node(2, b"", "a.js", b"\0\0", b""), "only its memory"),
        (node(64, b"", "a.js", b"a()", b""), "Node with a script"),
        (node(8, b"", "a.js", b"a()", &[9; 8]), "Node with a script"),
        (node(0, b"", "", b"a()", b""), "Node with a script"),
        // A second script, where the first one is easy to read.
        (
            node(0, b"", "a.js", b"a()", &node(0, b"", "", b"b()", b"")),
            "Node with a script",
        ),
    ] {
        let answer = scan("app", &program, Limits::default());
        assert!(unread(&answer).contains(reason), "{reason}: {answer}");
        assert_ne!(unread(&answer), "null", "{reason}");
    }
}

#[test]
fn lists_of_packed_files_that_ask_for_much_end_soon() {
    packed_lists(false);
}

#[test]
#[ignore = "full-size packed file lists"]
fn packed_lists_at_full_size() {
    packed_lists(true);
}

fn packed_lists(full: bool) {
    let count = |small, large| if full { large } else { small };
    let markers = count(1 << 14, 1 << 20);
    let size = count(64 << 10, 4 << 20);
    let name = format!("/$bunfs/root/{}.js", "a".repeat(4000));
    let mut shared = bun(&[(&name, b"", 0)]);
    // A list whose files all have the first one's name.
    let list = [0, u32::try_from(name.len()).unwrap(), 0, 0, 0].map(u32::to_le_bytes);
    let data = [
        name.as_bytes(),
        &list.as_flattened().repeat(count(10_000, 1_000_000)),
    ]
    .concat();
    shared.truncate(20);
    shared.extend(&data);
    shared.extend((data.len() as u64).to_le_bytes());
    for number in [name.len(), data.len() - name.len(), 0, 0, 0, 0] {
        shared.extend(u32::try_from(number).unwrap().to_le_bytes());
    }
    shared.extend(b"\n---- Bun! ----\n");
    drop(data);
    let code = if full {
        "a();".repeat(markers)
    } else {
        format!("a();{}", " ".repeat(size - 4))
    };
    let same_code = format!(r#"{{"File":{{"n":"a.js","o":[0,{}]}}}}"#, code.len());
    // Bytes that need to be turned into text first, again and again.
    let wide = |letters: u8| {
        let name = "/$bunfs/a.js";
        let text = [&b"\xfc"[..], code.as_bytes()].concat();
        let mut program = bun(&[(name, &text, letters)]);
        let list = program.len() - 48 - 52;
        let one = program[list..list + 52].to_vec();
        let end = program.split_off(list + 52);
        program.extend(one.repeat(count(999, 99_999)));
        let length = program.len() - list;
        let size = (name.len() + text.len() + length) as u64;
        program.extend(size.to_le_bytes());
        program.extend_from_slice(&end[8..12]);
        program.extend(u32::try_from(length).unwrap().to_le_bytes());
        program.extend_from_slice(&end[16..]);
        program
    };
    for letters in [0, 1, 2] {
        let answer = is_cheap("app", &wide(letters));
        assert!(answer.contains("same bytes"), "{answer}");
    }
    let answer = scan("app", &shared, Limits::default());
    assert!(unread(&answer).contains("same bytes"), "{answer}");
    // Build one program at a time. The full-size lists used to stay in
    // memory together until the first run, along with their input strings.
    let check = |program: Vec<u8>| {
        is_cheap("app", &program);
    };
    check(shared);
    // Values that are small as text and large once they are read.
    let mut small = r#"{"":0},"#.repeat(count(250_000, 2_000_000));
    small.pop();
    check(asar(&format!(r#"{{"files":{{}},"x":[{small}]}}"#), b""));
    check(deno(&NO_MODULES, &format!("[{small}]"), b""));
    drop(small);
    check(deno(
        &NO_MODULES,
        &format!(
            "[{}]",
            vec![same_code.as_str(); count(10_000, 100_000)].join(",")
        ),
        code.as_bytes(),
    ));
    let long = "a".repeat(count(64 << 10, 8 << 20));
    check(bun(&[(&format!("/$bunfs/{long}"), b"", 0)]));
    let empty = [&1_u64.to_le_bytes()[..], b"a", &0_u64.to_le_bytes()].concat();
    let copies = count(375_000, 3_000_000);
    let mut many = Vec::with_capacity(8 + empty.len() * copies);
    many.extend((copies as u64).to_le_bytes());
    for _ in 0..copies {
        many.extend_from_slice(&empty);
    }
    check(node(8, b"", "a.js", b"a()", &many));
    drop(many);
    // Write directly into the list instead of allocating a string per entry.
    let entries = |count: usize, about: &str| {
        use std::fmt::Write;
        let mut text = String::new();
        for at in 0..count {
            write!(text, r#""{at}.txt":{about},"#).unwrap();
        }
        text.pop();
        text
    };
    let same = entries(
        count(10_000, 100_000),
        &format!(r#"{{"size":{size},"offset":"0"}}"#),
    );
    check(asar(
        &format!(r#"{{"files":{{{same}}}}}"#),
        &vec![b' '; size],
    ));
    check(asar(
        &format!(
            r#"{{"files":{{"{long}":{{"files":{{{}}}}}}}}}"#,
            entries(count(20_000, 200_000), "{}")
        ),
        b"",
    ));
    check(asar(
        &format!("{}{}", "{\"files\":{\"a\":".repeat(markers), "{"),
        b"",
    ));
    check(asar(
        &format!(
            r#"{{"files":{{{}}}}}"#,
            entries(count(200_000, 1_500_000), "{}")
        ),
        b"",
    ));
    let file = r#"{"File":{"n":"a.js","o":[0,0]}}"#;
    let files = vec![file; count(20_000, 200_000)].join(",");
    check(deno(
        &NO_MODULES,
        &format!(r#"[{{"Dir":{{"n":"{long}","e":[{files}]}}}}]"#),
        b"",
    ));
    check([&b"\x7fELF"[..], &b"\n---- Bun! ----\n".repeat(markers)].concat());
    check(
        [
            &b"\x7fELF"[..],
            &b"d3n0l4nd\x02\0\0\0\0\0\0\0{}".repeat(markers),
        ]
        .concat(),
    );
    let names = node(0, b"", "a", b"a()", b"");
    check([&names[..], &names[55..].repeat(markers)].concat());
}

/// A part of a module or a component: what it is, its length and what is in it.
fn wasm_section(kind: u8, content: &[u8]) -> Vec<u8> {
    let (mut section, mut length) = (vec![kind], content.len());
    while length > 0x7f {
        section.push((length & 0x7f) as u8 | 0x80);
        length >>= 7;
    }
    section.push(length as u8);
    section.extend(content);
    section
}

fn base64(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = String::new();
    for three in bytes.chunks(3) {
        let mut value = [0; 4];
        value[1..=three.len()].copy_from_slice(three);
        let value = u32::from_be_bytes(value);
        for digit in 0..4 {
            let at = (value >> (18 - 6 * digit) & 63) as usize;
            text.push(if digit > three.len() {
                '='
            } else {
                DIGITS[at].into()
            });
        }
    }
    text
}

const WASM_MODULE: &[u8] = b"\0asm\x01\0\0\0";
const WASM_COMPONENT: &[u8] = b"\0asm\x0d\0\x01\0";

fn wasm_names(answer: &Value) -> Vec<&str> {
    let found = answer["findings"]["cryptography"].as_array().unwrap();
    let names = found.iter().map(|found| found["name"].as_str().unwrap());
    names.collect()
}

#[test]
fn damaged_webassembly_is_survived() {
    for name in [
        "wasm-named.wasm",
        "wasm-component.wasm",
        "planted-wasm-1.0.0.tgz",
    ] {
        survives(name, 300);
    }
}

#[test]
fn webassembly_that_ends_too_early_is_reported() {
    let whole = built("wasm-named.wasm");
    for end in [4, 7, 9, whole.len() / 2, whole.len() - 1] {
        let answer = scan("a.wasm", &whole[..end], Limits::default());
        assert_ne!(state(&answer), "covered", "{end}");
        let missed = unread(&answer);
        assert!(
            missed.contains("could not be read to its end"),
            "{end}: {missed}"
        );
    }
    // What was in it before that is still told.
    let answer = scan("a.wasm", &whole[..whole.len() - 1], Limits::default());
    assert!(wasm_names(&answer).contains(&"SHA-256"));
}

#[test]
fn webassembly_is_read_however_a_script_packs_it() {
    let module = built("wasm-named.wasm");
    let expected = ["AES-GCM-256", "MD5", "SHA-256"].map(str::to_owned);
    let list = |form: fn(&u8) -> String| module.iter().map(form).collect::<Vec<_>>();
    let mut zlib = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
    std::io::Write::write_all(&mut zlib, &module).unwrap();
    let zlib = base64(&zlib.finish().unwrap());
    let mut gzip = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
    std::io::Write::write_all(&mut gzip, &module).unwrap();
    let gzip = base64(&gzip.finish().unwrap());
    let packed = base64(&module);
    for code in [
        format!("a = '{packed}'"),
        format!("a = 'data:application/wasm;base64,{packed}'"),
        format!("a = 'data:application/octet-stream;base64,{packed}'"),
        format!("a = '{}'", list(|byte| format!("{byte:02x}")).concat()),
        format!("a = '{}'", list(|byte| format!("\\x{byte:02x}")).concat()),
        format!("a = new Uint8Array([{}])", list(u8::to_string).join(", ")),
        format!("a = [{}]", list(|byte| format!("0x{byte:x}")).join(",")),
        format!("a = '{zlib}'"),
        format!("a = '{gzip}'"),
    ] {
        let start = &code[..code.len().min(60)];
        let (found, missed) = script("a.js", &code);
        assert_eq!(found, expected, "{start}: {missed}");
        assert!(missed.contains("code of its own"), "{start}: {missed}");
    }
    // The bytes themselves, with every letter that needs it written as another.
    let raw: String = module
        .iter()
        .map(|byte| match byte {
            b'\n' => "\\n".to_owned(),
            b'\r' => "\\r".to_owned(),
            8 => "\\b".to_owned(),
            b'\'' | b'\\' => format!("\\{}", char::from(*byte)),
            byte => char::from(*byte).to_string(),
        })
        .collect();
    assert_eq!(script("a.js", &format!("a = '{raw}'")).0, expected);
}

#[test]
fn code_that_only_asks_for_webassembly_is_not_reported() {
    for code in [
        // Whether something is supported.
        "WebAssembly.validate(new Uint8Array([0, 97, 115, 109, 1, 0, 0, 0]))",
        "a.unshift(0, 97, 115, 109, 1, 0, 0, 0, 1)",
        "typeof WebAssembly === 'object'",
        // What is in a file is read there.
        "WebAssembly.instantiateStreaming(a('./b.wasm'))",
    ] {
        assert_eq!(script("a.js", code), (vec![], "null".to_owned()), "{code}");
    }
}

#[test]
fn a_component_in_too_many_others_is_reported() {
    let within = |count: usize| {
        let mut bytes = built("wasm-named.wasm");
        for depth in 0..count {
            let kind = if depth == 0 { 1 } else { 4 };
            bytes = [WASM_COMPONENT, &wasm_section(kind, &bytes)].concat();
        }
        scan("a.wasm", &bytes, Limits::default())
    };
    let answer = within(10);
    assert_eq!(wasm_names(&answer), ["AES-GCM-256", "MD5", "SHA-256"]);
    assert!(!unread(&answer).contains("to its end"));
    assert!(unread(&within(100_000 / 20)).contains("to its end"));
}

#[test]
fn webassembly_that_leaves_cryptography_to_its_host_is_reported() {
    let import = b"\x01\x1fwasi_ephemeral_crypto_symmetric\x01a\0\0";
    let bytes = [WASM_MODULE, &wasm_section(2, import)].concat();
    let missed = unread(&scan("a.wasm", &bytes, Limits::default()));
    assert!(missed.contains("asks what runs it"), "{missed}");
}

#[test]
fn webassembly_made_from_rust_names_its_crates() {
    let data = b"\x01\x01\x60/a/argon2-0.5.3/src/block.rs /a/aes-gcm-0.10.3/src/lib.rs \
        /a/snow-0.9.6/src/lib.rs /a/bcrypt-rust-1.0.2/src/lib.rs";
    let bytes = [WASM_MODULE, &wasm_section(11, data)].concat();
    let answer = scan("a.wasm", &bytes, Limits::default());
    let expected = ["AES-GCM", "Argon2", "bcrypt"];
    assert_eq!(wasm_names(&answer), expected);
    let missed = unread(&answer);
    assert!(
        missed.contains("cryptography of their own: snow"),
        "{missed}"
    );
    // In a script each of them is at its line.
    let code = format!("a\nb = '{}'", base64(&bytes));
    let answer = scan("a.js", code.as_bytes(), Limits::default());
    assert_eq!(wasm_names(&answer), expected);
    let found = answer["findings"]["cryptography"].as_array().unwrap();
    for one in found {
        assert_eq!(one["occurrences"][0]["line"], 2, "{one}");
    }
}

#[test]
fn webassembly_with_a_great_many_names_or_modules_is_read_in_time() {
    let count = 1_000_000_u32;
    let mut names = b"\x04name\x01".to_vec();
    let mut all = vec![0xc0, 0x84, 0x3d];
    for index in 0..count {
        let name = format!("sha256_init_{index:x}");
        all.extend([0, name.len() as u8]);
        all.extend(name.as_bytes());
    }
    // The length of the names, without the byte before it.
    names.extend(&wasm_section(1, &all)[1..]);
    let named = [WASM_MODULE, &wasm_section(0, &names)].concat();
    let numbers = [WASM_MODULE, &wasm_section(10, &vec![0x42; 20 << 20])].concat();
    let packed = format!("a = [{}]", "'AGFzbQEAAAA',".repeat(500_000));
    let module = [WASM_MODULE, &vec![0; 50 << 20]].concat();
    let mut zlib = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
    std::io::Write::write_all(&mut zlib, &module).unwrap();
    let bomb = format!("'{}',", base64(&zlib.finish().unwrap()));
    let bombs = format!("a = [{}]", bomb.repeat(100));
    for (name, bytes) in [
        ("names.wasm", &named[..]),
        ("numbers.wasm", &numbers),
        ("packed.js", packed.as_bytes()),
        ("bombs.js", bombs.as_bytes()),
    ] {
        let start = Instant::now();
        let answer = scan(name, bytes, Limits::default());
        assert!(start.elapsed() < limit::seconds(20), "{name}");
        assert_ne!(state(&answer), "covered", "{name}");
    }
}

/// The program of an app for iPhones, as a person signed it.
fn signed_app(name: &str) -> Vec<u8> {
    let mut app = zip::ZipArchive::new(Cursor::new(built(name))).unwrap();
    let mut out = Vec::new();
    let mut program = app.by_name("Payload/Vault.app/Vault").unwrap();
    program.read_to_end(&mut out).unwrap();
    out
}

#[test]
fn a_damaged_app_for_iphones_is_never_said_to_be_read_completely() {
    let program = signed_app("Vault.ipa");
    let answer = scan("Vault", &program, Limits::default());
    assert!(finds(&answer, "CN=signer.example"), "{answer}");
    let start = [0xfa, 0xde, 0x0c, 0xc0];
    let at = program.windows(4).position(|four| four == start).unwrap();
    // Where it is, by the command that has the number 29.
    let command = [29_u32, 16].map(u32::to_le_bytes).concat();
    let command = program.windows(8).position(|eight| eight == command);
    let command = command.unwrap() + 8;
    // What it is, how many parts it has, and where the first one is.
    for (place, bytes) in [
        (at, [0; 4]),
        (at + 8, [0xff; 4]),
        (at + 8, [0; 4]),
        (at + 16, [0xff; 4]),
        (command, [0xff; 4]),
    ] {
        let mut broken = program.clone();
        broken[place..place + 4].copy_from_slice(&bytes);
        let answer = scan("Vault", &broken, Limits::default());
        assert!(
            unread(&answer).contains("has a signature that could not be read"),
            "{place}: {answer}"
        );
        assert!(finds(&answer, "Vault.Keys.seal"), "{place}: {answer}");
    }
    let mut numbers = Numbers(7);
    for name in ["Vault.ipa", "VaultFromStore.ipa"] {
        let program = signed_app(name);
        for _ in 0..300 {
            let mut broken = program.clone();
            // Mostly in what says where everything is.
            let end = [2048, broken.len()][numbers.below(4) / 3];
            for _ in 0..4 {
                let at = numbers.below(end);
                broken[at] = numbers.below(256) as u8;
            }
            broken.truncate(broken.len() - [0, numbers.below(end)][numbers.below(2)]);
            let answer = scan("Vault", &broken, Limits::default());
            assert_ne!(state(&answer), "covered", "{answer}");
        }
    }
}

#[test]
fn a_use_of_cryptokit_that_is_not_known_is_said_not_to_be_read() {
    let long = format!("$s9CryptoKit3NewO1000{}yyF", "a".repeat(1000));
    for name in ["$s9CryptoKit3NewO4sealyyF", "$s9CryptoKit00AbcyyF", &long] {
        let answer = scan("app", &with_names(&[name], &[], b""), Limits::default());
        assert!(
            unread(&answer).contains("uses Apple's CryptoKit in a way that is not read yet"),
            "{name:.40}: {answer}"
        );
    }
}

/// What a hash or an HMAC gave back says which it was.
#[test]
fn a_digest_of_cryptokit_names_its_algorithm() {
    for (name, algorithm) in [
        ("$s9CryptoKit12SHA256DigestV11descriptionSSvg", "SHA-256"),
        ("$s9CryptoKit12SHA384DigestV11descriptionSSvg", "SHA-384"),
        ("$s9CryptoKit12SHA512DigestV11descriptionSSvg", "SHA-512"),
        ("$s9CryptoKit14SHA3_256DigestV11descriptionSSvg", "SHA3-256"),
        ("$s9CryptoKit8InsecureO9MD5DigestV11descriptionSSvg", "MD5"),
        (
            "$s9CryptoKit8InsecureO10SHA1DigestV11descriptionSSvg",
            "SHA-1",
        ),
        (
            "$s9CryptoKit24HashedAuthenticationCodeV11descriptionSSvg",
            "HMAC",
        ),
    ] {
        let answer = scan("app", &with_names(&[name], &[], b""), Limits::default());
        assert_eq!(used(&answer), [algorithm], "{name}: {answer}");
    }
}

/// The name of who calls comes from the program, in one of Rust as well.
#[test]
fn a_caller_cant_change_how_a_text_is_shown() {
    let program = built("c-linux-names.zst");
    let number = |at: usize, size: usize| {
        let bytes = program[at..at + size].iter().rev();
        bytes.fold(0, |all, byte| all << 8 | usize::from(*byte))
    };
    let (headers, count) = (number(40, 8), number(60, 2));
    let mut headers = (0..count).map(|index| headers + 64 * index);
    let symbols = headers.find(|at| number(at + 4, 4) == 2).unwrap();
    let texts = number(40, 8) + 64 * number(symbols + 40, 4);
    let start = number(texts + 24, 8);
    let rows = number(symbols + 24, 8);
    let mut rows = (rows..rows + number(symbols + 32, 8)).step_by(24);
    let main = rows
        .find(|row| program[start + number(*row, 4)..].starts_with(b"main\0"))
        .unwrap();
    for name in [
        "$s5Vault12\u{202e}Keys\x1b[2JV4sealyyF",
        "_ZN5Vault12\u{202e}Keys\x1b[2J4seal17h0123456789abcdefE",
        "seal\u{202e}\x1b[2J",
    ] {
        for rest in ["", "/library/core/src/panicking.rs /library/std/src/rt.rs"] {
            // Its texts go on to the end of the file, where the name is.
            let mut program = program.clone();
            let at = (program.len() - start) as u32;
            program[main..main + 4].copy_from_slice(&at.to_le_bytes());
            program.extend(name.as_bytes());
            program.push(0);
            let size = (program.len() - start) as u64;
            program[texts + 32..texts + 40].copy_from_slice(&size.to_le_bytes());
            program.extend(rest.as_bytes());
            let answer = scan("app", &program, Limits::default());
            let found = answer["findings"]["cryptography"].as_array().unwrap();
            let places = found
                .iter()
                .flat_map(|one| one["occurrences"].as_array().unwrap());
            let callers: Vec<_> = places
                .filter_map(|place| place["caller"].as_str())
                .collect();
            let said = callers.concat();
            assert!(said.contains("\\u{202e}"), "{name:?}: {callers:?}");
            assert!(!said.contains(['\u{202e}', '\x1b']), "{callers:?}");
        }
    }
}

/// All of Apple's libraries are in one place, but on Linux that place is for all.
#[test]
fn a_library_by_its_place_on_linux_is_said_to_be_missing() {
    let mut program = built("c-linux-amd64.zst");
    let (old, new) = (b"libcrypto.so.3", b"/usr/lib/ab.so");
    let places = program.windows(old.len());
    let at = places.enumerate().find(|(_, text)| text == old).unwrap().0;
    program[at..at + new.len()].copy_from_slice(new);
    let answer = scan("tool", &program, Limits::default());
    assert!(unread(&answer).contains("ab.so"), "{answer}");
}

#[test]
fn a_program_in_go_that_an_app_store_encrypted_is_said_to_be_so() {
    let mut program = built("go-darwin-arm64.zst");
    let said = |program: &[u8]| {
        let answer = scan("app", program, Limits::default());
        unread(&answer).contains("is encrypted by an app store")
    };
    assert!(!said(&program));
    let [count, size] =
        [16, 20].map(|at| u32::from_le_bytes(program[at..at + 4].try_into().unwrap()));
    program[16..20].copy_from_slice(&(count + 1).to_le_bytes());
    program[20..24].copy_from_slice(&(size + 24).to_le_bytes());
    let end = 32 + size as usize;
    assert_eq!(program[end..end + 24], [0; 24]);
    let command = [0x2c_u32, 24, 0x4000, 0x4000, 1, 0].map(u32::to_le_bytes);
    program[end..end + 24].copy_from_slice(&command.concat());
    assert!(said(&program));
}

/// A list of settings in its binary form, with these values, each of which is
/// where the number says.
fn settings(values: &[u8], places: &[u32]) -> Vec<u8> {
    let mut out = [b"bplist00", values].concat();
    let table = out.len() as u64;
    out.extend(places.iter().flat_map(|place| place.to_be_bytes()));
    out.extend([0, 0, 0, 0, 0, 0, 4, 4]);
    for number in [places.len() as u64, 0, table] {
        out.extend(number.to_be_bytes());
    }
    out
}

#[test]
fn settings_of_an_app_are_read_or_said_not_to_be() {
    let text = |text: &str| [&[0x5f, 0x10, text.len() as u8], text.as_bytes()].concat();
    let secure = settings(&text("NSAppTransportSecurity"), &[8]);
    let answer = scan("Info.plist", &secure, Limits::default());
    assert!(
        unread(&answer).contains("how connections are secured"),
        "{answer}"
    );
    let plain = settings(&text("CFBundleIdentifier"), &[8]);
    let answer = scan("Info.plist", &plain, Limits::default());
    assert_eq!(state(&answer), "covered", "{answer}");
    for broken in [
        settings(&text("CFBundleIdentifier"), &[u32::MAX]),
        settings(
            &[0x5f, 0x13, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff],
            &[8],
        ),
        plain[..plain.len() - 1].to_vec(),
    ] {
        let answer = scan("Info.plist", &broken, Limits::default());
        assert_eq!(state(&answer), "not-covered", "{answer}");
    }
    // As text, where a name can be written in more than one way.
    let list = |head: &str, key: &str| {
        format!("{head}<plist version=\"1.0\"><dict><key>{key}</key><true/></dict></plist>")
    };
    let head = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n";
    for secure in [
        list(head, "NSAppTransportSecurity"),
        list(head, "NSAppTransport&#83;ecurity"),
        list(head, "NSAppTransport&#x53;ecurity"),
        list(head, "NSAppTransport<!-- -->Security"),
        list(head, "<![CDATA[NSAppTransport]]><![CDATA[Security]]>"),
        list(
            "<!DOCTYPE plist [<!ENTITY s \"S\">]>",
            "NSAppTransport&s;ecurity",
        ),
        list(
            "<?xml version=\"1.0\" encoding=\"UTF-7\"?>",
            "NSAppTransport+AFM-ecurity",
        ),
        "{ NSAppTransportSecurity = { NSAllowsArbitraryLoads = YES; }; }".into(),
        r#"{ "NSAppTransport\U0053ecurity" = { NSAllowsArbitraryLoads = YES; }; }"#.into(),
        // What it says of XML is in a comment.
        "// <plist>\n{ \"NSAppTransport\\123ecurity\" = { A = YES; }; }".into(),
        "/* <plist version=\"1.0\"> */ { \"NSAppTransport\\U0053ecurity\" = { }; }".into(),
        list(
            "<?xml version = \"1.0\" encoding = \"UTF-7\"?>",
            "NSAppTransport+AFM-ecurity",
        ),
    ] {
        for name in ["Info.plist", "Info.PLIST"] {
            let answer = scan(name, secure.as_bytes(), Limits::default());
            assert_ne!(state(&answer), "covered", "{secure}: {answer}");
        }
    }
    for plain in [
        list(head, "CFBundleIdentifier"),
        list(head, "Terms &amp; conditions"),
        "{ CFBundleIdentifier = \"com.example.app\"; }".into(),
        list("\u{feff}<?xml version='1.0' encoding = 'utf-8'?>\n", "A"),
    ] {
        let answer = scan("Info.plist", plain.as_bytes(), Limits::default());
        assert_eq!(state(&answer), "covered", "{plain}: {answer}");
    }
    // The same long text, over and over.
    let long = [&[0x5f, 0x12, 0, 0x10, 0, 0][..], &[b'a'; 1 << 20]].concat();
    let said = is_cheap("Info.plist", &settings(&long, &[8; 1 << 18]));
    assert!(said.contains("not read"), "{said}");
}

/// One file with a part for each of several processors.
fn universal(parts: &[(u32, u32, u32)], bytes: &[u8]) -> Vec<u8> {
    let mut out = vec![0xca, 0xfe, 0xba, 0xbe];
    out.extend((parts.len() as u32).to_be_bytes());
    for (kind, start, size) in parts {
        for number in [*kind, 0, *start, *size, 0] {
            out.extend(number.to_be_bytes());
        }
    }
    out.resize(4096, 0);
    out.extend(bytes);
    out
}

#[test]
fn a_library_beside_a_program_for_another_processor_hides_neither() {
    let library = built("libown.a");
    let mut both = library.clone();
    both.resize(library.len().next_multiple_of(16), 0);
    let start = both.len() as u32;
    let program = built("c-darwin-arm64.zst");
    both.extend(&program);
    let parts = [
        (0x0100_0007, 4096, library.len() as u32),
        (0x0100_000c, 4096 + start, program.len() as u32),
    ];
    let answer = scan("tool", &universal(&parts, &both), Limits::default());
    for whole in [("libown.a", &library), ("tool", &program)] {
        let alone = scan(whole.0, whole.1, Limits::default());
        let found = alone["findings"]["cryptography"].as_array().unwrap();
        assert!(!found.is_empty());
        for one in found {
            let name = one["name"].to_string();
            assert!(finds(&answer, &name), "{name}: {answer}");
        }
    }
}

#[test]
fn a_library_for_many_processors_is_opened_for_each() {
    let library = members(&[("code.o", b"\x7fELF and no more")]);
    let size = library.len() as u32;
    let both = universal(
        &[(0x0100_0007, 4096, size), (0x0100_000c, 4096, size)],
        &library,
    );
    let answer = scan("libboth.a", &both, Limits::default());
    assert!(
        unread(&answer).contains("2 times, such as in libboth.a!/x86_64!/code.o"),
        "{answer}"
    );
    // One that ends too early.
    let answer = scan("libboth.a", &both[..both.len() - 1], Limits::default());
    assert_ne!(state(&answer), "covered", "{answer}");
    // The same large one for each of them, and in each of these the next.
    let mut all = members(&[("zeros", &[0; 1 << 20])]);
    for _ in 0..6 {
        let part = (0x0100_000c, 4096, all.len() as u32);
        all = members(&[("next.a", &universal(&[part; 16], &all))]);
    }
    is_cheap("libmany.a", &all);
}

/// Every number and text of a file is looked at, since code of an algorithm is known
/// by them.
#[test]
fn source_that_is_all_numbers_is_cheap() {
    let numbers = "0x67452301,".repeat(1_200_000);
    let texts = "\"0123456789abcdef0123456789abcdef\",".repeat(300_000);
    let long = format!("\"{}\"", "0123456789abcdef".repeat(800_000));
    for all in [&numbers, &texts, &long] {
        let source = format!("class A {{ Object[] a = {{{all}}}; }}");
        is_cheap_source("A.java", source.as_bytes());
        is_cheap_source("A.cs", source.as_bytes());
    }
    // Those of the last class are looked at for each one before it.
    let sha = "0x67452301, 0xefcdab89, 0x98badcfe, 0x10325476, 0xc3d2e1f0,";
    let source = format!(
        "{} class B {{ uint[] a = {{ {} }}; }}",
        "class A { int a; }".repeat(100_000),
        sha.repeat(20_000)
    );
    is_cheap_source("A.cs", source.as_bytes());
    for all in [
        "9**9,".repeat(700_000),
        "9".repeat(3_900_000),
        format!("0x{}", "f".repeat(3_900_000)),
        format!("{},", "9".repeat(70)).repeat(50_000),
    ] {
        let said = is_cheap("a.py", format!("a = [{all}]").as_bytes());
        assert!(said.contains("read completely"), "{said}");
    }
}

#[test]
fn dotnet_generic_arguments_are_types_not_marker_bytes() {
    let caller = Assembly {
        uses: ("System.Security.Cryptography", "MD5CryptoServiceProvider"),
        code: &[0x28, 1, 0, 0, 0x2b, 0x2a],
        ..Assembly::default()
    };
    let check = |types: &[u8]| {
        scan(
            "caller.dll",
            &caller.with_method_types(types),
            Limits::default(),
        )
    };
    let real = check(&[1, 0x12, 5]);
    assert!(finds(&real, "MD5"), "{real}");
    // Count 17 followed by an unsigned byte, and a generic parameter whose
    // ordinal is 18 followed by an unsigned byte. Neither is a TypeRef.
    for types in [[&[0x11][..], &[5; 17]].concat(), vec![2, 0x13, 0x12, 5]] {
        let clean = check(&types);
        assert!(!finds(&clean, "MD5"), "{clean}");
    }
    for types in [
        &[2, 0x12, 5][..],
        &[2, 0xff, 0x12, 5],
        &[2, 0x1d, 0xff, 0x12, 5],
    ] {
        let damaged = check(types);
        assert_eq!(state(&damaged), "partial", "{damaged}");
        assert!(!finds(&damaged, "MD5"), "{damaged}");
    }
}

#[test]
fn dotnet_reflected_types_require_a_lookup() {
    let literal = "System.Security.Cryptography.MD5CryptoServiceProvider";
    for (flags, signature, found) in [
        (&[][..], &[0, 1, 0x1c, 0x0e][..], true),
        (&[0x17], &[0, 2, 0x1c, 0x0e, 2], true),
        (&[0x17, 0x16], &[0, 3, 0x1c, 0x0e, 2, 2], true),
        // A stale literal or a mismatched signature does not identify a type.
        (&[0x26, 0x14], &[0, 1, 0x1c, 0x0e], false),
        (&[0x17], &[0, 1, 0x1c, 0x0e], false),
        (&[0x17], &[0, 2, 0x1c, 0x0e, 8], false),
    ] {
        let code = [
            &[0x72, 1, 0, 0, 0x70][..],
            flags,
            &[0x28, 1, 0, 0, 0x0a, 0x2a],
        ]
        .concat();
        let image = Assembly {
            uses: ("System", "Type"),
            member: "GetType",
            signature,
            literal: Some(literal),
            code: &code,
            ..Assembly::default()
        };
        let answer = scan("reflection.dll", &image.build(), Limits::default());
        assert_eq!(finds(&answer, "MD5"), found, "{answer}");
    }
    // A branch can also leave a different string before the boolean flag.
    let branch = Assembly {
        uses: ("System", "Type"),
        member: "GetType",
        signature: &[0, 2, 0x1c, 0x0e, 2],
        literal: Some(literal),
        code: &[
            0x16, 0x2c, 3, 0x14, 0x2b, 5, 0x72, 1, 0, 0, 0x70, 0x17, 0x28, 1, 0, 0, 0x0a, 0x2a,
        ],
        ..Assembly::default()
    };
    let answer = scan("branch.dll", &branch.build(), Limits::default());
    assert!(!finds(&answer, "MD5"), "{answer}");

    for (expression, found) in [
        (format!(r#"Type.GetType("{literal}")"#), true),
        (format!(r#"Type.GetType("{literal}", true, false)"#), true),
        (
            format!(r#"System.Type.GetType("{literal}, System.Core")"#),
            true,
        ),
        (format!(r#""{literal}""#), false),
        (format!("typeof({literal})"), true),
    ] {
        let source = format!("using System; class C {{ object F() => {expression}; }}");
        let answer = csharp_source(&source);
        assert_eq!(finds(&answer, "MD5"), found, "{answer}");
    }
}

#[test]
fn dotnet_type_tokens_refer_to_the_framework_type() {
    let image = Assembly {
        uses: ("System.Security.Cryptography", "MD5CryptoServiceProvider"),
        code: &[0xd0, 1, 0, 0, 1, 0x26, 0x2a],
        ..Assembly::default()
    };
    let answer = scan("caller.dll", &image.build(), Limits::default());
    assert!(finds(&answer, "MD5"), "{answer}");
}

#[test]
fn csharp_library_calls_resolve_their_owners() {
    let mut detector = Cryptography::of_source([]);
    let name = "dotnet-library-calls.zip";
    let answer = walk::bytes(&built(name), name, &mut [&mut detector], Limits::default());
    let found = answer["findings"]["cryptography"].as_array().unwrap();
    assert_eq!(found.len(), 1, "{answer}");
    assert_eq!(found[0]["name"], "bcrypt", "{answer}");
    let places = found[0]["occurrences"].as_array().unwrap();
    let lines: BTreeSet<_> = places.iter().map(|p| p["line"].as_u64().unwrap()).collect();
    assert_eq!(lines, BTreeSet::from([8, 9, 10]), "{answer}");
    let parts = unread(&answer);
    assert!(parts.contains("Example.Unlisted.Jwt"), "{answer}");
    assert!(
        parts.contains("Example.Vendor.Cryptography.Tool"),
        "{answer}"
    );
    assert!(parts.contains("Sodium.Utilities"), "{answer}");
}

#[test]
fn assembly_library_calls_use_the_same_meanings() {
    let one = Assembly {
        uses: ("BCrypt.Net", "BCrypt"),
        member: "HashPassword",
        ..Assembly::default()
    };
    let answer = scan("calls.dll", &one.build(), Limits::default());
    assert!(finds(&answer, "bcrypt"), "{answer}");
    let unknown = Assembly {
        uses: ("Sodium", "Utilities"),
        member: "BinaryToHex",
        ..Assembly::default()
    };
    let answer = scan("calls.dll", &unknown.build(), Limits::default());
    assert!(unread(&answer).contains("Sodium.Utilities"), "{answer}");

    let digest = Assembly {
        uses: ("Org.BouncyCastle.Crypto.Digests", "Sha256Digest"),
        member: ".ctor",
        ..Assembly::default()
    };
    let answer = scan("calls.dll", &digest.build(), Limits::default());
    let found = answer["findings"]["cryptography"].as_array().unwrap();
    assert_eq!(found.len(), 1, "{answer}");
    assert_eq!(found[0]["name"], "SHA-256", "{answer}");
    assert_eq!(
        found[0]["occurrences"].as_array().unwrap().len(),
        1,
        "{answer}"
    );
}

#[test]
fn csharp_known_imports_keep_their_coverage_reason() {
    for (source, library) in [
        ("using NSec.Cryptography; using Newtonsoft.Json; class A { object F(AeadAlgorithm a, Key k) => a.Encrypt(k, null, null, null); }", "NSec.Cryptography"),
        ("using Sodium; using Microsoft.Extensions.Logging; class A { string F(byte[] b) => Utilities.BinaryToHex(b); }", "Sodium"),
        ("using HashLib; using Newtonsoft.Json; class A { object F() => HashFactory.Crypto.CreateSHA256(); }", "HashLib"),
        ("using Isopoh.Cryptography.Argon2; using Newtonsoft.Json; class A { object F() => new Argon2Config(); }", "Isopoh.Cryptography"),
        ("using MimeKit.Cryptography; using Microsoft.Extensions.Logging; class A { object F() => new TemporarySecureMimeContext(); }", "MimeKit.Cryptography"),
        ("using Microsoft.AspNetCore.Authentication.JwtBearer; using Microsoft.Extensions.Logging; class A { void F(Services s) => s.AddAuthentication().AddJwtBearer(); }", "Microsoft.AspNetCore.Authentication.JwtBearer"),
        ("using Org.BouncyCastle.Crypto.Engines; using Newtonsoft.Json; class A { object F() => new CamelliaLightEngine(); }", "Org.BouncyCastle"),
        ("using Org.BouncyCastle.Security; using Microsoft.Extensions.Logging; class A { object F() => new SecureRandom(); }", "Org.BouncyCastle"),
        ("using NSec.Cryptography; class A { int F() => 1; }", "NSec.Cryptography"),
        ("using N = NSec.Cryptography; using Newtonsoft.Json; class A { int F() => 1; }", "NSec.Cryptography"),
        ("using static NSec.Cryptography.HashAlgorithm; class A { int F() => 1; }", "NSec.Cryptography"),
        ("namespace App { using NSec.Cryptography; using Newtonsoft.Json; class A { object F(AeadAlgorithm a, Key k) => a.Encrypt(k, null, null, null); } }", "NSec.Cryptography"),
        ("using NSec.Cryptography; using Newtonsoft.Json; class A { object Known => HashAlgorithm.Sha256; object Other(AeadAlgorithm a, Key k) => a.Encrypt(k, null, null, null); }", "NSec.Cryptography"),
        ("using static NSec.Cryptography.HashAlgorithm; class A { object Known => Sha256; object Other => NewHashAlgorithm(); }", "NSec.Cryptography"),
    ] {
        let answer = csharp_source(source);
        assert_eq!(state(&answer), "partial", "{source}\n{answer}");
        assert!(unread(&answer).contains(library), "{source}\n{answer}");
    }

    let clean = csharp_source("using Newtonsoft.Json; using Microsoft.Extensions.Logging; class A { object F() => JsonConvert.SerializeObject(1); }");
    assert_eq!(state(&clean), "covered", "{clean}");
    assert!(used(&clean).is_empty(), "{clean}");
    let mapped = csharp_source("using NSec.Cryptography; using Newtonsoft.Json; class A { object F() => HashAlgorithm.Sha256; }");
    assert_eq!(state(&mapped), "covered", "{mapped}");
    assert_eq!(used(&mapped), ["SHA-256"], "{mapped}");
}

#[test]
fn csharp_extern_aliases_name_the_assembly_root() {
    let answer = csharp_source(
        "extern alias Bouncy;
         using Bouncy::Org.BouncyCastle.Crypto.Engines;
         class A { object F() => new RC4Engine(); object D() => new Bouncy::Org.BouncyCastle.Crypto.Engines.DesEngine(); }",
    );
    assert_eq!(used(&answer), ["DES", "RC4"], "{answer}");
    assert_eq!(state(&answer), "covered", "{answer}");
}

#[test]
fn csharp_nsecs_truncated_sha512_has_a_distinct_name() {
    let answer =
        csharp_source("class A { object F() => NSec.Cryptography.HashAlgorithm.Sha512_256; }");
    assert_eq!(
        used(&answer),
        ["SHA-512 (truncated to 256 bits)"],
        "{answer}"
    );
}

#[test]
fn csharp_global_using_reaches_the_file_with_the_call() {
    let bytes = zip(&[
        (
            "Calls.cs",
            b"using Newtonsoft.Json; class A { object F(AeadAlgorithm a, Key k) => a.Encrypt(k, null, null, null); }",
        ),
        ("Imports.cs", b"global using NSec.Cryptography;"),
    ]);
    let mut detector = Cryptography::of_source([]);
    let answer = walk::bytes(
        &bytes,
        "global.zip",
        &mut [&mut detector],
        Limits::default(),
    );
    let parts = unread(&answer);
    assert!(
        parts.contains("Calls.cs") && parts.contains("NSec.Cryptography"),
        "{answer}"
    );
}

#[test]
fn csharp_project_configurations_keep_an_agreed_import() {
    let bytes = zip(&[
        (
            "App.csproj",
            br#"<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup><TargetFramework>net10.0</TargetFramework></PropertyGroup>
  <ItemGroup>
    <Compile Remove="ReleaseImports.cs" Condition="'$(Configuration)' == 'Debug'" />
    <Compile Remove="DebugImports.cs" Condition="'$(Configuration)' != 'Debug'" />
  </ItemGroup>
</Project>"#,
        ),
        (
            "DebugImports.cs",
            b"global using AppCipher = System.Security.Cryptography.Aes;",
        ),
        (
            "ReleaseImports.cs",
            b"global using AppCipher = System.Security.Cryptography.Aes;",
        ),
        (
            "App.cs",
            b"class App { object Open() => AppCipher.Create(); }",
        ),
    ]);
    let mut detector = Cryptography::of_source([]);
    let answer = walk::bytes(&bytes, "app.zip", &mut [&mut detector], Limits::default());
    assert_eq!(used(&answer), ["AES"], "{answer}");
}

#[test]
fn dotnet_assembly_library_reasons_use_one_example() {
    let bytes = Assembly {
        uses: ("Sodium", "Utilities"),
        member: "BinaryToHex",
        methods: 5,
        ..Assembly::default()
    };
    let answer = scan("calls.dll", &bytes.build(), Limits::default());
    let why = unread(&answer);
    assert!(why.contains("Sodium.Utilities"), "{answer}");
    assert!(!why.contains("5 times"), "{answer}");

    let bytes = Assembly {
        uses: ("Microsoft.IdentityModel.Tokens", "EpochTime"),
        member: "GetIntDate",
        ..Assembly::default()
    };
    let answer = scan("calls.dll", &bytes.build(), Limits::default());
    assert_eq!(state(&answer), "covered", "{answer}");
    assert!(used(&answer).is_empty(), "{answer}");
}

#[test]
fn dotnet_library_calls_read_literals_at_the_call() {
    for (expr, expected) in [
        (
            r#"Org.BouncyCastle.Security.DigestUtilities.GetDigest("SHA-1")"#,
            &["SHA-1"][..],
        ),
        (
            r#"Org.BouncyCastle.Security.CipherUtilities.GetCipher("DESEDE/CBC/PKCS5Padding")"#,
            &["3DES-CBC"],
        ),
        (
            r#"Org.BouncyCastle.Security.CipherUtilities.GetCipher("AES/GCM/NoPadding")"#,
            &["AES-GCM"],
        ),
        (
            r#"Org.BouncyCastle.Security.MacUtilities.GetMac("HMACSHA1")"#,
            &["HMAC-SHA-1"],
        ),
        (
            r#"Org.BouncyCastle.Security.MacUtilities.GetMac("HMAC-SHA256")"#,
            &["HMAC-SHA-256"],
        ),
        (
            r#"Org.BouncyCastle.Security.SignerUtilities.GetSigner("SHA1withRSA")"#,
            &["RSASSA-PKCS1", "SHA-1"],
        ),
        (
            r#"Org.BouncyCastle.Security.SignerUtilities.GetSigner("SHA-256withECDSA")"#,
            &["ECDSA", "SHA-256"],
        ),
        (
            r#"Org.BouncyCastle.Security.GeneratorUtilities.GetKeyPairGenerator("EC")"#,
            &["EC"],
        ),
        (
            r#"new Microsoft.IdentityModel.Tokens.SigningCredentials(null, "RS256")"#,
            &["RSASSA-PKCS1", "SHA-256"],
        ),
        (
            r#"new Microsoft.IdentityModel.Tokens.SigningCredentials(null, Microsoft.IdentityModel.Tokens.SecurityAlgorithms.HmacSha256)"#,
            &["HMAC-SHA-256"],
        ),
    ] {
        let answer = csharp_source(&format!("class A {{ object F() => {expr}; }}"));
        assert_eq!(used(&answer), expected, "{expr}\n{answer}");
        assert_eq!(state(&answer), "covered", "{expr}\n{answer}");
    }
    for unlisted in [
        r#"DigestUtilities.GetDigest("unlisted")"#,
        r#"CipherUtilities.GetCipher("unlisted/CBC/NoPadding")"#,
        r#"SignerUtilities.GetSigner("SHA1withUNLISTED")"#,
        r#"SignerUtilities.GetSigner("UNLISTEDwithRSA")"#,
        r#"MacUtilities.GetMac("HMAC-UNLISTED")"#,
    ] {
        let text = format!("class A {{ object F() => Org.BouncyCastle.Security.{unlisted}; }}");
        let answer = csharp_source(&text);
        assert_eq!(state(&answer), "partial", "{answer}");
    }

    for (api, literal, expected) in [
        (
            ("Org.BouncyCastle.Security", "DigestUtilities"),
            "SHA-1",
            &["SHA-1"][..],
        ),
        (
            ("Org.BouncyCastle.Security", "CipherUtilities"),
            "DESEDE/CBC/PKCS5Padding",
            &["3DES-CBC"][..],
        ),
        (
            ("Microsoft.IdentityModel.Tokens", "SigningCredentials"),
            "HS256",
            &["HMAC-SHA-256"][..],
        ),
    ] {
        let is_ctor = api.1 == "SigningCredentials";
        let mut code = Vec::new();
        if is_ctor {
            code.push(0x14); // ldnull, for the key
        }
        code.extend([0x72, 1, 0, 0, 0x70]); // ldstr, user string 1
        code.extend([if is_ctor { 0x73 } else { 0x28 }, 1, 0, 0, 0x0a, 0x2a]);
        let built = Assembly {
            uses: api,
            member: if is_ctor {
                ".ctor"
            } else if api.1 == "DigestUtilities" {
                "GetDigest"
            } else {
                "GetCipher"
            },
            signature: if is_ctor {
                &[0x20, 2, 1, 0x12, 5, 0x0e]
            } else {
                &[0, 1, 0x1c, 0x0e]
            },
            code: &code,
            literal: Some(literal),
            ..Assembly::default()
        };
        let answer = scan("calls.dll", &built.build(), Limits::default());
        assert_eq!(used(&answer), expected, "{api:?}\n{answer}");
        assert_eq!(state(&answer), "covered", "{api:?}\n{answer}");
    }
}

#[test]
fn dotnet_source_stops_at_its_limits() {
    for (name, source) in [
        (
            "large.vb",
            "Module M\nSub F()\n".to_owned() + &"F(".repeat(300_000),
        ),
        (
            "large.aspx",
            "<%@ Page Language=\"VB\" %>\n".to_owned() + &"<%= x %>".repeat(300_000),
        ),
        ("large.razor", "@(".to_owned() + &"F(".repeat(300_000)),
    ] {
        is_cheap_source(name, source.as_bytes());
    }
}

#[test]
fn a_text_that_is_one_of_two_leaves_the_algorithm_open() {
    // `isOld ? "SHA-1" : …`, and a text that only stands in for one that is missing
    let text = [0x72, 1, 0, 0, 0x70];
    let call = [0x28, 1, 0, 0, 0x0a, 0x2a];
    let choice = [&[0x02, 0x2d, 7][..], &text, &[0x2b, 5], &text, &call].concat();
    let far = [
        &[0x02, 0x3a, 10, 0, 0, 0][..],
        &text,
        &[0x38, 5, 0, 0, 0],
        &text,
        &call,
    ];
    let or_else = [&[0x02, 0x25, 0x2d, 6, 0x26][..], &text, &call].concat();
    let ways = [
        &[0x02, 0x02, 0x45, 1, 0, 0, 0, 6, 0, 0, 0, 0x26][..],
        &text,
        &call,
    ];
    let before = [&[0x02, 0x2d, 1, 0x00][..], &text, &call].concat();
    for (code, expected) in [
        (choice, "partial"),
        (far.concat(), "partial"),
        (or_else, "partial"),
        (ways.concat(), "partial"),
        (before, "covered"),
    ] {
        let built = Assembly {
            uses: ("Org.BouncyCastle.Security", "DigestUtilities"),
            member: "GetDigest",
            signature: &[0, 1, 0x1c, 0x0e],
            code: &code,
            literal: Some("SHA-1"),
            ..Assembly::default()
        };
        let answer = scan("calls.dll", &built.build(), Limits::default());
        assert_eq!(state(&answer), expected, "{code:x?}\n{answer}");
    }
}

#[test]
fn csharp_library_catalog_reads_more_verified_members() {
    for (expr, expected) in [
        ("NSec.Cryptography.AeadAlgorithm.Aes256Gcm", "AES-GCM-256"),
        (
            "NSec.Cryptography.SignatureAlgorithm.Ed25519ph",
            "Ed25519ph",
        ),
        (
            "NSec.Cryptography.KeyDerivationAlgorithm.HkdfSha256",
            "HKDF-SHA-256",
        ),
        ("Jose.JwsAlgorithm.RS384", "RSASSA-PKCS1"),
        ("Jose.JweEncryption.A128GCM", "AES-GCM-128"),
        (
            "Microsoft.IdentityModel.Tokens.SecurityAlgorithms.Sha384Digest",
            "SHA-384",
        ),
        ("new JWT.Algorithms.RS384Algorithm(null)", "RSASSA-PKCS1"),
        (
            "Sodium.StreamEncryption.EncryptXChaCha20(b, b, b)",
            "XChaCha20",
        ),
        (
            "BCrypt.Net.BCrypt.EnhancedHashPassword(\"example\", BCrypt.Net.HashType.SHA512)",
            "SHA-512",
        ),
    ] {
        let answer = csharp_source(&format!("class A {{ object F(byte[] b) => {expr}; }}"));
        assert!(
            used(&answer).iter().any(|name| name == expected),
            "{expr}\n{answer}"
        );
    }
}

#[test]
fn repeated_external_csharp_names_take_bounded_work() {
    let calls = "External.Cryptography.Tool.Run();\n".repeat(100_000);
    let source = format!("class A {{ void Run() {{ {calls} }} }}");
    let said = is_cheap_source("A.cs", source.as_bytes());
    assert!(said.contains("External.Cryptography.Tool"), "{said}");
}

#[test]
fn dotnet_source_reports_unread_expressions() {
    for (name, code) in [
        (
            "broken.aspx",
            "<%@ Page Language=\"VB\" %><span title='<%= F('></span>",
        ),
        (
            "broken.razor",
            "<button @onclick=\"@(() => F(\">Go</button>",
        ),
        (
            "broken.vb",
            "Module M\nSub F()\nWith g\n.Run(\nEnd With\nEnd Sub\nEnd Module",
        ),
    ] {
        let mut detector = Cryptography::of_source([]);
        let answer = walk::bytes(
            code.as_bytes(),
            name,
            &mut [&mut detector],
            Limits::default(),
        );
        assert_eq!(state(&answer), "not-covered", "{answer}");
    }
}

/// A program that Dart compiled, with these texts in it.
fn dart(texts: &[u8]) -> Vec<u8> {
    dart_with(&[], texts)
}

/// The same with functions that it doesn't offer.
fn dart_with(own: &[&str], texts: &[u8]) -> Vec<u8> {
    let mut names = b"\0_kDartSnapshotData\0".to_vec();
    let offered = [&[0; 24][..], &[1, 0, 0, 0, 0x11, 0, 5, 0], &[0; 16]].concat();
    let mut had = vec![0; 24];
    for name in own {
        had.extend((names.len() as u32).to_le_bytes());
        had.extend([2, 0, 4, 0]);
        had.extend([0; 16]);
        names.extend(name.bytes().chain([0]));
    }
    let parts = [
        (3, 0, &names[..], 0, 0),
        (11, 2, &offered, 1, 24),
        (2, 0, &had, 1, 24),
        (TEXT.0, TEXT.1, &[0xc3; 64], 0, 0),
        (DATA.0, DATA.1, texts, 0, 0),
    ];
    library(62, &parts)
}

/// Every program that kept its names has a file of this library.
const DART: &str = "dart:core-patch/array.dart\0";

fn told_of_dart(texts: &str) -> Value {
    let program = dart(format!("{DART}{texts}").as_bytes());
    scan("libapp.so", &program, Limits::default())
}

#[test]
fn a_dart_program_says_what_is_in_it_or_that_it_does_not() {
    // A mode belongs to AES only if there is no other cipher.
    let gcm = "package:pointycastle/block/modes/gcm.dart\0package:pointycastle/block/aes.dart\0";
    let answer = told_of_dart(gcm);
    assert!(finds(&answer, "AES-GCM"), "{answer}");
    assert!(!unread(&answer).contains("not told"), "{answer}");
    // Packages that are not known, one of which is only called like a known one.
    let answer = told_of_dart("package:my_crypto/sha1.dart\0package:app/sha256.dart\0");
    assert!(unread(&answer).contains("not known: my_crypto"), "{answer}");
    assert_eq!(answer["findings"]["cryptography"], json!([]), "{answer}");
    let answer = told_of_dart("package:dart_otp/a.dart\0package:footprint/a.dart\0");
    assert!(unread(&answer).contains("not known: dart_otp"), "{answer}");
    assert!(!unread(&answer).contains("footprint"), "{answer}");
    // The same in any other library says nothing.
    let plain = with_names(&[], &[], gcm.as_bytes());
    assert!(!finds(&scan("lib.so", &plain, Limits::default()), "AES"));

    // Many packages or files, paths that never end, and parts that are all the
    // same bytes.
    for start in ["crypt", "pointycastle/digests/new"] {
        let many: String = (0..200_000)
            .map(|n| format!("package:{start}{n}/a.dart\0"))
            .collect();
        let said = is_cheap("libapp.so", &dart(many.as_bytes()));
        assert!(said.contains("and others"), "{said}");
    }
    is_cheap("libapp.so", &dart(&b"package:".repeat(1 << 20)));
    // One that is not compiled to the end.
    let kernel = [&[0x90, 0xab, 0xcd, 0xef][..], gcm.as_bytes()].concat();
    let answer = scan("kernel_blob.bin", &kernel, Limits::default());
    assert!(unread(&answer).contains("for testing"), "{answer}");
    assert!(finds(&answer, "library-name"), "{answer}");
}

#[test]
fn a_dart_program_without_its_names_says_so() {
    let hidden = "whose names were taken out";
    // The library's own name stays, and so can a text or two of the app.
    let texts = "dart:core\0package:\0file:///app/main.dart\0package:meta/meta.dart\0";
    let program = dart(texts.as_bytes());
    let answer = scan("libapp.so", &program, Limits::default());
    assert!(unread(&answer).contains(hidden), "{answer}");
    let answer = told_of_dart(texts);
    assert!(!unread(&answer).contains(hidden), "{answer}");
    // Texts behind the part that is loaded are not in it.
    let mut program = program;
    let size = program.len() as u64;
    program[32..40].copy_from_slice(&64_u64.to_le_bytes());
    program[56] = 1;
    let loaded = [1 | 4 << 32, 0, 0, 0, size, size, 1].map(u64::to_le_bytes);
    program[64..120].copy_from_slice(&loaded.concat());
    let mut broken = program.clone();
    broken[96..104].copy_from_slice(&(size + 1).to_le_bytes());
    let answer = scan("libapp.so", &broken, Limits::default());
    assert!(
        unread(&answer).contains("Dart segment that could not be read"),
        "{answer}"
    );
    assert!(!unread(&answer).contains(hidden), "{answer}");
    let behind = format!("{DART}package:pointycastle/digests/md5.dart\0");
    let program = [&program[..], behind.as_bytes()].concat();
    let answer = scan("libapp.so", &program, Limits::default());
    assert!(unread(&answer).contains(hidden), "{answer}");
    assert!(!finds(&answer, "MD5"), "{answer}");
}

#[test]
fn what_dart_does_not_know_of_a_known_package_is_said() {
    for (file, name) in [
        ("pointycastle/digests/tiger", ""),
        ("pointycastle/block/modes/ige", ""),
        ("webcrypto/src/impl_ffi/impl_ffi.digest", ""),
        ("hashlib/src/keccak512", ""),
        ("hashlib/src/sha3_256", "SHA3-256"),
        ("hashlib/src/algorithms/poly1305/poly1305_64bit", "Poly1305"),
        ("cryptography/src/dart/argon2_impl_default", "Argon2"),
        ("webcrypto/src/impl_ffi/impl_ffi.aescbc", "AES-CBC"),
        ("pointycastle/key_generators/rsa_key_generator", "RSA"),
    ] {
        let answer = told_of_dart(&format!("package:{file}.dart\0"));
        let said =
            unread(&answer).contains(&format!("files whose cryptography is not known: {file}"));
        assert_eq!(said, name.is_empty(), "{file} {answer}");
        assert!(name.is_empty() || finds(&answer, name), "{file} {answer}");
    }
    // Files without an algorithm of their own.
    let texts = "package:crypto/src/digest.dart\0package:pointycastle/src/api/digest.dart\0";
    let answer = told_of_dart(texts);
    assert!(!unread(&answer).contains("not known"), "{answer}");
}

#[test]
fn a_mode_without_its_one_cipher_is_said_in_dart() {
    let modes = "package:pointycastle/block/modes/ecb.dart\0package:pointycastle/stream/ctr.dart\0";
    let aes = "package:pointycastle/block/aes.dart\0";
    let other = "package:pointycastle/block/rc2_engine.dart\0";
    let said = "uses CTR, ECB with a cipher that is not told";
    for ciphers in [String::new(), other.to_owned(), [aes, other].concat()] {
        let answer = told_of_dart(&format!("{modes}{ciphers}"));
        assert!(unread(&answer).contains(said), "{answer}");
        assert!(!finds(&answer, "AES-ECB"), "{answer}");
    }
    let answer = told_of_dart(&format!("{modes}{aes}"));
    assert!(!unread(&answer).contains(said), "{answer}");
    assert!(
        finds(&answer, "AES-ECB") && finds(&answer, "AES-CTR"),
        "{answer}"
    );
}

#[test]
fn dart_pointycastle_modes_and_random_generators() {
    for file in ["block_ctr_random", "auto_seed_block_ctr_random"] {
        let answer = told_of_dart(&format!(
            "package:pointycastle/random/{file}.dart\0package:pointycastle/block/aes.dart\0"
        ));
        assert!(
            finds(&answer, "AES-CTR") && finds(&answer, "DRBG"),
            "{answer}"
        );
    }
    let answer = told_of_dart("package:pointycastle/block/desede_engine.dart\0package:pointycastle/block/modes/cbc.dart\0");
    assert!(finds(&answer, "3DES-CBC"), "{answer}");
    assert!(!finds(&answer, "AES-CBC"), "{answer}");
    let repeated = concat!(
        "package:pointycastle/block/desede_engine.dart\0",
        "package:pointycastle/random/block_ctr_random.dart\0",
        "package:pointycastle/random/auto_seed_block_ctr_random.dart\0"
    );
    let answer = told_of_dart(repeated);
    assert!(
        finds(&answer, "3DES-CTR") && finds(&answer, "DRBG"),
        "{answer}"
    );
}

#[test]
fn dart_pointycastle_des_base_is_not_a_second_engine() {
    // Both PointyCastle 3.9.1 and 4.0.0 import des_base from desede_engine.
    let engine = "package:pointycastle/block/desede_engine.dart\0";
    let base = "package:pointycastle/block/des_base.dart\0";
    let cbc = "package:pointycastle/block/modes/cbc.dart\0";
    let ctr = "package:pointycastle/random/block_ctr_random.dart\0";
    for (mode, name) in [(cbc, "3DES-CBC"), (ctr, "3DES-CTR")] {
        let answer = told_of_dart(&format!("{engine}{base}{mode}"));
        assert!(finds(&answer, name), "{answer}");
        assert!(
            !unread(&answer).contains("a cipher that is not told"),
            "{answer}"
        );
    }
    let other = "package:pointycastle/block/rc2_engine.dart\0";
    for files in [
        format!("{base}{cbc}"),
        format!("package:pointycastle/block/desede_other.dart\0{cbc}"),
        format!("{engine}package:pointycastle/block/desede_other.dart\0{cbc}"),
        format!("{engine}{base}{other}{cbc}"),
        format!("{engine}{base}{cbc}{ctr}"),
    ] {
        let answer = told_of_dart(&files);
        assert!(
            !finds(&answer, "3DES-CBC") && !finds(&answer, "3DES-CTR"),
            "{answer}"
        );
        assert!(
            unread(&answer).contains("a cipher that is not told"),
            "{answer}"
        );
    }
}

/// A library with OpenSSL inside can also offer a name that Dart looks for.
#[test]
fn a_name_of_dart_hides_no_cryptography_from_c() {
    let own = ["AES_set_encrypt_key", "EVP_md5", "RSA_public_encrypt"];
    let texts = DART.as_bytes();
    for program in [with_names(&[], &own, texts), dart_with(&own, texts)] {
        let answer = scan("libseal.so", &program, Limits::default());
        for name in ["AES", "MD5", "RSA"] {
            assert!(finds(&answer, name), "{name} {answer}");
        }
    }
}

#[test]
fn a_dart_program_behind_the_one_that_runs_it_is_opened() {
    let runner = with_names(&["puts"], &[], b"text\0");
    let program = dart(b"package:pointycastle/stream/rc4_engine.dart\0");
    let mut bytes = [&runner[..], &program].concat();
    bytes.extend((runner.len() as u64).to_le_bytes());
    bytes.extend(0xf6f6_dcdc_u64.to_le_bytes());
    let answer = scan("tool", &bytes, Limits::default());
    assert!(
        answer.to_string().contains("tool!/(Dart program)"),
        "{answer}"
    );
    assert!(finds(&answer, "RC4"), "{answer}");
    // The mark alone, with a place that isn't there.
    let end = bytes.len();
    bytes[end - 16..end - 8].fill(0xff);
    let answer = scan("tool", &bytes, Limits::default());
    assert!(
        unread(&answer).contains("Dart program behind it that could not be read"),
        "{answer}"
    );
}

/// On a Mac it is in a section of the program instead.
#[test]
fn a_dart_program_in_a_section_of_the_one_that_runs_it_is_opened() {
    let library = dart(b"package:pointycastle/stream/rc4_engine.dart\0");
    let name = |name: &str| {
        let mut field = name.as_bytes().to_vec();
        field.resize(16, 0);
        field
    };
    let program = |size: usize| {
        let (start, size) = (184_u64, size as u64);
        let mut bytes = [0xfeed_facf_u32, 0x0100_000c, 0, 2, 1, 152, 0, 0, 0x19, 152]
            .map(u32::to_le_bytes)
            .concat();
        bytes.extend(name("__CUSTOM"));
        bytes.extend([start, size, start, size].map(u64::to_le_bytes).concat());
        bytes.extend([1_u32, 1, 1, 0].map(u32::to_le_bytes).concat());
        bytes.extend([name("__dart_app_snap"), name("__CUSTOM")].concat());
        bytes.extend([start, size].map(u64::to_le_bytes).concat());
        bytes.extend(
            [start as u32, 0, 0, 0, 0, 0, 0, 0]
                .map(u32::to_le_bytes)
                .concat(),
        );
        bytes.extend(&library);
        bytes
    };
    let answer = scan("tool", &program(library.len()), Limits::default());
    assert!(
        answer.to_string().contains("tool!/(Dart program)"),
        "{answer}"
    );
    assert!(finds(&answer, "RC4"), "{answer}");
    // Older macOS runners used a trailer instead of a section.
    let mut old = program(0);
    old[104..120].fill(0);
    old.extend(184_u64.to_le_bytes());
    old.extend(0xf6f6_dcdc_u64.to_le_bytes());
    let answer = scan("tool", &old, Limits::default());
    assert!(finds(&answer, "RC4"), "{answer}");
    let answer = scan("tool", &program(1 << 30), Limits::default());
    let said = "Dart program behind it that could not be read";
    assert!(unread(&answer).contains(said), "{answer}");
}

/// Only five words make the text behind them a raw one, which ends elsewhere.
#[test]
fn a_word_that_ends_like_a_raw_text_hides_nothing() {
    for (word, is_raw) in [
        ("R", true),
        ("LR", true),
        ("uR", true),
        ("UR", true),
        ("u8R", true),
        ("XR", false),
        ("AR", false),
        ("_R", false),
        ("u9R", false),
    ] {
        let source = format!(
            "#define XR\nconst char *s = {word}\"(\"; void f() {{ g(EVP_md5()); }} const char *t = \")\";"
        );
        let answer = scan("a.cpp", source.as_bytes(), Limits::default());
        let found = answer.to_string().contains("MD5");
        assert_eq!(found, !is_raw, "{source}: {answer}");
    }
}

#[test]
fn a_long_name_around_a_check_of_boost_takes_no_long_time() {
    let start = "void f() { ctx.set_verify_callback(cb); } int z = ";
    for (count, padding) in [(42_000, 0), (84_000, limit::size(50_000_000))] {
        let names = "host_name_verification::".repeat(count);
        let source = format!("{start}{names}x; /*{}*/", " ".repeat(padding));
        let said = is_cheap_as("a.cpp", source.as_bytes(), false);
        assert!(!said.contains("too much work"), "{count}: {said}");
    }
}

#[test]
fn headers_without_an_end_take_no_long_time() {
    for part in [
        "__has_include<",
        "__has_include(((((((((",
        "__has_embed /* */ <",
    ] {
        for end in ["\n", ">\n", "*/\n"] {
            let source = part.repeat(limit::size(4_000_000) / part.len()) + end;
            let said = is_cheap_as("a.c", source.as_bytes(), false);
            assert!(!said.contains("too much work"), "{part}: {said}");
        }
    }
}

/// Compilers see a call here, and it is found or the file isn't read completely. What is
/// fine for all of them stays read completely.
#[test]
fn quotes_that_start_elsewhere_hide_nothing() {
    let call = "const void *m = EVP_md5();";
    let text = "const char *t = \")\";";
    let unbuilt = |start: &str| format!("#if 0\n{start}\n#endif\n{call}\n#if 0\n*/\n#endif");
    for (name, source, expected) in [
        ("a.c", format!("DROP(1'+') {call} DROP(')')"), "found"),
        ("a.h", format!("DROP(1'+') {call} DROP(')')"), "found"),
        ("a.cpp", format!("DROP(1'+') {call} DROP(')')"), "found"),
        ("a.cpp", format!("DROP(0x1'-') {call} DROP(')')"), "found"),
        ("a.c", format!("DROP(1'a') {call} DROP('b')"), "part"),
        ("a.cpp", format!("DROP(1'a') {call} DROP('b')"), "part"),
        ("a.cpp", format!("DROP(1e+R\"(\") {call} {text}"), "found"),
        (
            "a.cpp",
            format!("DROP(0x1p-u8R\"(\") {call} {text}"),
            "found",
        ),
        (
            "a.cpp",
            format!("DROP(0x1p+R\"(\")\") {call} char c = '\"'; //'"),
            "part",
        ),
        (
            "a.h",
            format!("const char *s = R\"(\"; {call} {text}"),
            "part",
        ),
        (
            "a.h",
            format!("const char *s = R\"(\\\"(\"; {call} {text}"),
            "part",
        ),
        ("a.cpp", format!("DROP('a'R\"(\") {call} {text}"), "part"),
        ("a.cpp", format!("DROP(\"a\"R\"(\") {call} {text}"), "part"),
        (
            "a.cpp",
            format!("DROP(R\"(a)\"R\"(\") {call} {text}"),
            "part",
        ),
        ("a.cpp", format!("#include <a/*b>\n{call} /**/"), "part"),
        ("a.c", format!("#include /**/ <a/*b>\n{call} /**/"), "part"),
        (
            "a.c",
            format!("#if __has_include(<a/*b>)\n{call} /**/\n#endif"),
            "part",
        ),
        (
            "a.cpp",
            "int a = 1'000'000;\nint b = 5'000;\nint c = 'x';".into(),
            "all",
        ),
        (
            "a.h",
            "int a = 1'000; double b = 1e+5, c = 0x1p-3;".into(),
            "all",
        ),
        (
            "a.h",
            "const char *s = R\"(a)\", *t = R\"(\n\"a\")\";".into(),
            "all",
        ),
        // What older compilers of C skip or drop goes on in the next line.
        (
            "a.h",
            format!("#if 0\nR\"(\n#endif\n{call}\n#if 0\n)\"\n#endif"),
            "part",
        ),
        (
            "a.h",
            format!("DROP(R\"(\n) {call} DROP((\n)\")\n)"),
            "part",
        ),
        ("a.h", format!("DROP(R\"(\n)\" \") {call} \");"), "part"),
        (
            "a.h",
            "const char *s = R\"(\nvoid main() { it's = \"x; }\n/* a */ )\";".into(),
            "all",
        ),
        (
            "a.h",
            format!("{call}\nconst char *s = R\"(\nvoid main() {{ color = 1.0; }}\n)\";"),
            "found",
        ),
        (
            "a.c",
            "#include <a/b.h> /* <a/*b> */\nchar c = 'a';".into(),
            "all",
        ),
        (
            "a.cpp",
            format!("DROP(1'e+R\"(\")\") {call} // \""),
            "found",
        ),
        ("a.cpp", unbuilt("1'e+'a /*"), "found"),
        ("a.c", unbuilt("0x1'p-'a /*"), "found"),
        ("a.c", unbuilt("1'a /*"), "part"),
        ("a.cpp", unbuilt("1'a /*"), "part"),
        ("a.c", unbuilt("0x1'p-1 /*"), "part"),
        ("a.cpp", unbuilt("1'$ /*"), "found"),
        ("a.cpp", unbuilt("1'\u{e9} /*"), "found"),
        ("a.c", format!("#warning 1'a /*\n{call}\n// */"), "part"),
        (
            "a.h",
            format!(
                "#define R\n#if 1\nconst char *s = R\"(\";\n#endif\n{call}\n#if 0\n1'a /* )\";\n#endif"
            ),
            "part",
        ),
        (
            "a.cpp",
            format!("#define R\nconst char *s = R\"(\"; {call} {text}"),
            "part",
        ),
        (
            "a.cpp",
            "auto a = b ^ 0x8000'0000u + 0x8000'0000u;".into(),
            "all",
        ),
    ] {
        let source = format!("#define DROP(...)\n{source}\n");
        let answer = scan(name, source.as_bytes(), Limits::default());
        let said = if answer.to_string().contains("MD5") {
            "found"
        } else if state(&answer) != "covered" {
            "part"
        } else {
            "all"
        };
        assert_eq!(said, expected, "{name}: {source}: {answer}");
    }
}

#[test]
fn many_unresolved_system_library_calls_are_reported_once() {
    let body = "botan_hash_init(&hash, choice, 0);".repeat(9_000);
    let source = format!("#include <botan/ffi.h>\nvoid f(const char *choice) {{ {body} }}");
    let said = is_cheap_as("a.c", source.as_bytes(), false);
    assert_eq!(
        said.matches("chooses an algorithm when it runs").count(),
        1,
        "{said}"
    );
}

#[test]
fn password_parameters_do_not_expand_repeated_calls() {
    let mut source = String::from("from hashlib import pbkdf2_hmac as derive\n");
    source.push_str(&"derive('sha256', b'a', b'b', 1 << 2000000000)\n".repeat(20_000));
    let answer = scan(
        "work.py",
        source.as_bytes(),
        Limits {
            work: 80_000,
            ..Limits::default()
        },
    );
    // The input exhausts the budget before the first file can be parsed.
    assert_eq!(state(&answer), "not-covered");
    assert!(unread(&answer).contains(oyzu_cbom::SPENT));
    assert_eq!(answer["findings"]["cryptography"], json!([]));
}

#[test]
fn password_work_follows_a_resolved_call_and_reports_open_dispatch() {
    let source = br#"import hashlib
derive = getattr(hashlib, 'pbkdf2_' + 'hmac')
derive("sha256", b"word", b"material", 0x2710)
def pick(name):
    return getattr(hashlib, name)("sha256", b"word", b"material", 10000)
"#;
    let answer = scan("dispatch.py", source, Limits::default());
    assert_eq!(state(&answer), "partial");
    assert!(unread(&answer).contains("chosen when it runs"));
    let found = answer["findings"]["cryptography"].as_array().unwrap();
    assert!(found.iter().any(|finding| {
        finding["name"] == "PBKDF2"
            && finding["occurrences"]
                .as_array()
                .unwrap()
                .iter()
                .any(|place| place["password_stretching"]["iterations"] == 10000)
    }));
}

#[test]
fn go_declaration_lifetimes_in_expressions() {
    for expression in [
        "keep(1, hmac.New(sha256.New, nil))",
        "keep(\n 1,\n hmac.New(sha256.New, nil),\n )",
    ] {
        let answer = go_source(&format!(
            r#"package p
import ("crypto/hmac"; "crypto/sha256"; "hash")
type local struct{{}}
func (local) New(func() hash.Hash, []byte) int {{ return 0 }}
func keep(int, hash.Hash) local {{ return local{{}} }}
func tag() {{ hmac := {expression}; _ = hmac.New(nil, nil) }}
"#
        ));
        assert!(
            names(&answer).contains(&"HMAC-SHA-256".to_owned()),
            "{answer}"
        );
        assert_eq!(state(&answer), "covered", "{answer}");
    }
}

#[test]
fn go_block_declaration_lifetimes() {
    for body in [
        "{ hmac := local{}; _ = hmac.New(nil, nil) }; _ = hmac.New(sha256.New, nil)",
        "_, hmac := 1, local{}; _ = hmac.New(nil, nil)",
        "var ( hmac = local{} ); _ = hmac.New(nil, nil)",
        "func(hmac local) { _ = hmac.New(nil, nil) }(local{}); _ = hmac.New(sha256.New, nil)",
        "func() (hmac, other local) { _ = hmac.New(nil, nil); return }(); _ = hmac.New(sha256.New, nil)",
        "if hmac := (local{}); true { _ = hmac.New(nil, nil) } else { _ = hmac.New(nil, nil) }; _ = hmac.New(sha256.New, nil)",
        "for _, hmac := range []local{{}} { _ = hmac.New(nil, nil) }; _ = hmac.New(sha256.New, nil)",
        "switch hmac := (local{}); 0 { default: _ = hmac.New(nil, nil) }; _ = hmac.New(sha256.New, nil)",
        "switch hmac := any(local{}).(type) { case local: _ = hmac.New(nil, nil) }; _ = hmac.New(sha256.New, nil)",
        "select { case hmac := <-ch: _ = hmac.New(nil, nil); default: _ = hmac.New(sha256.New, nil) }",
        "goto useLocal; useLocal: { hmac := local{}; _ = hmac.New(nil, nil) }; _ = hmac.New(sha256.New, nil)",
    ] {
        let answer = go_source(&format!(r#"package p
import ("crypto/hmac"; "crypto/sha256"; "hash")
var _ = hmac.Equal
var _ = sha256.Size
var ch chan local
type local struct{{}}
func (local) New(func() hash.Hash, []byte) int {{ return 0 }}
func tag() {{ {body} }}
"#));
        let expected: &[&str] = if body.starts_with("_, hmac") || body.starts_with("var") {
            &[]
        } else {
            &["HMAC-SHA-256", "SHA-256"]
        };
        assert_eq!(names(&answer), expected, "{body}: {answer}");
        assert_eq!(state(&answer), "covered", "{body}: {answer}");
    }
    let answer = go_source(
        r#"package p
import ("crypto/hmac"; "crypto/sha256"; "hash")
type local struct{}
func (local) New(func() hash.Hash, []byte) int { return 0 }
func keep(hash.Hash) local { return local{} }
func tag() { a, hmac := 1, keep(hmac.New(sha256.New, nil)); _ = a; _ = hmac.New(nil, nil) }
"#,
    );
    assert_eq!(names(&answer), ["HMAC-SHA-256", "SHA-256"], "{answer}");
    assert_eq!(state(&answer), "covered", "{answer}");
}

#[test]
fn go_digest_variables_can_change() {
    for statement in [
        "h, t.h = sha512.New, nil",
        "h, v[0] = sha512.New, nil",
        "h, *p = sha512.New, nil",
        "for _, h = range []func() hash.Hash{sha512.New} {}",
        "func() { h = sha512.New }()",
        "change(&h)",
    ] {
        let source = format!(
            r#"package p
import ("crypto/hmac"; "crypto/sha256"; "crypto/sha512"; "hash")
var _ = hmac.Equal
var t struct{{h func() hash.Hash}}
var v [1]func() hash.Hash
var p = &v[0]
func change(p *func() hash.Hash) {{ *p = sha512.New }}
func tag(h func() hash.Hash) hash.Hash {{ {statement}; return hmac.New(h, nil) }}
func Tag() hash.Hash {{ return tag(sha256.New) }}
"#
        );
        let answer = go_source(&source);
        assert!(
            !names(&answer).contains(&"HMAC-SHA-256".to_owned()),
            "{statement}: {answer}"
        );
        assert!(
            names(&answer).contains(&"HMAC".to_owned()),
            "{statement}: {answer}"
        );
        assert!(
            unread(&answer).contains("chosen when it runs"),
            "{statement}: {answer}"
        );
        let twin = go_source(&source.replace("return hmac.New(h, nil)", "return h()"));
        assert!(!names(&twin).contains(&"HMAC".to_owned()), "{twin}");
        assert_eq!(state(&twin), "covered", "{twin}");
    }
}

#[test]
fn go_closure_bindings_are_local() {
    for body in [
        "g := func(h, i func() hash.Hash) { _ = hmac.New(h, nil) }; g(sha512.New, nil)",
        "g := func() (h, i func() hash.Hash) { h = sha512.New; _ = hmac.New(h, nil); return }; g()",
    ] {
        let answer = go_source(&format!(
            r#"package p
import ("crypto/hmac"; "crypto/sha256"; "crypto/sha512"; "hash")
func tag(h func() hash.Hash) {{ {body} }}
func Tag() {{ tag(sha256.New) }}
"#
        ));
        assert!(names(&answer).contains(&"HMAC".to_owned()), "{answer}");
        assert!(
            !names(&answer).contains(&"HMAC-SHA-256".to_owned()),
            "{answer}"
        );
        assert!(unread(&answer).contains("chosen when it runs"), "{answer}");
    }
    let answer = go_source(
        r#"package p
import ("crypto"; _ "crypto/sha512"; "hash")
func tag(id crypto.Hash) { func(id, j crypto.Hash) { _ = id.New() }(crypto.SHA512, 0) }
func Tag() { tag(crypto.SHA256) }
type fake struct{}
func (fake) New() hash.Hash { return nil }
func plain() { func(id, j fake) { _ = id.New() }(fake{}, fake{}) }
"#,
    );
    assert!(unread(&answer).contains("chosen when it runs"), "{answer}");
    let algorithm = answer["findings"]["cryptography"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["name"] == "SHA-256")
        .unwrap();
    assert!(
        !algorithm["occurrences"]
            .to_string()
            .contains("crypto.Hash.New"),
        "{answer}"
    );
}

#[test]
fn go_type_switch_receivers_are_typed_in_their_case() {
    let answer = go_source(
        r#"package p
import ("crypto"; "hash")
type local struct{}
func (local) New() hash.Hash { return nil }
func tag(x any) {
    switch id := x.(type) {
    case crypto.Hash: _ = id.New()
    case local: _ = id.New()
    }
}
"#,
    );
    assert!(names(&answer).is_empty(), "{answer}");
    assert!(unread(&answer).contains("chosen when it runs"), "{answer}");

    let twin = go_source(
        r#"package p
import ("crypto"; "hash")
var _ = crypto.Hash(0)
type local struct{}
func (local) New() hash.Hash { return nil }
func tag(x any) {
    switch id := x.(type) {
    case local: _ = id.New()
    }
}
"#,
    );
    assert!(names(&twin).is_empty(), "{twin}");
    assert_eq!(state(&twin), "covered", "{twin}");
}

#[test]
fn go_statement_body_ranges() {
    for loop_text in [
        "for _, hmac := range values { hmac.Reset() }; _ = hmac.New(sha256.New, nil)",
        "for _, hmac := range values {\n    hmac.Reset()\n}\n_ = hmac.New(sha256.New, nil)",
        "for _, hmac := range (List[local]{{}}) { hmac.Reset() }; _ = hmac.New(sha256.New, nil)",
        "for _, hmac := range (List[local]{{}}) {\n    hmac.Reset()\n}\n_ = hmac.New(sha256.New, nil)",
        "for _, hmac := range map[string][]struct{a int}{\"x\": {{1}}}[\"x\"] { _ = hmac.a }; _ = hmac.New(sha256.New, nil)",
        "for _, hmac := range map[string][]struct{\n    a int\n}{\"x\": {{1}}}[\"x\"] {\n    _ = hmac.a\n}\n_ = hmac.New(sha256.New, nil)",
        "if flags[0] { _ = hmac.New(sha256.New, nil) }; _ = hmac.New(sha256.New, nil)",
        "if flags[0] {\n    _ = hmac.New(sha256.New, nil)\n}\n_ = hmac.New(sha256.New, nil)",
    ] {
        let answer = go_source(&format!(r#"package p
import ("crypto/hmac"; "crypto/sha256")
type local struct{{}}
type List[T any] []T
func (local) Reset() {{}}
var values = []local{{{{}}}}
var flags = [1]bool{{true}}
func tag() {{ {loop_text} }}
"#));
        assert_eq!(names(&answer), ["HMAC-SHA-256", "SHA-256"], "{loop_text}: {answer}");
        assert_eq!(state(&answer), "covered", "{loop_text}: {answer}");
    }
}

#[test]
fn go_values_in_statement_headers() {
    for (head, expected) in [
        ("if h := sha512.New; [1]bool{true}[0]", "HMAC-SHA-512"),
        ("if h := sha512.New\n[1]bool{true}[0]", "HMAC-SHA-512"),
        ("if h, ok := map[int]func() hash.Hash{1: sha512.New}[1]; ok", "HMAC"),
        ("if h, ok := map[int]func() hash.Hash{\n    1: sha512.New,\n}[1]; ok", "HMAC"),
        ("if h := []func() hash.Hash{sha512.New}[0]; true", "HMAC"),
        ("if h := []func() hash.Hash{\n    sha512.New,\n}[0]; true", "HMAC"),
        ("if h := func() func() hash.Hash { return sha512.New }(); true", "HMAC"),
        ("if h := func() func() hash.Hash {\n    return sha512.New\n}(); true", "HMAC"),
        ("for h, i := func() hash.Hash { return sha512.New() }, 0; i < 1; i++", "HMAC-SHA-512"),
        ("for h, i := func() hash.Hash {\n    return sha512.New()\n}, 0; i < 1; i++", "HMAC-SHA-512"),
        ("if h := map[string][]struct{f func() hash.Hash}{\"x\": {{sha512.New}}}[\"x\"][0].f; true", "HMAC"),
        ("if h := map[string][]struct{\n    f func() hash.Hash\n}{\"x\": {{sha512.New}}}[\"x\"][0].f; true", "HMAC"),
    ] {
        let answer = go_source(&format!(r#"package p
import ("crypto/hmac"; "crypto/sha256"; "crypto/sha512"; "hash")
func tag(h func() hash.Hash) {{
    _ = h
    {head} {{
        _ = hmac.New(h, nil)
    }}
}}
func Tag() {{ tag(sha256.New) }}
"#));
        let found = names(&answer);
        assert!(found.iter().any(|name| name == expected), "{head}: {answer}");
        assert!(!found.iter().any(|name| name == "HMAC-SHA-256"), "{head}: {answer}");
        if expected == "HMAC" {
            assert!(unread(&answer).contains("chosen when it runs"), "{head}: {answer}");
        }
    }
}

#[test]
fn go_type_switch_statement_bodies() {
    for subject in [
        "interface{}(x)",
        "interface{\n}(x)",
        "any(Factory(func() hash.Hash { return sha512.New() }))",
        "any(Factory(func() hash.Hash {\n    return sha512.New()\n}))",
    ] {
        let answer = go_source(&format!(
            r#"package p
import ("crypto/hmac"; "crypto/sha256"; "crypto/sha512"; "hash")
type Factory = func() hash.Hash
var _ = sha512.Size
func tag(h func() hash.Hash, x any) {{
    _ = h
    _ = x
    switch h := {subject}.(type) {{
    case func() hash.Hash:
        _ = hmac.New(h, nil)
    }}
}}
func Tag(x any) {{ tag(sha256.New, x) }}
"#
        ));
        let found = names(&answer);
        assert!(
            found.iter().any(|name| name == "HMAC"),
            "{subject}: {answer}"
        );
        assert!(
            !found.iter().any(|name| name == "HMAC-SHA-256"),
            "{subject}: {answer}"
        );
        assert!(
            unread(&answer).contains("chosen when it runs"),
            "{subject}: {answer}"
        );
    }
}

/// A text is a `java.lang.String` in the code of a library as well, and a class of the
/// platform is what a whole package that is imported has.
#[test]
fn the_code_of_a_library_uses_the_types_of_the_platform() {
    for package in ["com.google.common.hash", "com.auth0.jwt.algorithms"] {
        let answer = java_source(&format!(
            "package {package}; import javax.crypto.*;\n\
             class A {{ static Mac made(String name) throws Exception {{\n\
               return Mac.getInstance(name); }}\n\
             Mac used() throws Exception {{ return made(\"HmacSHA256\"); }} }}"
        ));
        let found = &answer["findings"]["cryptography"];
        let found = found.as_array().unwrap().iter();
        let calls = found.filter(|finding| {
            finding["name"] == "HMAC-SHA-256"
                && finding["occurrences"]
                    .to_string()
                    .contains("Mac.getInstance")
        });
        assert_eq!(calls.count(), 1, "{package}: {answer}");
    }
}

#[test]
fn a_windows_lookup_after_a_load_reads_the_actual_name() {
    let mut bytes = include_bytes!("made/lookup-amd64.exe").to_vec();
    // Load the module handle from memory before taking the address of Beep.
    // The 8d 05 in the distance looks like the start of another lea.
    bytes[0x411..0x428].copy_from_slice(&[
        0x48, 0x8b, 0x0d, 0xa0, 0x8d, 0x05, 0x00, // mov rcx, [rip + distance]
        0x48, 0x8d, 0x15, 0xea, 0x0f, 0x00, 0x00, // lea rdx, Beep
        0xff, 0x15, 0x33, 0x10, 0x00, 0x00, // call GetProcAddress
        0x90, 0x90, 0x90,
    ]);
    let read = |bytes: &[u8]| scan("a.exe", bytes, Limits::default());
    let fallback = "only told by names in the file";
    let answer = read(&bytes);
    assert!(
        answer["findings"]["cryptography"]
            .as_array()
            .unwrap()
            .is_empty(),
        "{answer}"
    );
    assert!(!unread(&answer).contains(fallback), "{answer}");

    bytes[0x41b] = 0xe1; // lea rdx, MD5_Init
    let answer = read(&bytes);
    let found = &answer["findings"]["cryptography"][0];
    assert_eq!(found["name"], "MD5", "{answer}");
    assert_eq!(found["occurrences"][0]["evidence"], "library-name");
    assert!(!unread(&answer).contains(fallback), "{answer}");

    // A load into rdx overwrites an earlier name. Even if the call cuts the
    // instruction short, the name is no longer known.
    bytes[0x411..0x418].copy_from_slice(&[0x48, 0x8d, 0x15, 0xf1, 0x0f, 0, 0]);
    for at in [0x418, 0x41c] {
        bytes[0x418..0x41f].fill(0x90);
        bytes[at..at + 3].copy_from_slice(&[0x48, 0x8b, 0x15]);
        let answer = read(&bytes);
        assert!(unread(&answer).contains(fallback), "{answer}");
        assert_eq!(
            answer["findings"]["cryptography"][0]["name"], "MD5",
            "{answer}"
        );
    }
}

/// `clang --target=x86_64-pc-windows-msvc -O2`, or aarch64, and lld-link without a
/// library. One asks `GetProcAddress` for `Beep` alone and has `MD5_Init` as a text. The
/// others also keep the address of `GetProcAddress` in a register and ask it for that.
#[test]
fn a_lookup_that_is_kept_in_a_register_can_ask_for_any_name() {
    let told = |bytes: &[u8]| {
        let answer = scan("a.exe", bytes, Limits::default());
        unread(&answer).contains("MD5_Init")
            || answer["findings"]["cryptography"]
                .as_array()
                .unwrap()
                .iter()
                .any(|finding| finding["name"] == "MD5")
    };
    assert!(!told(include_bytes!("made/lookup-amd64.exe")));
    assert!(told(include_bytes!("made/lookups-amd64.exe")));
    assert!(told(include_bytes!("made/lookups-arm64.exe")));
    // `GP keep = GetProcAddress;` outside of a function, as in SQLite's table.
    assert!(told(include_bytes!("made/lookups-table-amd64.exe")));
    assert!(told(include_bytes!("made/lookups-table-arm64.exe")));
    // `ask(&__imp_GetProcAddress)`, which calls it from there.
    assert!(told(include_bytes!("made/lookups-slot-amd64.exe")));
}

#[test]
fn a_go_list_used_at_many_places_leaves_room_for_the_rest() {
    let mut source =
        String::from("package p\nimport (\"crypto/md5\"; \"crypto/tls\")\nvar s = []uint16{");
    source +=
        &"tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, "
            .repeat(1_000);
    source += "}\nfunc f(c *tls.Config) { md5.New(); ";
    source += &"c.CipherSuites = s; ".repeat(10_000);
    source += "}\n";
    let mut detector = Cryptography::of_source([]);
    let report = walk::bytes(
        source.as_bytes(),
        "a.go",
        &mut [&mut detector],
        Limits::default(),
    );
    let findings = report["findings"]["cryptography"].as_array().unwrap();
    for name in ["MD5", "AES-GCM-128"] {
        assert!(findings.iter().any(|item| item["name"] == name), "{name}");
    }
    let parts = report["detectors"][0]["parts"].to_string();
    assert!(parts.contains("settings were not all read"), "{parts}");
    assert!(!parts.contains("more uses"), "{parts}");
}

#[test]
fn visual_basic_attributes_go_on_with_what_they_are_about() {
    let read = |head: &str| {
        let source = format!(
            "Imports System.Security.Cryptography\n{head}\nPartial Class A\n<Obsolete()> _\n\
             Public Sub New()\nDim h = MD5.Create()\nEnd Sub\nEnd Class\n"
        );
        let mut detector = Cryptography::of_source([]);
        let detectors: &mut [&mut dyn oyzu_cbom::Detector] = &mut [&mut detector];
        walk::bytes(source.as_bytes(), "A.vb", detectors, Limits::default())
    };
    for head in [
        "<Serializable()> _",
        "<Serializable(), _\nObsolete(\"x\")>  _",
        "<Serializable> _\n<Obsolete> _",
        "<Serializable()>",
    ] {
        let answer = read(head);
        assert!(finds(&answer, "MD5"), "{head}: {answer}");
        assert_eq!(state(&answer), "covered", "{head}: {answer}");
    }
    // Something else before it is still told.
    for head in ["<Serializable() _", "<Serializable> Dim x _", "x = _"] {
        assert_eq!(state(&read(head)), "partial", "{head}");
    }
}

/// What a hash gives goes through many functions that ask it for names of their own.
#[test]
fn what_a_hash_gives_does_not_hide_what_comes_after() {
    let mut files = vec![("app/__init__.py".to_owned(), String::new())];
    for module in 0..1500 {
        let next = (module + 1) % 1500;
        let mut code = format!("import hashlib\nfrom . import m{next:04}\n\ndef walk(x):\n");
        for part in 0..12 {
            code += &format!("    m{next:04}.walk(x.part_number_{module}_{part:02}())\n");
        }
        code += "\nwalk(hashlib.md5(b\"a\"))\n";
        files.push((format!("app/m{module:04}.py"), code));
    }
    files.push((
        "app/z_last.py".into(),
        "import hashlib\nhashlib.new(\"sha512\")\n".into(),
    ));
    let files: Vec<_> = files
        .iter()
        .map(|(name, code)| (name.as_str(), b'0', code.as_bytes()))
        .collect();
    let answer = scan("a.tar", &tar(&files), Limits::default());
    assert!(answer.to_string().contains("SHA-512"));
    assert!(!answer.to_string().contains("how much Python"));
}

#[test]
fn many_commands_in_one_line_of_powershell_end_somewhere() {
    let start = "[Security.Cryptography.MD5]::Create()\n";
    let text = format!("{start}{}", "type A=".repeat(limit::size(100_000)));
    let began = Instant::now();
    let answer = scan("a.ps1", text.as_bytes(), Limits::default());
    assert!(began.elapsed() < limit::seconds(5), "{:?}", began.elapsed());
    assert!(finds(&answer, "MD5"), "{answer}");
    assert_ne!(state(&answer), "covered", "{answer}");
}

type Files<T> = &'static [(&'static str, T)];

/// Code of one's own beside a library, or below its types: another file of the same
/// package, a class that extends one of the library, one that is only named in full.
#[rustfmt::skip]
const LIBRARY_SOURCES: &[(&str, Files<&str>)] = &[
    ("split-pkg-kotlin", &[("com/jcraft/jsch/H.kt", r#"package com.jcraft.jsch
fun f(s: Session) = s.connect()"#)]),
    ("split-pkg-same-package-no-import", &[("com/jcraft/jsch/Helper.java", r#"package com.jcraft.jsch;
class Helper { void f(Session s) throws Exception { s.connect(); } }"#)]),
    ("split-pkg-sodium-same-package", &[("com/goterl/lazysodium/interfaces/H.java", r#"package com.goterl.lazysodium.interfaces;
class H { boolean f(SecretBox.Native n, byte[] c, byte[] m, byte[] iv, byte[] k) { return n.cryptoSecretBoxEasy(c, m, m.length, iv, k); } }"#)]),
    ("wild-lib-pkg-shared", &[("app/Main.java", r#"package app;
import com.goterl.lazysodium.interfaces.*;
class Main { boolean f(SecretBox.Native n, byte[] c, byte[] m, byte[] iv, byte[] k) { return n.cryptoSecretBoxEasy(c, m, m.length, iv, k); } }"#), ("patch/Empty.java", r#"package com.goterl.lazysodium.interfaces;
class Empty {}"#)]),
    ("qualified-generic", &[("app/A.java", r#"package app;
class A { Object f(java.util.List<org.bouncycastle.openssl.PEMParser> l) throws Exception { return l.get(0).readObject(); } }"#)]),
    ("extends-bc-import", &[("app/A.java", r#"package app;
import org.bouncycastle.crypto.digests.SHA256Digest;
class A extends SHA256Digest { }
class B { int f(byte[] b) { return new A().doFinal(b, 0); } }"#)]),
    ("extends-bc-qualified", &[("app/A.java", r#"package app;
class A extends org.bouncycastle.crypto.digests.SHA256Digest { }
class B { int f(byte[] b) { return new A().doFinal(b, 0); } }"#)]),
    ("extends-sodium-other-file", &[("app/A.java", r#"package app;
abstract class A implements com.goterl.lazysodium.interfaces.SecretBox.Native { }"#), ("app/B.java", r#"package app;
class B { boolean f(A n, byte[] c, byte[] m, byte[] iv, byte[] k) { return n.cryptoSecretBoxEasy(c, m, m.length, iv, k); } }"#)]),
    ("implements-qualified", &[("app/A.java", r#"package app;
abstract class A implements com.goterl.lazysodium.interfaces.SecretBox.Native {}
class B { boolean f(A n, byte[] c, byte[] m, byte[] iv, byte[] k) { return n.cryptoSecretBoxEasy(c, m, m.length, iv, k); } }"#)]),
    ("extends-jsch-qualified", &[("app/A.java", r#"package app;
abstract class A extends com.jcraft.jsch.ChannelSftp {}
class B { void f(A a) throws Exception { a.connect(); } }"#)]),
    ("kotlin-supertype", &[("app/A.kt", r#"package app
abstract class A : com.goterl.lazysodium.interfaces.SecretBox.Native
fun f(n: A, c: ByteArray, m: ByteArray, iv: ByteArray, k: ByteArray) = n.cryptoSecretBoxEasy(c, m, m.size.toLong(), iv, k)"#)]),
    ("bound", &[("app/A.java", r#"package app;
class A<T extends com.goterl.lazysodium.interfaces.SecretBox.Native> { boolean f(T n, byte[] c, byte[] m, byte[] iv, byte[] k) { return n.cryptoSecretBoxEasy(c, m, m.length, iv, k); } }"#)]),
    ("method-bound", &[("app/A.java", r#"package app;
class A { <T extends com.goterl.lazysodium.interfaces.SecretBox.Native> boolean f(T n, byte[] c, byte[] m, byte[] iv, byte[] k) { return n.cryptoSecretBoxEasy(c, m, m.length, iv, k); } }"#)]),
    ("lambda-argument", &[("app/A.java", r#"package app;
import java.util.function.Function;
class A { Function<com.goterl.lazysodium.interfaces.SecretBox.Native, Boolean> f(byte[] c, byte[] m, byte[] iv, byte[] k) { return n -> n.cryptoSecretBoxEasy(c, m, m.length, iv, k); } }"#)]),
    ("array-argument", &[("app/A.java", r#"package app;
import java.util.*;
class A { Object f(Map<String, org.bouncycastle.openssl.PEMParser[]> l) throws Exception { return l.get("a")[0].readObject(); } }"#)]),
    ("kotlin-bound", &[("app/A.kt", r#"package app
fun <T> f(n: T, c: ByteArray, m: ByteArray, iv: ByteArray, k: ByteArray) where T : com.goterl.lazysodium.interfaces.SecretBox.Native = n.cryptoSecretBoxEasy(c, m, m.size.toLong(), iv, k)"#)]),
];

const SODIUM: &[u8] = include_bytes!("made/libraries/Sodium.class");
const SODIUM_STUB: &[u8] = include_bytes!("made/libraries/SodiumStub.class");
const SFTP: &[u8] = include_bytes!("made/libraries/Sftp.class");
const JSCH_STUB: &[u8] = include_bytes!("made/libraries/JschStub.class");
const INSIDE: &[u8] = include_bytes!("made/libraries/Inside.class");

/// The same in classes: `app` calls the library, and a class in the library's package that
/// isn't the library's is in the same jar, in another one or in another app.
#[rustfmt::skip]
const LIBRARY_CLASSES: &[(&str, Files<Files<&[u8]>>)] = &[
    ("sodium-same-jar", &[("app.jar", &[("app/Sodium.class", SODIUM), ("com/goterl/lazysodium/Stub.class", SODIUM_STUB)])]),
    ("sodium-other-jar", &[("app.jar", &[("app/Sodium.class", SODIUM)]), ("lib.jar", &[("com/goterl/lazysodium/Stub.class", SODIUM_STUB)])]),
    ("jsch-same-jar", &[("app.jar", &[("app/Sftp.class", SFTP), ("com/jcraft/jsch/Stub.class", JSCH_STUB)])]),
    ("jsch-same-package", &[("app.jar", &[("com/jcraft/jsch/Inside.class", INSIDE)])]),
    ("sodium-other-app", &[("a/app.jar", &[("app/Sodium.class", SODIUM)]), ("b/other.jar", &[("com/goterl/lazysodium/Stub.class", SODIUM_STUB)])]),
];

/// Each of them names what it uses of the library, or says that it is unread.
#[test]
fn libraries_beside_own_code_are_never_passed_over() {
    let sources = LIBRARY_SOURCES.iter().map(|(name, files)| {
        let files = files.iter();
        let files = files.map(|(path, text)| (*path, text.as_bytes().to_vec()));
        (true, *name, files.collect::<Vec<_>>())
    });
    let classes = LIBRARY_CLASSES.iter().map(|(name, jars)| {
        let jars = jars.iter().map(|(path, files)| (*path, zip(files)));
        (false, *name, jars.collect::<Vec<_>>())
    });
    let mut silent = Vec::new();
    for (is_source, name, files) in sources.chain(classes) {
        let root = folder(&format!("library-{name}"));
        for (path, bytes) in files {
            let path = root.join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, bytes).unwrap();
        }
        let mut detector = match is_source {
            true => Cryptography::of_source([]),
            false => Cryptography::new([]),
        };
        let answer = walk::artifact(&root, "app", &mut [&mut detector], Limits::default());
        fs::remove_dir_all(root).unwrap();
        if state(&answer) == "covered" && answer["findings"]["cryptography"] == json!([]) {
            silent.push(name);
        }
    }
    assert!(
        silent.is_empty(),
        "read completely without a word: {silent:?}"
    );
}

#[test]
fn basic_platform_calls_keep_their_source_sites() {
    let read = |name: &str, source: &str| {
        let mut detector = Cryptography::of_source([]);
        walk::bytes(
            source.as_bytes(),
            name,
            &mut [&mut detector],
            Limits::default(),
        )
    };
    for (imports, declaration, body) in [
        ("Imports System", "", "Security.Cryptography.MD5.Create()"),
        ("Imports System.Security", "", "Cryptography.MD5.Create()"),
        (
            "Imports System",
            "",
            "Dim h As New Security.Cryptography.MD5CryptoServiceProvider()",
        ),
        (
            "Imports System.Security.Cryptography",
            "Shared ReadOnly Property H As New MD5CryptoServiceProvider",
            "",
        ),
        (
            "Imports System.Security.Cryptography",
            "Property H As New MD5CryptoServiceProvider",
            "",
        ),
        (
            "Imports System.Security.Cryptography",
            "Property H() As MD5 = MD5.Create()",
            "",
        ),
        (
            "Imports System.Security.Cryptography",
            "ReadOnly Property H() As MD5 = MD5.Create()",
            "",
        ),
        (
            "Imports System.Security.Cryptography",
            "Property H() As New MD5CryptoServiceProvider()",
            "",
        ),
        (
            "Imports System.Security.Cryptography",
            "",
            "If False Then\nElse If MD5.Create() Is Nothing Then\nEnd If",
        ),
        (
            "Imports System.Security.Cryptography",
            "",
            "Dim s = \"x\u{201d} : MD5.Create() : Dim t = \u{201c}y\"",
        ),
        (
            "Imports System.Security.Cryptography",
            "",
            "If False Then\nElse MD5.Create()\nEnd If",
        ),
    ] {
        let source =
            format!("{imports}\nClass Sample\n{declaration}\nSub F()\n{body}\nEnd Sub\nEnd Class");
        let answer = read("Sample.vb", &source);
        assert!(finds(&answer, "MD5"), "{answer}");
    }
    let answer = read(
        "Sample.aspx",
        r#"<%@ Page Language="VB" %><%@ Import Namespace="System" %><%= Security.Cryptography.MD5.Create() %>"#,
    );
    assert!(finds(&answer, "MD5"), "{answer}");
    let files = zip(&[
        ("App.vbproj", br#"<Project Sdk="Microsoft.NET.Sdk"/>"#),
        (
            "App.vb",
            b"Module App\nSub F()\nSecurity.Cryptography.MD5.Create()\nEnd Sub\nEnd Module",
        ),
    ]);
    let mut detector = Cryptography::of_source([]);
    let answer = walk::bytes(&files, "app.zip", &mut [&mut detector], Limits::default());
    assert!(finds(&answer, "MD5"), "{answer}");
}

#[test]
fn dotnet_runtime_and_page_forms_have_coverage() {
    for (name, code, finding) in [
        ("Sample.razor", r#"<Comp Make="MD5.Create" N="HashAlgorithmName.MD5" />"#, None),
        ("Sample.master", r#"<%@ Master Language="C#" %><%= System.Security.Cryptography.MD5.Create() %>"#, Some("MD5")),
        ("Sample.asax", r#"<%@ Application Language="C#" %><script runat="server">void F() { System.Security.Cryptography.MD5.Create(); }</script>"#, Some("MD5")),
        ("Sample.asmx", "<%@ WebService %>", None),
        ("Sample.svc", "ordinary service markup", None),
        ("Sample.vbhtml", "<p>Page</p>", None),
        ("Sample.aspx", r#"<object runat="server" class="System.Security.Cryptography.MD5CryptoServiceProvider"/>"#, None),
        ("Sample.vbproj", r#"<Project Sdk="Microsoft.NET.Sdk"><ItemGroup><PackageReference Include="BouncyCastle.Cryptography" Version="2.6.2" /></ItemGroup></Project>"#, None),
        ("Sample.vb", "Module M\nSub F()\nDim cmd = \"openssl enc -aes-256-cbc\"\nShell(cmd)\nEnd Sub\nEnd Module", Some("AES-CBC-256")),
        ("Sample.vb", "Module M\nSub F()\nShell(\"openssl enc -aes-256-cbc\")\nEnd Sub\nEnd Module", Some("AES-CBC-256")),
        ("Sample.vb", "Module M\nSub F()\nInteraction.Shell(\"openssl enc -aes-256-cbc\")\nEnd Sub\nEnd Module", Some("AES-CBC-256")),
        ("Sample.vb", "Imports Microsoft.VisualBasic\nModule M\nSub F()\nInteraction.Shell(\"openssl enc -aes-256-cbc\")\nEnd Sub\nEnd Module", Some("AES-CBC-256")),
        ("Sample.vb", "Module M\nSub F()\nCreateObject(\"CAPICOM.HashedData\")\nEnd Sub\nEnd Module", None),
        ("Sample.vb", "Module M\nSub F()\nCreateObject(\"WScript.Shell\").Run(\"openssl enc -aes-256-cbc\")\nEnd Sub\nEnd Module", None),
        ("Sample.vb", "Imports System\nModule M\nSub F()\nSecurity.Cryptography.Unavailable.Create()\nEnd Sub\nEnd Module", None),
        ("Sample.vb", "Module M\nSub F()\nMy.Computer.Network.DownloadFile(\"https://example.test/data\", \"data\")\nEnd Sub\nEnd Module", None),
        ("Sample.vb", "Class MD5\nFunction ComputeHash() As Integer\nReturn Transform()\nEnd Function\nFunction Transform() As Integer\nReturn 0\nEnd Function\nEnd Class", Some("MD5")),
        ("Sample.razor", "@code { class MD5 { int ComputeHash() => Transform(); int Transform() => 0; } }", Some("MD5")),
    ] {
        let mut detector = Cryptography::of_source([]);
        let answer = walk::bytes(code.as_bytes(), name, &mut [&mut detector], Limits::default());
        if let Some(finding) = finding {
            assert!(finds(&answer, finding), "{name}: {answer}");
        } else {
            assert_ne!(state(&answer), "covered", "{name}: {answer}");
        }
    }
}

#[test]
fn basic_shell_reads_download_options() {
    for call in [
        "Shell",
        "Interaction.Shell",
        "Microsoft.VisualBasic.Interaction.Shell",
    ] {
        let source = format!(
            "Module M\nSub F()\n{call}(\"wget --no-check-certificate https://a.test\")\nEnd Sub\nEnd Module"
        );
        let mut detector = Cryptography::of_source([]);
        let answer = walk::bytes(
            source.as_bytes(),
            "Sample.vb",
            &mut [&mut detector],
            Limits::default(),
        );
        assert!(
            answer.to_string().contains(r#""certificate_check":"off""#),
            "{call}: {answer}"
        );
    }
}

#[test]
fn basic_local_and_type_members_are_distinct() {
    for (body, class) in [
        ("Dim f = Function(md5 As Integer) md5 + 1", "MD5"),
        ("If d.Length > 1 Then\nDim md5 = 3\nEnd If", "MD5"),
        ("For md5 = 1 To 2\nNext", "MD5"),
        ("For Each md5 In d\nNext", "MD5"),
        ("Try\nCatch md5 As Exception\nEnd Try", "MD5"),
        (
            "If d.Length > 1 Then\nDim aes As String = \"x\"\nEnd If",
            "Aes",
        ),
    ] {
        let source = format!(
            "Imports System.Security.Cryptography\nClass K\nSub F(d As Byte())\n{body}\nDim h = {class}.Create()\nEnd Sub\nEnd Class"
        );
        let mut detector = Cryptography::of_source([]);
        let answer = walk::bytes(
            source.as_bytes(),
            "Sample.vb",
            &mut [&mut detector],
            Limits::default(),
        );
        assert!(
            finds(&answer, &class.to_ascii_uppercase()),
            "{body}: {answer}"
        );
    }
}

#[test]
fn basic_names_end_with_their_blocks() {
    let mut failed = Vec::new();
    for (name, body, expected) in [
        ("ownblk", "If d.Length > 1 Then\nDim aes As New Own\naes.Create()\nEnd If\nDim h = Aes.Create()", &["AES"][..]),
        ("ownfor", "For Each md5 As Own In {New Own}\nmd5.Create()\nNext\nDim h = MD5.Create()", &["MD5"][..]),
        ("ownonly", "Dim md5 As New Own\nmd5.Create()", &[][..]),
        ("lam", "Dim f = Function(md5 As Own) md5.Create()\nDim h = MD5.Create()", &["MD5"][..]),
        ("lam2", "Dim f = Sub(md5 As Own)\nmd5.Create()\nEnd Sub\nDim h = MD5.Create()", &["MD5"][..]),
        ("using", "Using sha1 = System.Security.Cryptography.SHA256.Create()\nEnd Using\nDim h = SHA1.Create()", &["SHA-1", "SHA-256"][..]),
        ("whil", "Dim i = 0\nWhile i < 2\nDim md5 = New Own\ni += md5.Create()\nEnd While\nDim h = MD5.Create()", &["MD5"][..]),
        ("trys", "Try\nDim md5 = New Own\nmd5.Create()\nFinally\nDim h = MD5.Create()\nEnd Try", &["MD5"][..]),
        ("catch", "Try\nThrow New Own()\nCatch md5 As Own When md5.Create() > 0\nmd5.Create()\nEnd Try\nDim h = MD5.Create()", &["MD5"][..]),
        ("sel", "Select Case d.Length\nCase 1\nDim md5 = New Own\nmd5.Create()\nCase Else\nDim h = MD5.Create()\nEnd Select", &["MD5"][..]),
        ("ifelse", "If d.Length = 1 Then\nDim md5 = New Own\nmd5.Create()\nElse\nDim h = MD5.Create()\nEnd If", &["MD5"][..]),
        ("elseif", "If d.Length = 1 Then\nDim md5 = New Own\nElseIf d.Length = 2 Then\nDim h = MD5.Create()\nEnd If", &["MD5"][..]),
        ("for", "For md5 As Integer = 0 To 2\nNext\nDim h = MD5.Create()", &["MD5"][..]),
        ("after", "Dim md5 As New Own\nIf d.Length = 1 Then\nDim aes As New Own\naes.Create()\nEnd If\nmd5.Create()", &[][..]),
        ("twice", "Dim f = Function(md5 As Own) md5.Create()\nIf d.Length = 1 Then\nDim md5 As New Own\nmd5.Create()\nEnd If\nDim h = MD5.Create()", &["MD5"][..]),
    ] {
        let src = format!("Imports System\nImports System.Security.Cryptography\nPublic Class Own\nInherits Exception\nPublic Function Create() As Integer\nReturn 1\nEnd Function\nEnd Class\nPublic Class K\nPublic Shared Sub Go(d As Byte())\n{body}\nEnd Sub\nEnd Class");
        let mut reader = Cryptography::of_source([]);
        let answer = walk::bytes(src.as_bytes(), "A.vb", &mut [&mut reader], Limits::default());
        for algorithm in ["AES", "MD5", "SHA-1", "SHA-256"] {
            if finds(&answer, algorithm) != expected.contains(&algorithm) {
                failed.push(format!("{name} {algorithm}: {answer}"));
            }
        }
    }
    assert!(failed.is_empty(), "{}", failed.join("\n"));
}

#[test]
fn an_open_basic_block_ends_with_its_method() {
    let source = "Imports System.Security.Cryptography\nClass K\nSub Broken()\nIf True Then\nDim md5 As Object\nEnd Sub\nSub NextOne()\nMD5.Create()\nEnd Sub\nEnd Class";
    let mut detector = Cryptography::of_source([]);
    let answer = walk::bytes(
        source.as_bytes(),
        "A.vb",
        &mut [&mut detector],
        Limits::default(),
    );
    assert!(finds(&answer, "MD5"), "{answer}");
    assert_ne!(state(&answer), "covered", "{answer}");
}

#[test]
fn basic_initializers_and_callbacks_use_dotnet_semantics() {
    let read = |body: &str| {
        let source = format!("Imports System.Net\nImports System.Security.Cryptography\nModule Sample\nSub F()\n{body}\nEnd Sub\nEnd Module");
        let mut detector = Cryptography::of_source([]);
        walk::bytes(
            source.as_bytes(),
            "Sample.vb",
            &mut [&mut detector],
            Limits::default(),
        )
    };
    let answer = read("Dim a = New AesManaged() With {.Mode = CipherMode.ECB, .KeySize = 128}");
    assert!(finds(&answer, "AES-ECB"), "{answer}");
    for owner in ["ServicePointManager", "System.Net.ServicePointManager"] {
        let answer = read(&format!(
            "{owner}.ServerCertificateValidationCallback = Function(a, b, c, d) True"
        ));
        assert!(
            answer.to_string().contains(r#""certificate_check":"off""#),
            "{answer}"
        );
    }
}

/// Many branches on one line are reported as not read.
#[test]
fn basic_branches_on_one_line_are_bounded() {
    for (first, again) in [
        ("If b Then\n", "Else "),
        ("If b Then\n", "ElseIf b Then "),
        ("If b Then\n", "Else If b Then "),
        ("", "If b Then "),
    ] {
        let body = format!("{first}{}x()\n", again.repeat(40_000));
        let class =
            format!("Public Class K\nPublic Sub Go(b As Boolean)\n{body}End Sub\nEnd Class\n");
        let page = format!("<%@ Page Language=\"VB\" %>\n<% {body} %>\n");
        for (file, source) in [("A.vb", class), ("A.aspx", page)] {
            let mut detector = Cryptography::of_source([]);
            let answer = walk::bytes(
                source.as_bytes(),
                file,
                &mut [&mut detector],
                Limits::default(),
            );
            assert_ne!(state(&answer), "covered", "{file}, {again}: {answer}");
        }
    }
    // A few of them are ordinary code.
    let source = "Imports System.Security.Cryptography\nPublic Class K\nPublic Sub Go(b As Boolean)\nIf b Then\nx()\nElse Dim h = MD5.Create()\nEnd If\nEnd Sub\nEnd Class\n";
    let mut detector = Cryptography::of_source([]);
    let answer = walk::bytes(
        source.as_bytes(),
        "A.vb",
        &mut [&mut detector],
        Limits::default(),
    );
    assert!(finds(&answer, "MD5"), "{answer}");
}

/// What Razor's own compiler takes for code, for text, or for neither.
#[test]
fn razor_forms_are_read_or_reported() {
    const CALL: &str = "MD5.HashData(b)";
    let imports = "@using System.Security.Cryptography\n";
    let state_of = |body: &str| {
        let source = format!("{imports}{}", body.replace("CALL", CALL));
        let mut detector = Cryptography::of_source([]);
        let answer = walk::bytes(
            source.as_bytes(),
            "Sample.cshtml",
            &mut [&mut detector],
            Limits::default(),
        );
        (finds(&answer, "MD5"), state(&answer) == "covered")
    };
    for body in [
        "@Model!.F(CALL)",
        "@Model!(CALL)",
        "@Model![CALL]",
        "@Model?[CALL]",
        "@Model!?[CALL]",
        "@Model!?.F(CALL)",
        "@await\tF(CALL)",
        "@await\u{a0}F(CALL)",
        "@if (a) { } @* c *@ else { CALL; }",
        "@if (a) { }\n@* c *@ @* d *@\nelse if (a) { CALL; }",
        "@if (a) { } /* c */ else { CALL; }",
        "@if (a) { } // c\n else { CALL; }",
        "_@CALL",
        "@section S { // @CALL\n }",
        "@section S { /* @CALL */ }",
        "@section S { it's \"x } @CALL",
        "@section S { a { b } @CALL c }",
    ] {
        assert_eq!(state_of(body), (true, true), "{body}");
    }
    for body in [
        "\u{b2}@CALL",
        "\u{2160}@CALL",
        "<my-tag size=\"CALL.Length\"></my-tag>",
        "<p size='MD5 . HashSizeInBytes'></p>",
        "<p size=MD5/**/.HashSizeInBytes></p>",
        "<p size=\"@(1) + CALL.Length\"></p>",
        "<p class=\"@F(\">\")\" size=\"MD5.HashSizeInBytes\"></p>",
        "@using Q = System.Security.Cryptography.MD5\n<p size=\"Q.HashSizeInBytes\"></p>",
        "@using static System.Security.Cryptography.MD5\n<p size=\"HashSizeInBytes\"></p>",
        "@functions { void F() { <p>\"</p> CALL; <p>\"</p> } }",
        "@functions { void F() { <!-- \" --> CALL; <!-- \" --> } }",
        "@functions { void F() { switch (1) { case 1: <p>\"</p> CALL; <p>\"</p> break; } } }",
    ] {
        assert!(!state_of(body).1, "{body}");
    }
    for body in [
        "a@CALL",
        "<p>We use MD5. The rest is SHA-1.</p>",
        "Hi @name! See MD5 (CALLED so).",
        "me@example.com",
    ] {
        let body = body.replace("CALLED", "called");
        assert_eq!(state_of(&body), (false, true), "{body}");
    }
}

#[test]
fn web_pages_report_what_other_files_and_controls_bring() {
    for body in [
        "<!-- #include file=\"other.inc\" -->",
        "<!--#INCLUDE virtual=\"/other.inc\"-->",
        "<asp:ObjectDataSource runat=\"server\" TypeName=\"System.Security.Cryptography.MD5\" SelectMethod=\"Create\"/>",
    ] {
        let source = format!("<%@ Page Language=\"C#\" %>{body}");
        let mut detector = Cryptography::of_source([]);
        let answer = walk::bytes(source.as_bytes(), "Sample.aspx", &mut [&mut detector], Limits::default());
        assert_ne!(state(&answer), "covered", "{body}: {answer}");
    }
}

#[test]
fn lockfile_owner_evidence_bounds_repeated_calls() {
    let mut source = String::from("using Org.BouncyCastle.Crypto.Digests; class App { void F(){\n");
    source.push_str(&"new Sha256Digest();\n".repeat(2048));
    source.push_str("} }");
    is_cheap_source("App.cs", source.as_bytes());
}

#[test]
fn lockfile_records_have_a_limit_and_secrets_stay_out() {
    let many = format!("packages:\n{}", "  unrelated@1.0: {}\n".repeat(500_001));
    for (file, text) in [
        ("pnpm-lock.yaml", many.as_str()),
        ("app/pnpm-lock.yaml", many.as_str()),
        ("app/poetry.lock", many.as_str()),
        ("app/yarn.lock", "crypto-js@^4:\n"),
        ("app/pnpm-lock.yaml", "packages:\n  crypto-js:\n"),
        (
            "app/package-lock.json",
            r#"{"packages":{"node_modules/crypto-js":{"version":"https://SECRET@host"}}, "bad":"#,
        ),
    ] {
        let mut detector = Cryptography::of_source([]);
        let answer = walk::bytes(
            text.as_bytes(),
            file,
            &mut [&mut detector],
            Limits::default(),
        );
        assert!(answer.to_string().contains("lock file"), "{answer}");
        assert!(!answer.to_string().contains("SECRET"));
    }
}

#[test]
fn basic_texts_end_at_every_quote_the_compiler_knows() {
    let source = "Imports System.Security.Cryptography\nModule M\nSub F(d As Byte())\nDim a = \"x\u{ff02} : MD5.HashData(d) : Dim b = \u{ff02}y\"\nDim c = 1 \u{ff07} \"\nSHA1.HashData(d)\nEnd Sub\nEnd Module";
    let mut detector = Cryptography::of_source([]);
    let answer = walk::bytes(
        source.as_bytes(),
        "Sample.vb",
        &mut [&mut detector],
        Limits::default(),
    );
    for name in ["MD5", "SHA-1"] {
        assert!(finds(&answer, name), "{name}: {answer}");
    }
}

#[test]
fn cipher_lists_of_other_shapes_keep_their_names() {
    for (file, text) in [
        (
            "a.yaml",
            "cipher_suites:\n- name: AES128-SHA\n- name: DES-CBC3-SHA\n",
        ),
        (
            "a.yaml",
            "cipher_suites:\n  new: [AES128-SHA]\n  old: DES-CBC3-SHA\n",
        ),
        (
            "a.yaml",
            "cipher_suites: {new: [AES128-SHA], old: DES-CBC3-SHA}\n",
        ),
        (
            "a.yaml",
            "tls_params:\n  cipher_suites:\n  - - AES128-SHA\n    - DES-CBC3-SHA\n",
        ),
        (
            "a.json",
            r#"{"cipherSuites":[{"name":"AES128-SHA"},{"name":"DES-CBC3-SHA"}]}"#,
        ),
        (
            "a.yaml",
            "cipher_suites:\n- !other AES128-SHA\n- DES-CBC3-SHA\n",
        ),
    ] {
        let answer = scan(file, text.as_bytes(), Limits::default());
        for name in ["AES-CBC-128", "3DES-CBC"] {
            assert!(finds(&answer, name), "{name} in {text}: {answer}");
        }
        assert!(!unread(&answer).contains("TLS list"), "{text}: {answer}");
    }
}

#[test]
fn caddy_reports_groups_from_active_settings() {
    let text = b"(unused) {
 tls {
  curves secp384r1
 }
}
a.test {
 import missing
 reverse_proxy https://b.test {
  transport http {
   tls_curves x25519
   tls_curves secp256r1
  }
 }
}
";
    let answer = scan("Caddyfile", text, Limits::default());
    assert!(finds(&answer, "ECDH-P-256"), "{answer}");
    for name in ["X25519", "ECDH-P-384"] {
        assert!(!finds(&answer, name), "{answer}");
    }
    assert!(unread(&answer).contains("Caddyfile:7 (import)"), "{answer}");
}

#[test]
fn caddy_continuations_work_with_both_line_endings() {
    for continued in ["curves \\\n  x25519", "curves x25519\\\n  secp256r1"] {
        let lf = format!("a.test {{\n tls {{\n  {continued}\n }}\n}}\n");
        let first = scan("Caddyfile", lf.as_bytes(), Limits::default());
        let crlf = lf.replace('\n', "\r\n");
        let second = scan("Caddyfile", crlf.as_bytes(), Limits::default());
        assert!(finds(&first, "X25519"), "{first}");
        assert_eq!(first["findings"], second["findings"], "{second}");
        assert_eq!(unread(&first), unread(&second), "{second}");
    }
}

#[test]
fn openssl_checks_the_shape_of_group_lists() {
    for value in [
        "+X25519",
        "X25519::P-256",
        "X25519/",
        "X25519,P-256",
        "**X25519",
    ] {
        for (file, directive) in [
            ("openssl.cnf", format!("Groups = {value}")),
            (
                "nginx.conf",
                format!("server {{ ssl_conf_command Groups {value}; }}"),
            ),
            ("httpd.conf", format!("SSLOpenSSLConfCmd Groups {value}")),
            ("stunnel.conf", format!("config = Groups:{value}")),
        ] {
            let answer = scan(file, directive.as_bytes(), Limits::default());
            assert!(!finds(&answer, "X25519"), "{file}: {answer}");
            assert!(!unread(&answer).is_empty(), "{file}: {answer}");
        }
    }
    let answer = scan(
        "openssl.cnf",
        b"Groups = X25519:?-X25519 / *P-256",
        Limits::default(),
    );
    assert!(!finds(&answer, "X25519"), "{answer}");
    assert!(finds(&answer, "ECDH-P-256"), "{answer}");
}

#[test]
fn envoy_list_checks_stay_in_their_tls_object() {
    let text = br#"
settings: {tls_params: {cipher_suites: DES-CBC3-SHA}}
typed_config:
  common_tls_context:
    tls_params:
      cipher_suites: AES256-SHA
      ecdh_curves: [X25519, 23]
  "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
---
tls_params:
  cipher_suites: AES128-SHA
"#;
    let answer = scan("settings.yaml", text, Limits::default());
    for name in ["3DES-CBC", "AES-CBC-128", "X25519"] {
        assert!(finds(&answer, name), "{name}: {answer}");
    }
    for name in ["AES-CBC-256", "ECDH-P-256"] {
        assert!(!finds(&answer, name), "{name}: {answer}");
    }
    let reasons = unread(&answer);
    assert!(
        reasons.contains("settings.yaml:6") && reasons.contains("settings.yaml:7"),
        "{answer}"
    );
    assert!(
        !reasons.contains("settings.yaml:2") && !reasons.contains("settings.yaml:11"),
        "{answer}"
    );
}

#[test]
fn envoy_notes_only_the_unread_part_of_a_cipher_list() {
    let answer = scan(
        "envoy.yaml",
        b"tls_params:\n  cipher_suites: [AES128-SHA, {name: DES-CBC3-SHA}]\n",
        Limits::default(),
    );
    assert!(finds(&answer, "AES-CBC-128"), "{answer}");
    assert!(!finds(&answer, "3DES-CBC"), "{answer}");
    assert!(unread(&answer).contains("envoy.yaml:2"), "{answer}");
}

#[test]
fn native_system_header_context() {
    let source: &[u8] =
        b"#include \"nested/api.h\"\nvoid f(void) { use(&aes_desc); sha256_init(&s); }";
    let api: &[u8] = b"#include \"../types.h\"\n";
    let types: &[u8] = b"#include \"nested/api.h\"\n#include <libtomcrypt/tomcrypt_cipher.h>\n";
    let files = [
        ("src/work.c", b'0', source),
        ("src/nested/api.h", b'0', api),
        ("src/types.h", b'0', types),
    ];
    let a = scan("checkout.tar", &tar(&files), Limits::default());
    let mut backwards = files;
    backwards.reverse();
    let b = scan("checkout.tar", &tar(&backwards), Limits::default());
    assert_eq!(
        a["findings"]["cryptography"], b["findings"]["cryptography"],
        "{a}\n{b}"
    );
    assert!(finds(&a, "AES") && finds(&a, "SHA-256"), "{a}");
    let extra: &[u8] = b"#include \"../../other.h\"\nvoid f(void) { sha256_init(&s); }";
    let a = scan(
        "checkout.tar",
        &tar(&[("src/work.c", b'0', extra), ("other.h", b'0', types)]),
        Limits::default(),
    );
    assert!(!finds(&a, "SHA-256"), "{a}");
    assert_eq!(state(&a), "partial", "{a}");
}

#[test]
fn native_system_header_spellings() {
    for directive in [
        "#include \"libtomcrypt/src/headers/tomcrypt.h\"",
        "#include <libtomcrypt/tomcrypt.h>",
        "#include \"../tomcrypt.h\"",
        "#include <tomcrypt_cipher.h>",
        "#import \"tomcrypt.h\"",
        "#include_next <tomcrypt.h>",
        "#define H <tomcrypt.h>\n#include H",
    ] {
        let text = format!("{directive}\nvoid f(void) {{ sha256_init(&s); }}");
        let answer = scan("dir/work.c", text.as_bytes(), Limits::default());
        assert!(finds(&answer, "SHA-256"), "{directive}: {answer}");
    }
    for directive in [
        "#include \"pkcs11/pkcs11.h\"",
        "#include <p11-kit/pkcs11.h>",
    ] {
        let text = format!("{directive}\nvoid f(void) {{ C_DigestInit(session, &mechanism); }}");
        assert_eq!(
            state(&scan("work.c", text.as_bytes(), Limits::default())),
            "partial"
        );
    }
}

#[test]
fn native_system_descriptors_and_families() {
    let text = b"#include <tomcrypt.h>\nstruct option row[] = { { &aes_desc, 32, 16 } };\n\
        void f(void) { use(&md5_desc); md5_desc.process(&state, in, len); }";
    let answer = scan("a.c", text, Limits::default());
    assert!(finds(&answer, "AES") && finds(&answer, "MD5"), "{answer}");
    let text = b"#include <tomcrypt.h>\nvoid f(void) { int aes_desc = 0; use(&aes_desc); }";
    assert!(!finds(&scan("b.c", text, Limits::default()), "AES"));
    for call in [
        "blake2b_256_init",
        "chacha20poly1305_init",
        "sosemanuk_setup",
        "katja_make_key",
    ] {
        let text = format!("#include <tomcrypt.h>\nvoid f(void) {{ {call}(); }}");
        let answer = scan("a.c", text.as_bytes(), Limits::default());
        assert_eq!(state(&answer), "partial", "{answer}");
    }
    let text = b"#include <tomcrypt.h>\nvoid f(void) { zeromem(ptr, len); adler32_init(&s); }";
    assert_eq!(
        state(&scan("checksum.c", text, Limits::default())),
        "covered"
    );
}

#[test]
fn native_system_import_classification() {
    let mut bytes = built("system-tomcrypt.so.zst");
    let from = b"register_hash\0";
    let to = b"blake2b_init\0\0";
    let mut changed = false;
    for at in 0..bytes.len().saturating_sub(from.len()) {
        if &bytes[at..at + from.len()] == from {
            bytes[at..at + to.len()].copy_from_slice(to);
            changed = true;
        }
    }
    assert!(changed);
    let answer = scan("fixture.so", &bytes, Limits::default());
    assert!(unread(&answer).contains("blake2b_init"), "{answer}");
}

#[test]
fn native_system_nss_signatures_and_key_sizes() {
    let answer = scan(
        "nss.c",
        b"#include <cryptohi.h>\nvoid f(void) { \
            SEC_SignData(out, in, len, key, SEC_OID_PKCS1_SHA256_WITH_RSA_ENCRYPTION); \
            SECKEY_CreateRSAPrivateKey(3072, &pub, arg); }",
        Limits::default(),
    );
    assert!(finds(&answer, "RSASSA-PKCS1"), "{answer}");
    assert!(finds(&answer, "SHA-256"), "{answer}");
    assert!(finds(&answer, "RSA-3072"), "{answer}");
}

#[test]
fn native_system_header_search_is_bounded() {
    let mut files = vec![(
        "start.c".to_owned(),
        "#include \"h0.h\"\nvoid f(void) { sha256_init(&s); }".to_owned(),
    )];
    for at in 0..24 {
        files.push((format!("h{at}.h"), format!("#include \"h{}.h\"\n", at + 1)));
    }
    files.push(("h24.h".to_owned(), "#include <tomcrypt.h>\n".to_owned()));
    let entries: Vec<_> = files
        .iter()
        .map(|(name, text)| (name.as_str(), b'0', text.as_bytes()))
        .collect();
    let answer = scan("headers.tar", &tar(&entries), Limits::default());
    assert!(!finds(&answer, "SHA-256"), "{answer}");
    assert!(unread(&answer).contains("include chain"), "{answer}");
}

#[test]
fn native_system_provider_diagnostics() {
    for call in [
        "DTLS_ImportFD",
        "SSL_BadCertHook",
        "SSL_AuthCertificateHook",
        "SSL_VersionRangeSet",
        "ssh_channel_new",
        "ssh_userauth_password",
        "ssh_pki_generate",
        "gss_init_sec_context",
    ] {
        let source = format!("void f(void) {{ {call}(); }}");
        let answer = scan("provider.c", source.as_bytes(), Limits::default());
        assert_eq!(state(&answer), "partial", "{call}: {answer}");
    }
    let source = b"void f(void) { ssh_key_import(); }";
    let answer = scan("provider.c", source, Limits::default());
    assert_eq!(state(&answer), "covered", "{answer}");
    let source = b"#include <libssh/libssh.h>\nvoid f(void) { ssh_key_import(); }";
    let answer = scan("provider.c", source, Limits::default());
    assert_eq!(state(&answer), "partial", "{answer}");
}

#[test]
fn native_system_alternate_spellings() {
    for (source, algorithm) in [
        (
            "void f(void) { crypt_gensalt(\"$2b$\", 0, 0, 0); }",
            "bcrypt",
        ),
        ("void f(void) { xcrypt(p, \"$6$s$\"); }", "sha512crypt"),
        (
            "#include <crypt.h>\nvoid f(void) { setkey(k); encrypt(b, 0); }",
            "DES",
        ),
        (
            "#define NS CryptoPP\nvoid f() { NS::SHA256 hash; }",
            "SHA-256",
        ),
    ] {
        let answer = scan("provider.cpp", source.as_bytes(), Limits::default());
        assert!(finds(&answer, algorithm), "{source}: {answer}");
    }
    let answer = scan(
        "provider.cpp",
        b"namespace CryptoPP { void f() { SHA256 hash; } }",
        Limits::default(),
    );
    assert_eq!(state(&answer), "partial", "{answer}");
}

#[test]
fn native_system_header_names_and_function_lists() {
    for (header, expression, symbol) in [
        (
            "tomcrypt.h",
            "blake2bmac_init(&s, 32, k, 16)",
            "blake2bmac_init",
        ),
        (
            "tomcrypt.h",
            "blake2smac_memory(k,16,a,b,o,&l)",
            "blake2smac_memory",
        ),
        (
            "tomcrypt.h",
            "chacha20_prng_read(o,9,&s)",
            "chacha20_prng_read",
        ),
        ("tomcrypt.h", "chc_init(&s)", "chc_init"),
        (
            "nss/pk11sdr.h",
            "PK11SDR_Encrypt(a,b,c,d)",
            "PK11SDR_Encrypt",
        ),
        (
            "nss/ssl.h",
            "SSL_ConfigSecureServer(fd,c,k,ssl_kea_rsa)",
            "SSL_ConfigSecureServer",
        ),
        (
            "nss/ssl.h",
            "SSL_OptionSet(fd,SSL_ENABLE_SSL3,1)",
            "SSL_OptionSet",
        ),
        (
            "nss/cms.h",
            "NSS_CMSEncoder_Start(a,b,c,d,e,g,h,i,j,k,l)",
            "NSS_CMSEncoder_Start",
        ),
        ("pkcs11.h", "f->C_DigestInit(s, &m)", "C_DigestInit"),
        ("pkcs11.h", "(*f->C_DigestInit)(s, &m)", "C_DigestInit"),
        (
            "pkcs11.h",
            "f->C_VerifyUpdate(s, data, len)",
            "C_VerifyUpdate",
        ),
    ] {
        let text = format!("#include <{header}>\nvoid f(void) {{ {expression}; }}");
        let answer = scan("a.c", text.as_bytes(), Limits::default());
        assert_eq!(state(&answer), "partial", "{answer}");
        assert!(unread(&answer).contains(symbol), "{answer}");
    }
}

#[test]
fn native_system_pkcs7_identifiers_and_project_functions() {
    let text = b"#include <nss/secpkcs7.h>\nvoid f(void) { \
        SEC_PKCS7CreateEnvelopedData(a,b,c,SEC_OID_DES_EDE3_CBC,168,d,e); \
        SEC_PKCS7CreateSignedData(a,b,c,SEC_OID_SHA1,d,e,g); }";
    let answer = scan("a.c", text, Limits::default());
    assert!(
        finds(&answer, "3DES-CBC") && finds(&answer, "SHA-1"),
        "{answer}"
    );

    let source: &[u8] = b"#include <tomcrypt.h>\n#include \"local.h\"\n\
        void f(void) { rng_seed(1); blake2bmac_init(&s, 32, k, 16); }";
    let header: &[u8] = b"void rng_seed(int);";
    for files in [
        [("a.c", b'0', source), ("local.h", b'0', header)],
        [("local.h", b'0', header), ("a.c", b'0', source)],
    ] {
        let answer = scan("project.tar", &tar(&files), Limits::default());
        assert_eq!(state(&answer), "partial", "{answer}");
        assert!(unread(&answer).contains("blake2bmac_init"), "{answer}");
        assert!(!unread(&answer).contains("rng_seed"), "{answer}");
    }
}

#[test]
fn wifi_settings_bound_repeated_values() {
    let repeated = format!("wpa_key_mgmt={}PRIVATE_MARKER\n", "SAE-EXT-KEY ".repeat(65));
    let answer = scan("hostapd.conf", repeated.as_bytes(), Limits::default());
    assert!(
        finds(&answer, "SAE") && unread(&answer).contains("has more settings"),
        "{answer}"
    );
    assert!(!answer.to_string().contains("PRIVATE_MARKER"));
    let text = format!("rsn_pairwise={}\n", "CCMP ".repeat(80_000));
    let answer = scan("hostapd.conf", text.as_bytes(), Limits::default());
    assert_eq!(answer["detectors"][0]["state"], "partial", "{answer}");
    assert!(finds(&answer, "AES-CCM-128"), "{answer}");
    let xml = format!("<WLANProfile><MSM><security><authEncryption><encryption>AES{}</encryption></authEncryption></security></MSM></WLANProfile>", "<![CDATA[X]]>".repeat(66_000));
    let answer = scan("net.xml", xml.as_bytes(), Limits::default());
    assert_eq!(answer["detectors"][0]["state"], "not-covered", "{answer}");
    assert!(unread(&answer).contains("has more settings"), "{answer}");
    assert!(!finds(&answer, "AES-CCM-128"), "{answer}");
}

#[test]
fn native_parameter_calls() {
    let source = include_bytes!("corpus/built/native-parameters.cpp");
    for answer in [
        scan("demo.c", source, Limits::default()),
        scan("demo.cpp", source, Limits::default()),
        scan(
            "demo.so",
            &built("native-parameters.so.zst"),
            Limits::default(),
        ),
    ] {
        for name in [
            "LMS_SHA256_H5_W1",
            "ML-DSA-87",
            "SHA256_192_L1_H20_W2",
            "XMSS-SHA2_10_256",
            "ML-KEM-1024",
            "ML-DSA-44",
            "ML-KEM-768",
            "ML-DSA-65",
            "ML-KEM-512",
            "SLH-DSA-SHA2-128s",
            "X25519 + ML-KEM-768",
        ] {
            assert!(finds(&answer, name), "{name}: {answer}");
        }
    }
}

#[test]
fn native_parameter_lms_triples_need_an_exact_header_choice() {
    let read = |file, body: &str| {
        let source = format!("#include <wolfssl/wolfcrypt/lms.h>\nvoid demo(void) {{ {body} }}");
        scan(file, source.as_bytes(), Limits::default())
    };
    for file in ["demo.c", "demo.cpp"] {
        let a = read(file, "wc_LmsKey_SetParameters(k, 2, 10, 8);");
        assert!(finds(&a, "L2_H10_W8"), "{a}");
        let a = read(file, "wc_LmsKey_SetParameters(&keys[i], 2U, 012, 0x8);");
        assert!(finds(&a, "L2_H10_W8"), "{a}");
        for args in [
            "k, 2, 010, 8",
            "k, 2, 10, runtime",
            "k, 2, 10, 8 == x",
            "k, 2, 10, 8, 1",
            "k, 1, 10, 1",
            "k, 2, 10",
        ] {
            let a = read(file, &format!("wc_LmsKey_SetParameters({args});"));
            assert!(!finds(&a, "L2_H10_W8") && !finds(&a, "L1_H10_W1"), "{a}");
            assert!(
                unread(&a).contains("chooses an algorithm when it runs"),
                "{a}"
            );
        }
        let a = read(file, "obj.wc_LmsKey_SetParameters(k, 2, 10, 8);");
        assert!(!finds(&a, "L2_H10_W8"), "{a}");
        let a = read(file, "wc_LmsKey_SetParameters(k, 4, 10, 8);");
        assert!(finds(&a, "L4_H10_W8"), "{a}");
        let a = scan(
            file,
            b"void demo(void) { wc_LmsKey_SetParameters(k, 2, 10, 8); }",
            Limits::default(),
        );
        assert!(!finds(&a, "L2_H10_W8"), "{a}");
    }
}

#[test]
fn native_parameter_lms_enum_requires_a_known_choice() {
    for value in ["0", "56", "WC_LMS_PARM_SHA256_192_L1_H20_W1", "runtime"] {
        let source = format!("#include <wolfssl/wolfcrypt/lms.h>\nvoid f(void) {{ wc_LmsKey_SetLmsParm(k, {value}); }}");
        let a = scan("demo.c", source.as_bytes(), Limits::default());
        assert!(
            !finds(&a, "LMS") && unread(&a).contains("chooses an algorithm"),
            "{a}"
        );
    }
}

#[test]
fn native_parameter_context() {
    let source = b"#include <oqs/oqs.h>\n#include <wolfssl/wolfcrypt/lms.h>\n\
        void demo(void) { OQS_SIG_new(OQS_SIG_alg_ml_dsa_44);\
        OQS_SIG_STFL_new(OQS_SIG_STFL_alg_lms_sha256_h5_w1);\
        wc_LmsKey_SetLmsParm(k, WC_LMS_PARM_L2_H10_W8);\
        if (x == OQS_KEM_alg_ml_kem_1024) return;\
        OQS_SIG_new(x == OQS_SIG_alg_ml_dsa_87); }";
    let a = scan("demo.c", source, Limits::default());
    for name in ["ML-DSA-44", "LMS_SHA256_H5_W1", "L2_H10_W8"] {
        assert!(finds(&a, name), "{name}: {a}");
    }
    assert!(!finds(&a, "ML-KEM-1024") && !finds(&a, "ML-DSA-87"), "{a}");
    let a = scan(
        "local.c",
        b"void demo(void) { OQS_SIG_ml_dsa_44_new(); wc_MlKemKey_Init(k, 1, 0, 0); }",
        Limits::default(),
    );
    assert!(!finds(&a, "ML-DSA") && !finds(&a, "ML-KEM"), "{a}");
}

#[test]
fn package_checksum_entries_have_a_limit() {
    let mut data = b"#mtree\n".to_vec();
    data.extend(b"./a type=file\n".repeat(1_000_000));
    let answer = scan(".MTREE", &data, Limits::default());
    assert!(
        unread(&answer).contains("too many package checksum entries"),
        "{answer}"
    );
}

#[test]
fn html_keeps_markup_in_archive_names_as_text() {
    let folder = folder("html-names");
    let file = folder.join("report.zip");
    let name = "a&'\"><script>alert(1)</script>.sh";
    fs::write(
        &file,
        zip(&[(name, b"#!/bin/sh\nsha256sum test\n"), ("<img>.pyx", b"x")]),
    )
    .unwrap();
    let result = Command::new(env!("CARGO_BIN_EXE_oyzu-cbom"))
        .args(["scan", "--format", "html"])
        .arg(file)
        .output()
        .unwrap();
    fs::remove_dir_all(folder).unwrap();
    assert!(result.status.success());
    let report = String::from_utf8(result.stdout).unwrap();
    assert!(!report.contains("<script>alert"));
    assert!(report.contains("&lt;script&gt;alert(1)&lt;/script&gt;"));
    assert!(report.contains("&amp;&#39;&quot;&gt;"));
    assert!(report.contains("&lt;img&gt;.pyx"));
    let (_, data) = report.split_once("type=\"application/json\">").unwrap();
    let data = data.split_once("</script>").unwrap().0;
    assert!(!data.contains('<'));
    serde_json::from_str::<Value>(data).unwrap();
}

#[test]
fn inventory_tables_treat_paths_as_text() {
    let folder = folder("safe-tables");
    let file = folder.join("report.zip");
    let name = "=1+2,\"|\u{60}[link](https://a)@someone<b>.sh";
    fs::write(
        &file,
        zip(&[
            (name, b"#!/bin/sh\nsha256sum input\n"),
            ("unknown.pyx", b"x"),
        ]),
    )
    .unwrap();
    let scan = |format: &str| {
        let output = Command::new(env!("CARGO_BIN_EXE_oyzu-cbom"))
            .args(["scan", "--format", format])
            .arg(&file)
            .output()
            .unwrap();
        assert!(output.status.success());
        String::from_utf8(output.stdout).unwrap()
    };
    let csv = scan("csv");
    let md = scan("markdown");
    fs::remove_dir_all(folder).unwrap();
    assert!(csv.contains("=1+2,\"\"") && csv.contains("unread"), "{csv}");
    assert!(md.contains("SHA-256") && md.contains("unread"), "{md}");
    for word in ["@someone", "<b>", "[link]", "https://", "\u{60}"] {
        assert!(!md.contains(word), "{md}");
    }
}

#[test]
fn pqcrypto_reexports_keep_prestandard_names_separate() {
    let code = b"use pqcrypto::kem::mlkem768 as modern;
fn f() {
    modern::keypair();
    pqcrypto::sign::mldsa65::keypair();
    pqcrypto::kem::kyber768::keypair();
    pqcrypto::sign::dilithium3::keypair();
    pqcrypto::sign::sphincssha2128fsimple::keypair();
}";
    let a = scan("sample.rs", code, Limits::default());
    assert_eq!(state(&a), "covered", "{a}");
    for name in [
        "ML-KEM-768",
        "ML-DSA-65",
        "Kyber768",
        "Dilithium3",
        "SPHINCS+-SHA2-128f-simple",
    ] {
        assert!(
            a["findings"]["cryptography"]
                .as_array()
                .unwrap()
                .iter()
                .any(|x| x["name"] == name),
            "{name} {a}"
        );
    }
}

#[test]
fn pqcrypto_globs_do_not_prove_the_origin_of_a_call() {
    for code in [
        "use pqcrypto::sign::mldsa44::*; fn f() { keypair(); }",
        "use pqcrypto::kem::*; fn f() { mlkem999::keypair(); }",
    ] {
        let a = scan("sample.rs", code.as_bytes(), Limits::default());
        assert_eq!(state(&a), "partial", "{a}");
        assert!(unread(&a).contains("wildcard"), "{a}");
        assert!(!finds(&a, "ML-DSA-44"), "{a}");
    }
}

#[test]
fn pqcrypto_unknown_parameters_stay_unread() {
    let other = scan(
        "sample.rs",
        b"use pqcrypto::sign::other; fn f() { other::keypair(); }",
        Limits::default(),
    );
    assert_eq!(state(&other), "partial", "{other}");
    assert!(unread(&other).contains("pqcrypto"), "{other}");
    for path in [
        "pqcrypto::kem::mlkem999",
        "pqcrypto::sign::mldsa65extra",
        "pqcrypto_kyber::kyber76890s",
    ] {
        let code = format!("fn f() {{ {path}::keypair(); }}");
        let a = scan("sample.rs", code.as_bytes(), Limits::default());
        assert_eq!(state(&a), "partial", "{a}");
        assert!(unread(&a).contains("unknown parameter set"), "{a}");
        assert!(!finds(&a, "ML-DSA-65") && !finds(&a, "Kyber768"), "{a}");
    }
    let a = scan(
        "sample.rs",
        b"fn f() { other::kem::mlkem768::keypair(); }",
        Limits::default(),
    );
    assert!(!finds(&a, "ML-KEM-768"));
    assert_eq!(state(&a), "covered", "{a}");
}

#[test]
fn newer_parameters_need_a_known_set() {
    for (file, code) in [
        ("unknown.py", "import oqs\noqs.Signature('ML-DSA-999')"),
        (
            "unknown.js",
            "const { Signature }=require('liboqs-node'); new Signature('ML-DSA-999');",
        ),
        (
            "unknown.rb",
            "require 'openssl'\nOpenSSL::PKey.generate_key('SLH-DSA-SHA2-999s')",
        ),
        (
            "unknown.rs",
            "fn f() { oqs::sig::Sig::new(oqs::sig::Algorithm::MlDsa999); }",
        ),
    ] {
        let a = scan(file, code.as_bytes(), Limits::default());
        assert_eq!(state(&a), "partial", "{file} {a}");
        assert!(
            !finds(&a, "ML-DSA-999") && !finds(&a, "SLH-DSA-SHA2-999s"),
            "{a}"
        );
    }
    let a=scan("project.php",b"<?php FFI::cdef('void *EVP_SIGNATURE_fetch();', 'libproject.so')->EVP_SIGNATURE_fetch(null, 'ML-DSA-87', null);",Limits::default());
    assert!(!finds(&a, "ML-DSA-87"), "{a}");
    let a=scan("incompatible.php",b"<?php FFI::cdef('void *EVP_KEM_fetch();', 'libcrypto.so.3')->EVP_KEM_fetch(null, 'ML-DSA-87', null);",Limits::default());
    assert!(!finds(&a, "ML-DSA-87"), "{a}");
}

#[test]
fn native_client_macros_stop_at_the_limit() {
    let mut code = String::from("#include <cpr/cpr.h>\n");
    for n in 0..200 {
        code.push_str(&format!(
            "#define FETCH{n}(url) cpr::Get(cpr::Url{{url}})\n"
        ));
    }
    code.push_str("void f(){FETCH0(\"https://example.org\");}");
    let answer = scan("a.cpp", code.as_bytes(), Limits::default());
    assert!(
        finds(&answer, "TLS") && unread(&answer).contains("client macros"),
        "{answer}"
    );
}

#[test]
fn native_allocated_clients_share_the_receiver_limit() {
    let assignments = "sock = new QSslSocket(this);".repeat(200);
    let code = format!("#include <QSslSocket>\nvoid f() {{ {assignments} }}");
    let answer = scan("example.cpp", code.as_bytes(), Limits::default());
    assert!(!finds(&answer, "TLS"), "{answer}");
    assert!(
        unread(&answer).contains("connects to an address"),
        "{answer}"
    );
}

#[test]
fn native_client_options_need_clear_evidence() {
    let answer = scan(
        "example.cpp",
        br#"void demo() { grpc::SslCredentials(x); cpr::Get(cpr::Url{"https://example.org"}); }"#,
        Limits::default(),
    );
    assert!(!finds(&answer, "TLS"), "{answer}");
    let confusing = b"#include <libwebsockets.h>\nvoid f(){ lws_client_connect_info info; info.ssl_connection=LCCSCF_USE_SSL & 0; lws_client_connect_via_info(&info); }";
    let answer = scan("example.cpp", confusing, Limits::default());
    assert!(
        !finds(&answer, "TLS") && unread(&answer).contains("connects to an address"),
        "{answer}"
    );
    let declarations = "QWebSocket socket;".repeat(200);
    let code = format!("#include <QWebSocket>\nvoid f() {{ {declarations} socket.open(url); }}");
    let answer = scan("example.cpp", code.as_bytes(), Limits::default());
    assert!(
        unread(&answer).contains("connects to an address"),
        "{answer}"
    );
}

#[test]
fn solidity_digest_calls_are_distinct_from_names() {
    let code = br#"contract C {
    // sha256(ignored)
    string constant label = "PRIVATE_MARKER keccak256(ignored)";
    function f(bytes memory x) public pure returns(bytes32) {
        return keccak256 /* gap */ (abi.encode(sha256(x), ripemd160(x)));
    }
}"#;
    let answer = scan("sample.sol", code, Limits::default());
    for name in ["Keccak-256", "SHA-256", "RIPEMD-160"] {
        assert!(finds(&answer, name), "{answer}");
    }
    assert!(!answer.to_string().contains("PRIVATE_MARKER"));
    for item in answer["findings"]["cryptography"].as_array().unwrap() {
        let places = item["occurrences"].as_array().unwrap();
        assert_eq!(places.len(), 1);
        assert_eq!(places[0]["line"], 5);
    }
    for body in [
        "// sha256(a)\n/* keccak256(a) */",
        "x.sha256(a);",
        "string memory x='sha256(a)';",
        "x.$sha256(a);",
    ] {
        let answer = scan("negative.sol", body.as_bytes(), Limits::default());
        assert!(
            !finds(&answer, "SHA-256") && !finds(&answer, "Keccak-256"),
            "{answer}"
        );
    }
    for code in [
        "contract C { function f() public { sha256(data); } function sha256(bytes memory x) internal {} }",
        "function f(function(bytes memory) internal sha256) { sha256(data); }",
        "import {other as sha256} from 'PRIVATE_MARKER'; function f(){ sha256(data); }",
        "assembly { let x := keccak256(0,32) }",
        "/* sha256(data)",
        "contract C { function f() public { sha256(",
    ] {
        let answer=scan("unclear.sol",code.as_bytes(),Limits::default());
        assert_eq!(state(&answer),"not-covered","{code}: {answer}");
        assert!(unread(&answer).contains("Solidity"),"{answer}");
        assert!(!finds(&answer,"SHA-256") && !finds(&answer,"Keccak-256") && !answer.to_string().contains("PRIVATE_MARKER"),"{answer}");
    }
}

#[test]
fn solidity_grouped_digest_keeps_both_lines() {
    let code = b"import 'Other.sol';\ncontract C is Other {\nfunction compare(bytes memory a, bytes memory b) public pure returns (bool) {\nreturn keccak256(a) ==\nkeccak256(b); } }";
    let answer = scan("compare.sol", code, Limits::default());
    assert_eq!(state(&answer), "partial", "{answer}");
    let found = answer["findings"]["cryptography"].as_array().unwrap();
    assert_eq!(found.len(), 1, "{answer}");
    assert_eq!(found[0]["name"], "Keccak-256");
    let places = found[0]["occurrences"].as_array().unwrap();
    assert_eq!(places.len(), 2);
    assert_eq!(places[0]["line"], 4);
    assert_eq!(places[1]["line"], 5);
}

#[test]
fn solidity_repetition_stops_at_its_limit() {
    let answer = scan(
        "limit.sol",
        "x;".repeat(260_000).as_bytes(),
        Limits::default(),
    );
    assert!(unread(&answer).contains("more Solidity"), "{answer}");
}

#[test]
fn zig_aliases_need_real_imports_and_known_members() {
    let source = br#"
const std = @import("std");
const c = std.crypto;
const tls = c.tls;
const H: type = c.hash.sha2.Sha512;
const d = c.dh.X25519;
const ssl = @cImport({ @cInclude("openssl/evp.h"); });
fn f() void {
    H.hash(data, &out, .{});
    _ = tls.Client.init(reader, writer, opts);
    _ = tls.@"PRIVATE_MARKER"();
    _ = d.KeyPair.generate(io);
    _ = ssl.EVP_sha256();
    var client: std.http.Client = .{ .allocator = a };
    _ = client.fetch(.{ .location = .{ .url = "https://example.invalid/PRIVATE_MARKER" } });
    _ = @field(c.hash, name);
}
"#;
    let a = scan("wrapper.zig", source, Limits::default());
    for name in ["TLS", "X25519", "SHA-256", "SHA-512"] {
        assert!(finds(&a, name), "{a}");
    }
    assert_ne!(state(&a), "covered", "{a}");
    assert!(!a.to_string().contains("PRIVATE_MARKER"));
    for source in [
        r#"const std = @import("mine"); const h = std.crypto.hash.Md5; fn f() void { h.hash(data); }"#,
        r#"const msg = "std.crypto.hash.Md5.hash(data)"; // @import("std").crypto.hash.Md5.hash(data)"#,
        r#"const std = @import("std"); const unused = std.crypto.hash.Md5;"#,
    ] {
        let a = scan("empty.zig", source.as_bytes(), Limits::default());
        assert!(!finds(&a, "MD5"), "{a}");
    }
    let many = "const a = @import(\"std\").crypto;\n".repeat(5000);
    let a = scan(
        "many.zig",
        many.as_bytes(),
        Limits {
            work: 100_000,
            ..Limits::default()
        },
    );
    assert_ne!(state(&a), "covered", "{a}");
}

#[test]
fn zig_qualified_calls_retain_the_resolved_symbol_and_source_line() {
    let source = br#"const std = @import("std");
const sign = std.crypto.sign;
fn f() void {
    std.crypto.hash.sha2.Sha256.hash(data, &out, .{});
    std.crypto.auth.hmac.sha2.HmacSha256.create(&out, data, key);
    _ = std.crypto.auth.hmac.sha2.HmacSha512.init(key);
    _ = sign.Ed25519.KeyPair.generate(io);
    _ = sign.mldsa.MLDSA65.KeyPair.generate(io);
    _ = sign.ecdsa.EcdsaP256Sha256.KeyPair.generate(io);
    _ = std.crypto.sign.mldsa.MLDSA87.KeyPair.generate(io);
}"#;
    let answer = scan("qualified.zig", source, Limits::default());
    for (name, line, path) in [
        ("SHA-256", 4, "hash.sha2.Sha256.hash"),
        ("HMAC-SHA-256", 5, "auth.hmac.sha2.HmacSha256.create"),
        ("HMAC-SHA-512", 6, "auth.hmac.sha2.HmacSha512.init"),
        ("Ed25519", 7, "sign.Ed25519.KeyPair.generate"),
        ("ML-DSA-65", 8, "sign.mldsa.MLDSA65.KeyPair.generate"),
        (
            "ECDSA-P-256",
            9,
            "sign.ecdsa.EcdsaP256Sha256.KeyPair.generate",
        ),
        ("ML-DSA-87", 10, "sign.mldsa.MLDSA87.KeyPair.generate"),
    ] {
        assert!(
            answer["findings"]["cryptography"]
                .as_array()
                .unwrap()
                .iter()
                .any(|item| {
                    let site = &item["occurrences"][0];
                    item["name"] == name
                        && site["line"] == line
                        && site["evidence"] == "source"
                        && site["symbol"] == format!("std.crypto.{path}")
                }),
            "{name}: {answer}"
        );
    }
    assert_eq!(state(&answer), "covered", "{answer}");
}

#[test]
fn zig_qualified_named_operations_preserve_parameters() {
    for (call, expected) in [
        ("auth.hmac.HmacMd5.init(key)", "HMAC-MD5"),
        ("auth.hmac.HmacSha1.init(key)", "HMAC-SHA-1"),
        ("auth.hmac.sha2.HmacSha224.init(key)", "HMAC-SHA-224"),
        ("auth.hmac.sha2.HmacSha384.init(key)", "HMAC-SHA-384"),
        (
            "sign.mldsa.MLDSA44.KeyPair.generateDeterministic(seed)",
            "ML-DSA-44",
        ),
        (
            "sign.ecdsa.EcdsaP256Sha3_256.KeyPair.generate(io)",
            "ECDSA-P-256",
        ),
        (
            "sign.ecdsa.EcdsaP384Sha384.KeyPair.generate(io)",
            "ECDSA-P-384",
        ),
        (
            "sign.ecdsa.EcdsaP384Sha3_384.KeyPair.generate(io)",
            "ECDSA-P-384",
        ),
        (
            "sign.ecdsa.EcdsaSecp256k1Sha256.KeyPair.generate(io)",
            "ECDSA-secp256k1",
        ),
        (
            "sign.ecdsa.EcdsaSecp256k1Sha256oSha256.KeyPair.generate(io)",
            "ECDSA-secp256k1",
        ),
    ] {
        let source = format!(
            r#"fn useIt() void {{ _ = lib.crypto.{call}; }}
const lib = @import("std");"#
        );
        let answer = scan("choices.zig", source.as_bytes(), Limits::default());
        let item = &answer["findings"]["cryptography"][0];
        assert_eq!(item["name"], expected, "{call}: {answer}");
        assert_eq!(item["occurrences"][0]["line"], 1, "{call}: {answer}");
    }
}

#[test]
fn zig_qualified_namespaces_allow_only_an_exact_type_annotation() {
    for (root, alias) in [(": type", ""), ("", ": type"), (": type", ": type")] {
        let text = format!(
            r#"const lib{root} = @import("std");
const sig{alias} = lib.crypto.sign;
fn f(seed: [32]u8) void {{
    _ = lib.crypto.auth.hmac.sha2.HmacSha256.init("key");
    _ = sig.mldsa.MLDSA65.KeyPair.generateDeterministic(seed);
}}"#
        );
        let answer = scan("typed.zig", text.as_bytes(), Limits::default());
        for (name, line) in [("HMAC-SHA-256", 4), ("ML-DSA-65", 5)] {
            assert!(
                answer["findings"]["cryptography"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|found| {
                        found["name"] == name && found["occurrences"][0]["line"] == line
                    }),
                "{text}: {answer}"
            );
        }
        assert_eq!(state(&answer), "covered", "{answer}");
    }
    for (root, alias) in [
        (
            "const lib: Other = @import(\"std\");",
            "const sig: type = lib.crypto.sign;",
        ),
        (
            "const lib: type = @import(\"std\");",
            "const sig: Other = lib.crypto.sign;",
        ),
        (
            "const lib: type = @import(\"foreign\");",
            "const sig: type = lib.crypto.sign;",
        ),
        (
            "const lib: type = @import(\"std\");",
            "const s = lib.crypto.sign; const sig: type = s;",
        ),
        (
            "const lib: type = @import(\"std\");",
            "const sig: type = lib.crypto.sign; fn g(comptime sig: type) void {}",
        ),
    ] {
        let text = format!(
            "{root}\n{alias}\nfn f() void {{ _ = sig.mldsa.MLDSA65.KeyPair.generate(io); }}"
        );
        let answer = scan("other.zig", text.as_bytes(), Limits::default());
        assert!(!finds(&answer, "ML-DSA"), "{text}: {answer}");
    }
}

#[test]
fn zig_qualified_calls_need_unique_file_bindings() {
    for other in [
        "fn g(comptime sig: type) void {}",
        "fn g(comptime lib: type) error{Other}!void {}",
        "fn g() void { const sig = @import(\"mock\"); }",
        "fn g() void { const lib = @import(\"mock\"); }",
        "fn g() void { if (item) |sig| {} }",
        "fn g() void { for (items) |*lib| {} }",
        "fn g() void { const @\"sig\" = Mock; }",
        "fn g() void { sig = Mock; }",
    ] {
        let source = format!(
            r#"const lib = @import("std");
const sig = lib.crypto.sign;
fn f() void {{ _ = sig.mldsa.MLDSA65.KeyPair.generate(io); }}
{other}"#
        );
        let answer = scan("conflict.zig", source.as_bytes(), Limits::default());
        assert!(!finds(&answer, "ML-DSA"), "{other}: {answer}");
        assert_ne!(state(&answer), "covered", "{other}: {answer}");
    }
    for body in [
        "fn f(comptime lib: type) error{Synthetic}!void { _ = lib.crypto.auth.hmac.sha2.HmacSha256.init(key); }",
        "fn f(comptime lib: type) @TypeOf(lib.crypto.auth.hmac.sha2.HmacSha256.init(key)) {}",
        "fn f() void { const lib = Mock; _ = lib.crypto.auth.hmac.sha2.HmacSha256.init(key); }",
        "fn f() void { if (x) |lib| { _ = lib.crypto.auth.hmac.sha2.HmacSha256.init(key); } }",
    ] {
        let source = format!("const lib = @import(\"std\");\n{body}");
        let answer = scan("hidden.zig", source.as_bytes(), Limits::default());
        assert!(!finds(&answer, "HMAC"), "{body}: {answer}");
        assert_ne!(state(&answer), "covered", "{body}: {answer}");
    }
    let source = br#"const lib = @import("std");
const sig = lib.crypto.sign;
fn f() void { _ = sig.mldsa.MLDSA65.KeyPair.generate(io); }"#;
    let answer = scan("unique.zig", source, Limits::default());
    assert!(finds(&answer, "ML-DSA-65"), "{answer}");
}

#[test]
fn zig_qualified_calls_exclude_shortcuts_and_unrelated_names() {
    let source = br#"const std = @import("std");
const sign = std.crypto.sign;
const Mac = std.crypto.auth.hmac.sha2.HmacSha256;
const Pair = sign.mldsa.MLDSA65.KeyPair;
const generate = Pair.generate;
const Again = sign;
const crypto = std.crypto;
const other = @import("foreign");
const unused = sign.ecdsa.EcdsaP256Sha256;
fn f() void {
    Mac.create(&out, data, key);
    _ = Pair.generate(io);
    _ = generate(io);
    _ = Again.mldsa.MLDSA65.KeyPair.generate(io);
    _ = crypto.auth.hmac.sha2.HmacSha256.init(key);
    _ = @import("std").crypto.auth.hmac.sha2.HmacSha256.init(key);
    _ = other.crypto.auth.hmac.sha2.HmacSha256.init(key);
    _ = sign.ecdsa.EcdsaP256Sha256.PublicKey.generate(io);
    _ = sign.mldsa.MLDSA65.KeyPair.init(io);
    _ = std.crypto.auth.hmac.sha2.HmacSha256.KeyPair.init(key);
}
"#;
    let answer = scan("other.zig", source, Limits::default());
    assert_eq!(
        answer["findings"]["cryptography"],
        serde_json::json!([]),
        "{answer}"
    );
    assert_ne!(state(&answer), "covered", "{answer}");
    for result in ["error{Synthetic}!void", "@TypeOf(Mac.init(key))"] {
        let source = format!(
            r#"const Mac = @import("std").crypto.auth.hmac.sha2.HmacSha256;
const Box = struct {{
    fn other(comptime Mac: type) {result} {{ _ = Mac.init(key); }}
    tag: @TypeOf(Mac.init(key)),
}};
fn after() void {{ _ = Mac.init(key); }}"#
        );
        let answer = scan("short.zig", source.as_bytes(), Limits::default());
        let sites = answer["findings"]["cryptography"][0]["occurrences"]
            .as_array()
            .unwrap();
        assert_eq!(
            answer["findings"]["cryptography"][0]["name"], "HMAC-SHA-256",
            "{answer}"
        );
        assert_eq!(sites.len(), 2, "{answer}");
        assert_eq!(sites[0]["line"], 4, "{answer}");
        assert_eq!(sites[1]["line"], 6, "{answer}");
        assert_ne!(state(&answer), "covered", "{answer}");
    }
}

#[test]
fn zig_container_aliases_do_not_depend_on_declaration_order() {
    let source = br#"
fn f() void { H.hash(data, &out, .{}); }
const H: type = c.hash.sha2.Sha256;
const c = std.crypto;
const S = struct {
    fn g() void { M.hash(data, &out, .{}); }
    const M = c.hash.Md5;
};
const K = enum(u8) {
    a,
    fn digest() void { SHA.hash(data, &out, .{}); }
    const SHA = c.hash.sha2.Sha512;
};
fn unrelated() void { const M = @import("mine"); M.hash(data); }
const std = @import("std");
"#;
    let answer = scan("late.zig", source, Limits::default());
    assert!(
        finds(&answer, "SHA-256") && finds(&answer, "MD5") && finds(&answer, "SHA-512"),
        "{answer}"
    );
    assert_eq!(state(&answer), "covered", "{answer}");
    let separate = br#"const S = struct { const M = @import("std").crypto.hash.Md5; };
        fn f() void { M.hash(data); }"#;
    assert!(!finds(
        &scan("scope.zig", separate, Limits::default()),
        "MD5"
    ));
}

#[test]
fn zig_computed_standard_library_selection_reports_uncertainty() {
    let computed = br#"const c = @field(@import("std"), "cry" ++ "pto");
        fn f() void { c.hash.sha2.Sha256.hash(data, &out, .{}); }"#;
    let answer = scan("choice.zig", computed, Limits::default());
    assert_ne!(state(&answer), "covered", "{answer}");
    let other = br#"const std = @import("std");
        const H = std.crypto.hash.Md5;
        const math = @field(std, "math");
        fn f(row: anytype) void { _ = @field(row, "crypto"); }"#;
    let answer = scan("other.zig", other, Limits::default());
    assert_eq!(state(&answer), "covered", "{answer}");
}

#[test]
fn system_crypto_policy_nss_unknown_scopes_remain_unread() {
    let files = made::zip(&[
        ("etc/crypto-policies/config", b"LEGACY"),
        ("etc/crypto-policies/back-ends/nss.config", br#"config="disallow=ALL allow=MD5/pkcs12,PRIVATE_MARKER:tls-version-min=tls1.2_PRIVATE_MARKER:dtls-version-min=tls1.2:RC4/pkcs12""#),
    ]);
    let answer = scan("root.zip", &files, Limits::default());
    assert_eq!(state(&answer), "partial", "{answer}");
    assert!(finds(&answer, "RC4"), "{answer}");
    assert!(!finds(&answer, "MD5") && !finds(&answer, "TLS"), "{answer}");
    assert!(!answer.to_string().contains("PRIVATE_MARKER"));
}

#[test]
fn system_crypto_policy_reads_only_selected_lists() {
    let files = made::zip(&[
        (
            "etc/crypto-policies/back-ends/gnutls.config",
            b"[overrides]\nsecure-hash = SHA256",
        ),
        (
            "etc/crypto-policies/back-ends/nss.config",
            b"config=\"disallow=ALL allow=SHA384\"",
        ),
        ("etc/crypto-policies/back-ends/libreswan.config", b"ignored"),
        ("etc/crypto-policies/config", b"DEFAULT\n"),
        ("etc/crypto-policies/back-ends/.config", b"FIPS"),
        (
            "usr/share/crypto-policies/DEFAULT/gnutls.txt",
            b"[overrides]\nsecure-hash = SHA512",
        ),
        (
            "usr/share/crypto-policies/DEFAULT/openssh.txt",
            b"Ciphers aes128-ctr",
        ),
        (
            "usr/share/crypto-policies/LEGACY/openssh.txt",
            b"Ciphers 3des-cbc",
        ),
    ]);
    let answer = scan("root.zip", &files, Limits::default());
    let found = answer["findings"]["cryptography"].to_string();
    for term in ["SHA-256", "SHA-384", "AES", "system crypto policy DEFAULT"] {
        assert!(found.contains(term), "{answer}");
    }
    assert!(
        !found.contains("3DES") && !found.contains("SHA-512"),
        "{answer}"
    );
    assert!(found.contains("activation unknown"), "{answer}");
    assert!(unread(&answer).contains("Libreswan"), "{answer}");
    let repeated = "secure-hash = SHA256\n".repeat(5000);
    let files = made::zip(&[(
        "etc/crypto-policies/back-ends/gnutls.config",
        repeated.as_bytes(),
    )]);
    assert!(is_cheap("root.zip", &files).contains("system crypto policy"));
}

#[test]
fn beam_source_import_except_filters_by_function_and_arity() {
    let answer = scan(
        "digest.exs",
        br#"
        import :crypto, except: [mac: 4]
        hash(:sha256, data)
        mac(:hmac, :sha384, key, data)
    "#,
        Limits::default(),
    );
    assert!(finds(&answer, "SHA-256"), "{answer}");
    assert!(!finds(&answer, "HMAC-SHA-384"), "{answer}");
    assert_eq!(state(&answer), "covered", "{answer}");
}

#[test]
fn beam_source_interpolation_reports_only_relevant_unknowns() {
    let answer = scan(
        "digest.exs",
        br##"msg = "#{:crypto.hash(:sha256, data)}""##,
        Limits::default(),
    );
    assert_ne!(state(&answer), "covered", "{answer}");
    let other = scan(
        "strings.exs",
        br##"
        title = "hello #{user} :crypto is literal text"
        _ = value=~pattern
        text = "\#{:crypto.hash(:md5, data)}"
    "##,
        Limits::default(),
    );
    assert_eq!(state(&other), "covered", "{other}");
    assert!(!finds(&other, "MD5"), "{other}");
}

#[test]
fn beam_source_literal_sigils_are_not_calls() {
    let answer = scan(
        "literal.exs",
        br##"
        plain = ~S|:crypto.hash(:md5, data)|
        paired = ~S{:crypto.hash(:md5, data)}
        quoted = ~S"#{:crypto.hash(:md5, data)}"
        :crypto.hash(:sha256, data)
    "##,
        Limits::default(),
    );
    assert!(!finds(&answer, "MD5"), "{answer}");
    assert!(finds(&answer, "SHA-256"), "{answer}");
    assert_eq!(state(&answer), "covered", "{answer}");
    let dynamic = scan(
        "dynamic.exs",
        br##"msg = ~s|#{:crypto.hash(:sha256, data)}|"##,
        Limits::default(),
    );
    assert_ne!(state(&dynamic), "covered", "{dynamic}");
}
