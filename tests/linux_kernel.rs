//! Source calls to the Linux Crypto API.

use oyzu_cbom::{
    crypto::Cryptography,
    walk::{self, Limits},
};
use serde_json::Value;

fn scan(path: &str, source: &str) -> Value {
    let mut detector = Cryptography::of_source([]);
    walk::bytes(
        source.as_bytes(),
        path,
        &mut [&mut detector],
        Limits::default(),
    )
}

#[test]
fn linux_kernel_source_names_algorithms() {
    for (path, source, names) in [
        (
            "cipher.c",
            include_str!("corpus/src/linux-kernel/cipher.c"),
            &["AES-CBC"][..],
        ),
        (
            "digest.cpp",
            include_str!("corpus/src/linux-kernel/digest.cpp"),
            &["HMAC-SHA-1"],
        ),
        (
            "aead.rs",
            include_str!("corpus/src/linux-kernel/aead.rs"),
            &["AES-GCM"],
        ),
        (
            "cipher.go",
            include_str!("corpus/src/linux-kernel/cipher.go"),
            &["3DES-ECB"],
        ),
        (
            "aead.py",
            include_str!("corpus/src/linux-kernel/aead.py"),
            &["AES-CBC", "HMAC-SHA-256"],
        ),
    ] {
        let answer = scan(path, source);
        let findings = answer["findings"]["cryptography"].as_array().unwrap();
        let found: Vec<_> = findings
            .iter()
            .map(|one| one["name"].as_str().unwrap())
            .collect();
        assert_eq!(found, names, "{path}: {answer}");
    }
}

#[test]
fn ordinary_socket_sources_are_covered() {
    for (path, source) in [
        (
            "connect.c",
            include_str!("corpus/src/linux-kernel/clean/connect.c"),
        ),
        (
            "connect.py",
            include_str!("corpus/src/linux-kernel/clean/connect.py"),
        ),
    ] {
        let answer = scan(path, source);
        assert_eq!(answer["detectors"][0]["state"], "covered", "{answer}");
        assert_eq!(answer["findings"]["cryptography"], serde_json::json!([]));
    }
}

#[test]
fn linux_kernel_control_arguments() {
    let checksum = scan(
        "checksum.py",
        "import socket\ns = socket.socket(socket.AF_ALG, socket.SOCK_SEQPACKET)\ns.bind(('hash', 'crc32c'))\n",
    );
    assert_eq!(checksum["detectors"][0]["state"], "covered", "{checksum}");
    assert_eq!(checksum["findings"]["cryptography"], serde_json::json!([]));

    let helper = scan(
        "helper.c",
        "int open_alg(const char *, const char *);\nint digest(void) { return open_alg(\"hash\", \"hmac(sha1)\"); }",
    );
    assert!(
        helper["detectors"][0]["parts"]
            .to_string()
            .contains("asks the kernel"),
        "{helper}"
    );
}
