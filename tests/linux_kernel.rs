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
fn ordinary_source_with_unicode_spacing_is_covered() {
    for (path, source) in [
        (
            "example.cs",
            "class Example\u{a0}{ // note\u{85} string Name = \"socket\"; }\u{2028}\u{3000}\u{2029}",
        ),
        (
            "example.js",
            "// note\u{85} continued\u{2028} const name = 'socket';\u{2029}",
        ),
        (
            "example.ts",
            "// note\u{2029} const name: string = 'socket';\u{2028}",
        ),
    ] {
        let answer = scan(path, source);
        assert_eq!(answer["detectors"][0]["state"], "covered", "{path}: {answer}");
        assert_eq!(answer["findings"]["cryptography"], serde_json::json!([]));
    }
}

#[test]
fn source_finds_a_hash_after_a_unicode_line_end() {
    for (path, source) in [
        (
            "example.cs",
            "using\u{a0}System.Security.Cryptography;\nclass Example { object Hash() { // comment\u{85} return SHA256.Create(); } }",
        ),
        (
            "example.js",
            "const crypto = require('node:crypto'); // comment\u{2028} crypto.createHash('sha256');",
        ),
        (
            "example.ts",
            "import * as crypto from 'node:crypto'; // comment\u{2029} crypto.createHash('sha256');",
        ),
    ] {
        let answer = scan(path, source);
        assert_eq!(answer["detectors"][0]["state"], "covered", "{path}: {answer}");
        let findings = answer["findings"]["cryptography"].as_array().unwrap();
        assert_eq!(findings.len(), 1, "{path}: {answer}");
        assert_eq!(findings[0]["name"], "SHA-256", "{path}: {answer}");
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

#[test]
fn the_name_in_a_member_of_something_else_is_read() {
    let answer = scan(
        "member.c",
        "#include <linux/if_alg.h>\nstruct cipher { struct sockaddr_alg address; };\nvoid name(struct cipher *cipher) { strcpy(cipher->address.salg_name, \"cbc(aes)\"); }\n",
    );
    assert_eq!(
        answer["findings"]["cryptography"][0]["name"], "AES-CBC",
        "{answer}"
    );
}

#[test]
fn socket_calls_without_brackets_are_seen() {
    for (path, source) in [
        (
            "kernel.rb",
            "require 'socket'\ns = Socket.new :ALG, :SEQPACKET, 0\n",
        ),
        ("kernel.pl", "use Socket; socket my $s, 38, 5, 0;\n"),
    ] {
        let answer = scan(path, source);
        assert_eq!(
            answer["detectors"][0]["state"], "partial",
            "{path}: {answer}"
        );
    }
    let ordinary = scan(
        "ordinary.rb",
        "require 'socket'\ns = Socket.new :INET, :STREAM, 38\n",
    );
    assert_eq!(ordinary["detectors"][0]["state"], "covered", "{ordinary}");
}

#[test]
fn a_large_script_that_names_a_socket_is_still_read() {
    let source = format!(
        "socket;{}require('crypto').createHash('md5');",
        "a;".repeat(600_000)
    );
    let answer = scan("large.js", &source);
    assert_eq!(
        answer["findings"]["cryptography"][0]["name"], "MD5",
        "{answer}"
    );
}

#[test]
fn dotnet_socket_sources() {
    for (path, source) in [
        (
            "Kernel.vb",
            include_str!("corpus/src/linux-kernel/Kernel.vb"),
        ),
        (
            "Kernel.cs",
            include_str!("corpus/src/linux-kernel/Kernel.cs"),
        ),
        (
            "Kernel.razor",
            include_str!("corpus/src/linux-kernel/Kernel.razor"),
        ),
    ] {
        let answer = scan(path, source);
        assert!(
            answer["detectors"][0]["parts"]
                .to_string()
                .contains("asks the kernel"),
            "{path}: {answer}"
        );
    }
}

#[test]
fn linux_kernel_module_relocations_bind_the_named_argument() {
    let mut detector = Cryptography::new([]);
    let answer = walk::bytes(
        include_bytes!("corpus/built/kernel-module.ko"),
        "kernel-module.ko",
        &mut [&mut detector],
        Limits::default(),
    );
    let findings = answer["findings"]["cryptography"].as_array().unwrap();
    let names: Vec<_> = findings
        .iter()
        .map(|one| one["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["AES-CBC", "HMAC-SHA-256"], "{answer}");
    assert!(answer
        .to_string()
        .contains("crypto_alloc_skcipher: cbc(aes)"));
    assert!(answer
        .to_string()
        .contains("crypto_alloc_shash: hmac(sha256)"));
}
