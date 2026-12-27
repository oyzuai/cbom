use oyzu_cbom::{
    crypto::Cryptography,
    walk::{self, Limits},
};
use serde_json::Value;

fn has(answer: &Value, name: &str) -> bool {
    answer["findings"]["cryptography"]
        .as_array()
        .unwrap()
        .iter()
        .any(|finding| finding["name"] == name)
}

#[test]
fn crypt_uses_the_setting_prefix() {
    for (setting, name) in [
        ("$6$salt$", "sha512crypt"),
        ("$y$settings$salt$", "yescrypt"),
    ] {
        let source = format!("void f(char *p) {{ crypt(p, \"{setting}\"); }}");
        let answer = scan("password.c", &source);
        assert!(has(&answer, name), "{answer}");
    }
    let answer = scan(
        "password.c",
        "void f(char *p, char *setting) { crypt(p, setting); }",
    );
    assert!(
        answer["detectors"][0]["parts"]
            .to_string()
            .contains("hashes a password with crypt"),
        "{answer}"
    );
    let answer = scan(
        "local.c",
        "static int crypt(int a) { return a; } int f(void) { return crypt(1); }",
    );
    assert_eq!(answer["detectors"][0]["state"], "covered", "{answer}");
}

#[test]
fn cpp_library_types_and_selectors() {
    for (source, algorithm) in [
        ("void f() { CryptoPP::Weak::MD4 digest; }", "MD4"),
        (
            "using namespace CryptoPP; void f() { SHA256 digest; }",
            "SHA-256",
        ),
        (
            "using CryptoPP::SHA512; void f() { SHA512 digest; }",
            "SHA-512",
        ),
        (
            "auto f() { return Botan::HashFunction::create(\"SHA-384\"); }",
            "SHA-384",
        ),
    ] {
        let answer = scan("digest.cpp", source);
        assert!(has(&answer, algorithm), "{answer}");
    }
}

#[test]
fn triple_des_retains_its_mode() {
    for source in [
        "void f() { CryptoPP::CBC_Mode<CryptoPP::DES_EDE3>::Encryption cipher; }",
        "void f() { PK11_Encrypt(key, CKM_DES3_CBC, iv, out, len, max, in, size); }",
    ] {
        let answer = scan("cipher.cpp", source);
        assert!(has(&answer, "3DES-CBC"), "{answer}");
    }
}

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
fn nss_mechanisms_and_oids_are_separate() {
    let answer = scan(
        "nss.c",
        "#include <nss/pk11pub.h>\nvoid f() { PK11_HashBuf(191, out, in, len); \
         PK11_Encrypt(key, 0x1087, params, out, len, max, in, size); }",
    );
    let mut names: Vec<_> = answer["findings"]["cryptography"]
        .as_array()
        .unwrap()
        .iter()
        .map(|finding| finding["name"].as_str().unwrap())
        .collect();
    names.sort_unstable();
    assert_eq!(names, ["AES-GCM", "SHA-256"], "{answer}");
    assert_eq!(answer["detectors"][0]["state"], "covered", "{answer}");
}

#[test]
fn a_runtime_botan_algorithm_is_reported_as_unread() {
    let answer = scan(
        "botan.c",
        "#include <botan/ffi.h>\nvoid f(const char *choice) { botan_hash_init(&h, choice, 0); }",
    );
    assert_eq!(answer["detectors"][0]["state"], "partial", "{answer}");
    assert!(
        answer["detectors"][0]["parts"]
            .to_string()
            .contains("when it runs"),
        "{answer}"
    );
}

#[test]
fn tomcrypt_uses_the_registry_choice() {
    let answer = scan(
        "a.c",
        "#include <tomcrypt.h>\nvoid f() { const void *unused = &md5_desc; \
         int id = register_cipher(&aes_desc); ctr_start(id, iv, key, len, 0, 0, &ctx); }",
    );
    let findings = answer["findings"]["cryptography"].as_array().unwrap();
    assert!(
        findings.iter().any(|finding| finding["name"] == "AES-CTR"),
        "{answer}"
    );
    assert!(
        findings.iter().any(|finding| finding["name"] == "MD5"),
        "{answer}"
    );
    assert_eq!(answer["detectors"][0]["state"], "covered", "{answer}");
}
