use oyzu_cbom::{
    crypto::Cryptography,
    walk::{self, Limits},
};
use serde_json::Value;
use std::io::{Cursor, Read, Write};
use zip::{write::SimpleFileOptions, ZipWriter};

#[test]
fn project_declarations_and_definitions_explain_calls_in_either_order() {
    let cases = [
        (
            "#include \"local.h\"\nvoid f(void) { find_hash(\"x\"); }",
            "local.h",
            "int find_hash(const char *name);",
        ),
        (
            "void f(void) { find_hash(\"x\"); }",
            "local.c",
            "int find_hash(const char *name) { return name[0]; }",
        ),
        (
            "void f(void) { ssh_new(); gss_wrap(1); }",
            "local.h",
            "void ssh_new(void); void gss_wrap(int);",
        ),
    ];
    for (source, name, other) in cases {
        let files = [("work.c", source), (name, other)];
        for entries in [
            files.into_iter().collect::<Vec<_>>(),
            files.into_iter().rev().collect(),
        ] {
            let mut archive = ZipWriter::new(Cursor::new(Vec::new()));
            for (path, source) in entries {
                archive
                    .start_file(path, SimpleFileOptions::default())
                    .unwrap();
                archive.write_all(source.as_bytes()).unwrap();
            }
            let bytes = archive.finish().unwrap().into_inner();
            let mut detector = Cryptography::of_source([]);
            let answer = walk::bytes(
                &bytes,
                "project.zip",
                &mut [&mut detector],
                Limits::default(),
            );
            assert_eq!(answer["detectors"][0]["state"], "covered", "{answer}");
            assert_eq!(
                answer["findings"]["cryptography"],
                serde_json::json!([]),
                "{answer}"
            );
        }
    }
}

#[test]
fn unqualified_source_names_need_a_library_declaration() {
    let clean = scan("work.c", "#include <mygame/rng.h>\nvoid f(void) { rng_seed(1); register_tempfile(1); des_free(1); ssh_key_local(); gss_game(1); }");
    assert_eq!(clean["detectors"][0]["state"], "covered", "{clean}");
    for name in [
        "find_hash",
        "register_hash",
        "des_done",
        "ssh_new",
        "gss_init_sec_context",
    ] {
        let answer = scan("work.c", &format!("void f(void) {{ {name}(1); }}"));
        assert_eq!(
            answer["detectors"][0]["state"], "partial",
            "{name}: {answer}"
        );
    }
}

#[test]
fn a_project_declaration_explains_only_its_own_name() {
    let answer = scan(
        "work.c",
        "#include <tomcrypt.h>\nvoid rng_seed(int);\n\
         void f(void) { rng_seed(1); cfb_getiv(iv, &len, &state); }",
    );
    let parts = answer["detectors"][0]["parts"].to_string();
    assert!(parts.contains("cfb_getiv"), "{answer}");
    assert!(!parts.contains("rng_seed"), "{answer}");
}

#[test]
fn unassigned_imports_are_filtered_and_summarized() {
    let fixture = include_bytes!("corpus/built/system-tomcrypt.so.zst");
    let mut decoder = ruzstd::decoding::StreamingDecoder::new(&fixture[..]).unwrap();
    let mut bytes = Vec::new();
    decoder.read_to_end(&mut bytes).unwrap();
    for (from, to) in [
        (&b"register_hash\0"[..], &b"sha256_weird\0\0"[..]),
        (&b"hash_memory\0"[..], &b"inflate\0\0\0\0\0"[..]),
    ] {
        let mut changed = false;
        for at in 0..=bytes.len() - from.len() {
            if &bytes[at..at + from.len()] == from {
                bytes[at..at + to.len()].copy_from_slice(to);
                changed = true;
            }
        }
        assert!(changed);
    }
    let mut detector = Cryptography::new([]);
    let answer = walk::bytes(
        &bytes,
        "library.so",
        &mut [&mut detector],
        Limits::default(),
    );
    let parts = answer["detectors"][0]["parts"].to_string();
    assert!(
        parts.contains("1 import without a named library") && parts.contains("sha256_weird"),
        "{answer}"
    );
    assert!(!parts.contains("inflate"), "{answer}");
}

#[test]
fn a_program_function_does_not_identify_a_linked_library() {
    let fixture = include_bytes!("corpus/built/system-clean.so.zst");
    let mut decoder = ruzstd::decoding::StreamingDecoder::new(&fixture[..]).unwrap();
    let mut bytes = Vec::new();
    decoder.read_to_end(&mut bytes).unwrap();
    let from = b"find_hash\0";
    let to = b"gss_local\0";
    let mut changed = false;
    for at in 0..=bytes.len() - from.len() {
        if &bytes[at..at + from.len()] == from {
            bytes[at..at + to.len()].copy_from_slice(to);
            changed = true;
        }
    }
    assert!(changed);
    let mut detector = Cryptography::new([]);
    let answer = walk::bytes(
        &bytes,
        "library.so",
        &mut [&mut detector],
        Limits::default(),
    );
    assert!(
        !answer["detectors"][0]["parts"]
            .to_string()
            .contains("GSS-API"),
        "{answer}"
    );
}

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
fn openssl_macro_wrappers_use_only_the_forwarded_argument() {
    let source_calls = |answer: &Value| {
        answer["findings"]["cryptography"]
            .as_array()
            .into_iter()
            .flatten()
            .flat_map(|item| item["occurrences"].as_array().into_iter().flatten())
            .filter(|place| place["evidence"] == "source")
            .map(|place| place["line"].as_u64().unwrap())
            .collect::<std::collections::BTreeSet<_>>()
    };
    let source = r#"#include <openssl/evp.h>
#define DIGEST(n) EVP_get_digestbyname(n)
#define CIPHER(n) EVP_CIPHER_fetch(NULL, n, NULL)
void call(void) {
    DIGEST("sha384");
    CIPHER("aes-192-cbc");
    DIGEST(dynamic_name);
    DIGEST("md5", flags);
    local.DIGEST("sha256");
    CIPHER("md5");
    DIGEST("aes-128-ctr");
}
#define UNSHIPPED DIGEST("md5")
#if 0
void off(void) { DIGEST("sha256"); }
#endif
#undef DIGEST
#undef CIPHER
#define CIPHER(n) other(n)
void unrelated(void) { DIGEST("sha1"); CIPHER("aes-128-gcm"); }
#if 0
#define PICK(n) EVP_get_digestbyname(n)
#endif
void inactive(void) { PICK("sha224"); }
"#;
    let answer = scan("wrapper.c", source);
    assert_eq!(source_calls(&answer), [5, 6].into(), "{answer}");
    assert!(
        has(&answer, "SHA-384") && has(&answer, "AES-CBC-192"),
        "{answer}"
    );
    assert!(
        !has(&answer, "SHA-1") && !has(&answer, "AES-GCM-128"),
        "{answer}"
    );
    assert_eq!(answer["detectors"][0]["state"], "partial", "{answer}");

    let other = scan(
        "local.c",
        r#"#define PICK(n) EVP_get_digestbyname(n)
void call(void) { PICK("sha512"); }
"#,
    );
    assert!(source_calls(&other).is_empty(), "{other}");

    let shadow = scan(
        "shadow.cpp",
        r#"#include <openssl/evp.h>
#define EVP_get_digestbyname(n) custom(n)
#define PICK(n) EVP_get_digestbyname(n)
void call() { PICK("sha512"); }
"#,
    );
    assert!(source_calls(&shadow).is_empty(), "{shadow}");

    for definition in [
        "#define EVP_get_digestbyname(n) custom(n)",
        "#define EVP_get_digestbyname custom",
        "#define EVP_get_digestbyname",
        "static void (*EVP_get_digestbyname)(const char *);",
        "static int EVP_get_digestbyname(const char *n) { return 0; }",
    ] {
        let source = format!(
            r#"#include <openssl/evp.h>
#define PICK(n) EVP_get_digestbyname(n)
{definition}
void call() {{ PICK("sha512"); }}
"#
        );
        let answer = scan("shadow.cpp", &source);
        assert!(source_calls(&answer).is_empty(), "{source}: {answer}");
    }
    let fetch = scan(
        "other.c",
        r#"#include <openssl/ssl.h>
#define FETCH(n) EVP_MD_fetch(NULL, n, NULL)
#define NAME(n) EVP_get_cipherbyname(n)
void call() { FETCH("sha256"); NAME("aes-128-cbc"); }"#,
    );
    for (name, operation) in [
        ("SHA-256", "EVP_MD_fetch"),
        ("AES-CBC-128", "EVP_get_cipherbyname"),
    ] {
        assert!(
            fetch["findings"]["cryptography"]
                .as_array()
                .unwrap()
                .iter()
                .any(|item| {
                    let site = &item["occurrences"][0];
                    item["name"] == name
                        && site["evidence"] == "source"
                        && site["symbol"] == operation
                        && site["line"] == 4
                }),
            "{fetch}"
        );
    }
    let replaced = scan(
        "replaced.cpp",
        r#"#include <openssl/evp.h>
#define PICK(n) EVP_get_digestbyname(n)
void first() { PICK("sha384"); }
#define EVP_get_digestbyname(n) custom(n)
void second() { PICK("sha512"); }
"#,
    );
    assert_eq!(source_calls(&replaced), [3].into(), "{replaced}");
    assert!(has(&replaced, "SHA-384"), "{replaced}");
    assert!(!has(&replaced, "SHA-512"), "{replaced}");
    let global = scan(
        "global.cpp",
        r#"#include <openssl/evp.h>
#define PICK(n) EVP_get_digestbyname(n)
const EVP_MD *digest = PICK("sha384");
#define UNUSED PICK("sha512")
"#,
    );
    assert_eq!(source_calls(&global), [3].into(), "{global}");
    assert!(has(&global, "SHA-384"), "{global}");
    assert!(!has(&global, "SHA-512"), "{global}");
    let runtime = scan(
        "runtime.c",
        r#"#include <openssl/evp.h>
#define PICK(n) EVP_MD_fetch(NULL, n, NULL)
void call() { PICK(name); }"#,
    );
    assert!(source_calls(&runtime).is_empty(), "{runtime}");
    assert_ne!(runtime["detectors"][0]["state"], "covered", "{runtime}");
}

#[test]
fn openssl_wrappers_only_follow_visible_bindings() {
    let mut failures = Vec::new();
    let mut check = |source: &str, want: &[u64]| {
        let answer = scan("bindings.c", source);
        let calls: Vec<_> = answer["findings"]["cryptography"]
            .as_array()
            .into_iter()
            .flatten()
            .flat_map(|item| item["occurrences"].as_array().into_iter().flatten())
            .filter(|site| site["evidence"] == "source" && site["symbol"] == "EVP_get_digestbyname")
            .map(|site| {
                if site["caller"] != "run" {
                    failures.push(format!("{source}: wrong caller in {site}"));
                }
                site["line"].as_u64().unwrap()
            })
            .collect();
        if calls != want {
            failures.push(format!("{source}: got {calls:?}, expected {want:?}"));
        }
    };
    let header = "#include <openssl/evp.h>";
    let wrapper = "#define PICK(n) EVP_get_digestbyname(n)";
    let replace = "#define EVP_get_digestbyname(n) custom(n)";
    let call = r#"void run(void) { PICK("sha384"); }"#;
    let local = "static int EVP_get_digestbyname(const char *n) { return 0; }";
    // Undefining a macro does not remove the function declaration.
    check(
        &format!("{header}\n{wrapper}\n#undef EVP_get_digestbyname\n{call}"),
        &[4],
    );
    check(&format!("{header}\n{wrapper}\n#undef PICK\n{call}"), &[]);
    for dead in [
        format!("#if 0\n{local}\n#endif"),
        format!("#if 0\n{replace}\n#endif"),
        format!("#if 1\n#else\n{replace}\n#endif"),
        "#if 1\n#else\n#undef PICK\n#endif".into(),
        format!("#if 0\n#if 1\n{local}\n#else\n{replace}\n#endif\n#endif"),
    ] {
        let text = format!("{header}\n{wrapper}\n{dead}\n{call}");
        check(&text, &[text.lines().count() as u64]);
    }
    check(
        &format!("{header}\n{wrapper}\n{replace}\n#undef EVP_get_digestbyname\n{call}"),
        &[5],
    );
    check(
        &format!("{header}\n{wrapper}\n{local}\n{replace}\n#undef EVP_get_digestbyname\n{call}"),
        &[],
    );
    let conditional = "#ifdef BUILD\n#undef EVP_get_digestbyname\n#endif";
    check(
        &format!("{header}\n{wrapper}\n{replace}\n{conditional}\n{call}"),
        &[],
    );
    check(
        &format!("{header}\n{wrapper}\n#ifdef BUILD\n{replace}\n#endif\n{call}"),
        &[],
    );
    check(
        &format!("{header}\n{wrapper}\n#if 1\n#else\n{call}\n#endif"),
        &[],
    );
    for uncertain in [
        format!("#if 1\n#else\n{header}\n#endif"),
        format!("#ifdef BUILD\n{header}\n#endif"),
        format!("#if 0\n{header}\n#endif"),
    ] {
        check(
            &format!("#include \"project_api.h\"\n{uncertain}\n{wrapper}\n{call}"),
            &[],
        );
    }
    assert!(failures.is_empty(), "{failures:#?}");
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

#[test]
fn botan_sodium_uses_the_sodium_names() {
    let answer = scan(
        "box.cpp",
        "void f() { Botan::Sodium::crypto_box_curve25519xsalsa20poly1305_keypair(pk, sk); }",
    );
    assert!(
        has(&answer, "X25519") && has(&answer, "XSalsa20-Poly1305"),
        "{answer}"
    );
}

#[test]
fn registry_settings_follow_aliases_and_report_runtime_changes() {
    let answer = scan(
        "digest.c",
        "#include <tomcrypt.h>\n#define sha256_desc md5_desc\n\
         void f() { int i = register_hash(&sha256_desc); hash_memory(i, in, len, out, size); }",
    );
    assert!(has(&answer, "MD5") && !has(&answer, "SHA-256"), "{answer}");
    for change in ["i++;", "pick(&i);"] {
        let text = format!(
            "#include <tomcrypt.h>\nvoid f() {{ int i = register_hash(&sha256_desc); \
             {change} hash_memory(i, in, len, out, size); }}"
        );
        let answer = scan("digest.c", &text);
        assert_eq!(answer["detectors"][0]["state"], "partial", "{answer}");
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

#[test]
fn macros_of_a_hash_table_are_not_nss() {
    let table = "#include \"uthash.h\"\nvoid f(void) { HASH_ADD_INT(all, id, s); HASH_FIND_INT(all, &id, s); HASH_DEL(all, s); }";
    let answer = scan("table.c", table);
    assert_eq!(answer["detectors"][0]["state"], "covered", "{answer}");
    let answer = scan("digest.c", "void f(void) { HASH_Update(c, d, 3); }");
    assert_eq!(answer["detectors"][0]["state"], "partial", "{answer}");
}
