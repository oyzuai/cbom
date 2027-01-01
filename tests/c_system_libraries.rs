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
fn mbedtls_verification_needs_one_typed_public_receiver() {
    let source = r#"#include <mbedtls/lms.h>
int inspect(void) {
    mbedtls_lms_public_t state;
    mbedtls_lms_public_init(&state);
    if (mbedtls_lms_import_public_key(&state, data, sizeof(data)) != 0)
        return 1;
    if (mbedtls_lms_verify(&state, input, length, signature, size) != 0)
        return 1;
    return 0;
}"#;
    let verify = "mbedtls_lms_verify(&state, input, length, signature, size)";
    let statement = format!("if ({verify} != 0)\n        return 1;");
    for call in [
        statement.as_str(),
        &format!("if ({verify} == 0) return 0;"),
        &format!("if ({verify}) return 1;"),
        &format!("return {verify};"),
        &format!("{verify};"),
    ] {
        let text = source.replace(&statement, call);
        let answer = scan("inspect.c", &text);
        let items = answer["findings"]["cryptography"].as_array().unwrap();
        let item = items
            .iter()
            .find(|item| item["name"] == "LMS")
            .unwrap_or_else(|| panic!("{text}: {answer}"));
        let sites = item["occurrences"].as_array().unwrap();
        assert_eq!(sites.len(), 1, "{answer}");
        assert_eq!(sites[0]["evidence"], "source", "{answer}");
        assert_eq!(sites[0]["line"], 7, "{answer}");
        assert_eq!(sites[0]["caller"], "inspect", "{answer}");
        assert_eq!(sites[0]["symbol"], "mbedtls_lms_verify", "{answer}");
    }
    for ordinary in ["static int inspect", "static inline unsigned int inspect"] {
        let text = source.replace("int inspect", ordinary);
        let answer = scan("qualified.c", &text);
        let caller = &answer["findings"]["cryptography"][0]["occurrences"][0]["caller"];
        assert_eq!(caller, "inspect", "{answer}");
    }
    for (old, new) in [
        ("int inspect(void)", "int (inspect)(void)"),
        ("int inspect(void)", "static unsigned int (inspect)(void)"),
        ("int inspect(void)", "result_t (inspect)(void)"),
        ("int inspect(void)", "int (inspect(void))"),
        ("int inspect(void)", "int (*inspect(void))(void)"),
        ("&state, input,", "&state, reset_and_get_input(&state),"),
        ("signature, size)", "signature, sizeof(state))"),
        ("data, sizeof(data)", "data, sizeof(state)"),
        (
            "data, sizeof(data)",
            "reset_and_get_input(&state), sizeof(data)",
        ),
        ("public_init(&state)", "public_init(&state, &state)"),
        ("#include <mbedtls/lms.h>", ""),
        ("<mbedtls/lms.h>", "<project/lms.h>"),
        ("<mbedtls/lms.h>", "<mbedtls /lms.h>"),
        ("<mbedtls/lms.h>", "PROJECT_HEADER"),
        ("mbedtls_lms_public_t", "struct unrelated"),
        (
            "mbedtls_lms_public_t state",
            "int state; mbedtls_lms_public_t state",
        ),
        (
            "mbedtls_lms_public_t state",
            "mbedtls_lms_public_t first; mbedtls_lms_public_t state",
        ),
        (
            "mbedtls_lms_public_t state;",
            "mbedtls_lms_public_t *state;",
        ),
        ("mbedtls_lms_public_init(&state);", ""),
        ("public_init(&state)", "public_init(&other)"),
        ("public_init(&state)", "public_init(&state, other)"),
        ("data, sizeof(data)", "data"),
        ("data, sizeof(data)", "data, sizeof(data), other"),
        (
            "public_init(&state);",
            "public_init(&state); mbedtls_lms_public_init(&state);",
        ),
        ("import_public_key(&state", "import_public_key(&other"),
        ("import_public_key(&state", "load(&state"),
        ("verify(&state", "verify(&other"),
        ("verify(&state", "verify(state"),
        ("length, signature, size", "length, signature"),
        ("length, signature, size", "length, signature, size, extra"),
        ("length, signature", "length, "),
        ("if (mbedtls_lms_verify", "if (api.mbedtls_lms_verify"),
        ("if (mbedtls_lms_verify", "if (api->mbedtls_lms_verify"),
        ("mbedtls_lms_public_init", "api.mbedtls_lms_public_init"),
        ("return 1;", "return 1; int state;"),
        ("return 1;", "return 1; reset(&state);"),
        ("return 1;", "return 1; { }"),
        ("return 1;", "return 1; } int second(void) {"),
        ("if (mbedtls_lms_verify", "if (false && mbedtls_lms_verify"),
        (
            "if (mbedtls_lms_import_public_key",
            "if (api.mbedtls_lms_import_public_key",
        ),
        ("#include <mbedtls/lms.h>", "#include <mbedtls/lms.h> extra"),
    ] {
        let text = source.replacen(old, new, 1);
        assert_ne!(text, source, "{old}");
        let answer = scan("inspect.c", &text);
        assert!(!has(&answer, "LMS"), "{text}: {answer}");
    }
    for expression in [
        format!("sizeof({verify});"),
        format!("_Generic(({verify}), int: 1);"),
        format!("(void)sizeof({verify});"),
        format!("_Static_assert(sizeof({verify}) > 0, \"type\");"),
    ] {
        let text = source.replace(&statement, &expression);
        assert!(!has(&scan("inspect.c", &text), "LMS"), "{text}");
    }
    for other in [
        "#define mbedtls_lms_verify project_verify",
        "#undef mbedtls_lms_public_init",
        "static int mbedtls_lms_verify(int n) { return n; }",
        "static int mbedtls_lms_verify(int n);",
        "int (mbedtls_lms_verify)(int);",
        "typedef int mbedtls_lms_public_t;",
        "void extra(void) { mbedtls_lms_verify(0); }",
    ] {
        for text in [format!("{other}\n{source}"), format!("{source}\n{other}")] {
            assert!(!has(&scan("inspect.c", &text), "LMS"), "{text}");
        }
    }
    let late = source.replace("#include <mbedtls/lms.h>", "");
    assert!(!has(
        &scan("late.c", &format!("{late}\n#include <mbedtls/lms.h>")),
        "LMS"
    ));
    let unevaluated = source.replace("int inspect(void) {", "int inspect(void) { sizeof(({");
    assert!(!has(
        &scan("unevaluated.c", &format!("{unevaluated})); }}")),
        "LMS"
    ));
    for condition in ["#if 0", "#ifdef BUILD"] {
        let text = format!("{condition}\n{source}\n#endif");
        assert!(!has(&scan("inspect.c", &text), "LMS"), "{text}");
    }
    for name in ["inspect.cpp", "inspect.C", "inspect.h"] {
        assert!(!has(&scan(name, source), "LMS"), "{name}");
    }
    let local = "static int mbedtls_lms_verify(int n) { return n; }\nint f(void) { return mbedtls_lms_verify(0); }";
    assert!(!has(&scan("local.c", local), "LMS"));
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

#[test]
fn psa_hkdf_needs_the_direct_setup_and_typed_operation() {
    let source = r#"#include <psa/crypto.h>
int derive(void) {
    psa_key_derivation_operation_t operation = PSA_KEY_DERIVATION_OPERATION_INIT;
    return psa_key_derivation_setup(&operation, PSA_ALG_HKDF(PSA_ALG_SHA_256));
}
"#;
    let setup = "psa_key_derivation_setup(&operation, PSA_ALG_HKDF(PSA_ALG_SHA_256))";
    let returned = format!("return {setup};");
    for text in [
        source.to_owned(),
        source.replace(&returned, &format!("{setup};")),
        source
            .replace("<psa/crypto.h>", "<mbedtls/psa_util.h>")
            .replace(
                &returned,
                &format!("if ({setup} != PSA_SUCCESS)\n        return 1;\n    return 0;"),
            ),
        source.replace(
            setup,
            "psa_key_derivation_setup(\n        &operation, PSA_ALG_HKDF(PSA_ALG_SHA_256))",
        ),
    ] {
        let answer = scan("derive.c", &text);
        let sites = answer["findings"]["cryptography"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["name"] == "HKDF-SHA-256")
            .unwrap_or_else(|| panic!("{text}: {answer}"))["occurrences"]
            .as_array()
            .unwrap();
        assert_eq!(sites.len(), 1, "{answer}");
        assert_eq!(sites[0]["evidence"], "source", "{answer}");
        assert_eq!(sites[0]["location"], "derive.c", "{answer}");
        assert_eq!(sites[0]["line"], 4, "{answer}");
        assert_eq!(sites[0]["caller"], "derive", "{answer}");
        assert_eq!(sites[0]["symbol"], "psa_key_derivation_setup", "{answer}");
        assert_eq!(answer["detectors"][0]["state"], "covered", "{answer}");
    }
    let second = source
        .split_once('\n')
        .unwrap()
        .1
        .replace("int derive", "int another");
    let answer = scan("derive.c", &format!("{source}{second}"));
    let findings = answer["findings"]["cryptography"].as_array().unwrap();
    assert_eq!(findings.len(), 1, "{answer}");
    assert_eq!(findings[0]["name"], "HKDF-SHA-256", "{answer}");
    let sites = findings[0]["occurrences"].as_array().unwrap();
    assert_eq!(sites.len(), 2, "{answer}");
    for (line, caller) in [(4, "derive"), (8, "another")] {
        assert!(
            sites
                .iter()
                .any(|site| site["line"] == line && site["caller"] == caller),
            "{answer}"
        );
    }

    let indirect = source.replace("PSA_ALG_HKDF(PSA_ALG_SHA_256)", "get_algorithm()");
    let answer = scan("derive.c", &indirect);
    assert!(!has(&answer, "HKDF-SHA-256"), "{answer}");
    assert_eq!(answer["detectors"][0]["state"], "partial", "{answer}");
    assert!(
        answer["detectors"][0]["parts"]
            .to_string()
            .contains("uses a PSA key derivation algorithm that could not be read"),
        "{answer}"
    );
    assert!(!has(
        &scan("derive.c", source.strip_suffix("}\n").unwrap()),
        "HKDF-SHA-256"
    ));

    let earlier = source
        .replace(
            "int derive(void)",
            "int derive(psa_algorithm_t choice, const uint8_t *data, size_t size, uint8_t *digest)",
        )
        .replace(
            "    psa_key_derivation_operation_t operation",
            r#"    psa_key_derivation_operation_t other = PSA_KEY_DERIVATION_OPERATION_INIT;
    if (psa_key_derivation_setup == NULL) return 0;
    psa_key_derivation_setup(&other, choice);
    psa_hash_compute(PSA_ALG_SHA_256, data, size, digest, 32, &size);
    psa_key_derivation_operation_t operation"#,
        );
    let answer = scan("derive.c", &earlier);
    let findings = answer["findings"]["cryptography"].as_array().unwrap();
    assert_eq!(findings.len(), 1, "{answer}");
    assert_eq!(findings[0]["name"], "HKDF-SHA-256", "{answer}");
    assert_eq!(findings[0]["occurrences"][0]["line"], 8, "{answer}");
    assert_eq!(answer["detectors"][0]["state"], "partial", "{answer}");
    assert!(
        answer["detectors"][0]["parts"]
            .to_string()
            .contains("chooses an algorithm when it runs"),
        "{answer}"
    );

    for (return_type, prefix) in [("psa_status_t", "return "), ("void", "")] {
        let helper = format!(
            "{return_type} forward(psa_key_derivation_operation_t *op, psa_algorithm_t alg) {{\n    \
             {prefix}psa_key_derivation_setup(op, alg);\n}}\n"
        );
        for (text, line) in [
            (
                source.replace("int derive", &format!("{helper}int derive")),
                7,
            ),
            (format!("{source}{helper}"), 4),
        ] {
            let answer = scan("derive.c", &text);
            let findings = answer["findings"]["cryptography"].as_array().unwrap();
            assert_eq!(findings.len(), 1, "{answer}");
            assert_eq!(findings[0]["name"], "HKDF-SHA-256", "{answer}");
            assert_eq!(findings[0]["occurrences"][0]["line"], line, "{answer}");
        }
    }

    for (old, new) in [
        ("#include <psa/crypto.h>", ""),
        ("<psa/crypto.h>", "<project/psa/crypto.h>"),
        ("<psa/crypto.h>", "<psa /crypto.h>"),
        ("<psa/crypto.h>", "\"psa/crypto.h\""),
        ("#include <psa/crypto.h>", "#if 0\n#include <psa/crypto.h>\n#endif"),
        ("#include <psa/crypto.h>", "??=include <psa/crypto.h>"),
        ("int derive", "// comment ??/\nint derive"),
        ("int derive(void)", "int (derive)(void)"),
        (
            "int derive",
            "int psa_key_derivation_setup(void *p, int alg) { return 0; }\nint derive",
        ),
        (
            "int derive",
            "int (*psa_key_derivation_setup)(void *, int);\nint derive",
        ),
        ("int derive", "#define PSA_ALG_HKDF(n) 1\nint derive"),
        (&returned, &format!("#if 0\n{setup};\n#endif\n    return 0;")),
        ("psa_key_derivation_operation_t operation", "int operation"),
        ("psa_key_derivation_operation_t operation", "psa_key_derivation_operation_t *operation"),
        (
            "int derive(void) {\n    psa_key_derivation_operation_t operation = PSA_KEY_DERIVATION_OPERATION_INIT;",
            "psa_key_derivation_operation_t operation = PSA_KEY_DERIVATION_OPERATION_INIT;\nint derive(void) {",
        ),
        (&returned, &format!("{{ int operation; {returned} }}")),
        ("&operation, PSA_", "&other, PSA_"),
        ("return psa_", "return object.psa_"),
        ("return psa_", "return object->psa_"),
        (&returned, &format!("return sizeof({setup});")),
        ("PSA_ALG_HKDF(PSA_ALG_SHA_256)", "\"HKDF-SHA-256\""),
        ("PSA_ALG_SHA_256", "PSA_ALG_SHA_512"),
        ("PSA_ALG_HKDF(PSA_ALG_SHA_256)", "get_algorithm()"),
        ("SHA_256))", "SHA_256) | other)"),
        ("PSA_ALG_SHA_256)", "PSA_ALG_SHA_256), other"),
    ] {
        let text = source.replace(old, new);
        assert_ne!(text, source);
        assert!(!has(&scan("derive.c", &text), "HKDF-SHA-256"), "{text}");
    }
    assert!(!has(&scan("derive.cpp", source), "HKDF-SHA-256"));
}

#[test]
fn psa_hkdf_keeps_independent_calls_after_a_completed_block() {
    let source = r#"#include <psa/crypto.h>
int derive(void) {
    psa_key_derivation_operation_t operation = PSA_KEY_DERIVATION_OPERATION_INIT;
    psa_key_derivation_operation_t second = PSA_KEY_DERIVATION_OPERATION_INIT;
    if (psa_key_derivation_setup(&second, PSA_ALG_HKDF(PSA_ALG_SHA_256)) != PSA_SUCCESS) {
        return 1;
    }
    return psa_key_derivation_setup(&operation, PSA_ALG_HKDF(PSA_ALG_SHA_256));
}
"#;
    let expected_lines = |text: &str, expected: &[u64]| {
        let answer = scan("derive.c", text);
        let findings = answer["findings"]["cryptography"].as_array().unwrap();
        assert_eq!(findings.len(), 1, "{answer}");
        assert_eq!(findings[0]["name"], "HKDF-SHA-256", "{answer}");
        let mut lines = Vec::new();
        for site in findings[0]["occurrences"].as_array().unwrap() {
            assert_eq!(site["caller"], "derive", "{answer}");
            assert_eq!(site["evidence"], "source", "{answer}");
            lines.push(site["line"].as_u64().unwrap());
        }
        lines.sort_unstable();
        assert_eq!(lines.as_slice(), expected, "{answer}");
    };
    expected_lines(source, &[5, 8]);
    expected_lines(
        &source.replace(
            "psa_key_derivation_operation_t operation = PSA_KEY_DERIVATION_OPERATION_INIT;",
            "{ psa_key_derivation_operation_t operation = PSA_KEY_DERIVATION_OPERATION_INIT; }",
        ),
        &[5],
    );
    expected_lines(
        &source.replace(
            "return psa_key_derivation_setup(&operation, PSA_ALG_HKDF(PSA_ALG_SHA_256));",
            "return sizeof(psa_key_derivation_setup(&operation, PSA_ALG_HKDF(PSA_ALG_SHA_256)));",
        ),
        &[5],
    );
}

#[test]
fn psa_hkdf_distinguishes_struct_members_from_callee_bindings() {
    let source = r#"#include <psa/crypto.h>
struct custom { int psa_key_derivation_setup; };
int derive(void) {
    psa_key_derivation_operation_t operation = PSA_KEY_DERIVATION_OPERATION_INIT;
    return psa_key_derivation_setup(&operation, PSA_ALG_HKDF(PSA_ALG_SHA_256));
}
"#;
    let answer = scan("derive.c", source);
    let findings = answer["findings"]["cryptography"].as_array().unwrap();
    assert_eq!(findings.len(), 1, "{answer}");
    assert_eq!(findings[0]["name"], "HKDF-SHA-256", "{answer}");
    let sites = findings[0]["occurrences"].as_array().unwrap();
    assert_eq!(sites.len(), 1, "{answer}");
    assert_eq!(sites[0]["line"], 5, "{answer}");
    assert_eq!(sites[0]["caller"], "derive", "{answer}");
    assert_eq!(sites[0]["evidence"], "source", "{answer}");

    for text in [
        source.replace(
            "int derive(void) {",
            "int derive(void) {\n    int (*psa_key_derivation_setup)(void *, int) = 0;",
        ),
        source.replace(
            "int psa_key_derivation_setup;",
            "enum { psa_key_derivation_setup = 1 } value;",
        ),
    ] {
        let answer = scan("derive.c", &text);
        assert!(!has(&answer, "HKDF-SHA-256"), "{answer}");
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
fn evp_wrappers_add_source_only_for_direct_literal_statements() {
    let header = "#include <openssl/evp.h>";
    let forward = "#define PICK(n) EVP_get_digestbyname(n)";
    let call = r#"PICK("sha384")"#;
    let sites = |answer: &Value| {
        answer["findings"]["cryptography"]
            .as_array()
            .into_iter()
            .flatten()
            .flat_map(|item| item["occurrences"].as_array().into_iter().flatten())
            .filter(|site| site["evidence"] == "source")
            .cloned()
            .collect::<Vec<_>>()
    };
    for (selector, body, literal, name) in [
        ("EVP_get_digestbyname", "(n)", "sha384", "SHA-384"),
        ("EVP_get_cipherbyname", "(n)", "aes-128-cbc", "AES-CBC-128"),
        ("EVP_MD_fetch", "(NULL, n, NULL)", "sha256", "SHA-256"),
        (
            "EVP_CIPHER_fetch",
            "(NULL, n, NULL)",
            "aes-192-cbc",
            "AES-CBC-192",
        ),
    ] {
        let source = format!(
            r#"#include <openssl/ssl.h>
#define LOOKUP(n) {selector}{body}
void first(void) {{ LOOKUP("{literal}"); }}
const void *second(void) {{ return LOOKUP( "{literal}" ); }}
void dynamic(const char *name) {{ LOOKUP(name); }}"#
        );
        let answer = scan("choices.cpp", &source);
        assert!(has(&answer, name), "{source}: {answer}");
        assert_eq!(answer["detectors"][0]["state"], "partial", "{answer}");
        let calls = sites(&answer);
        assert_eq!(calls.len(), 2, "{source}: {answer}");
        for (line, caller) in [(3, "first"), (4, "second")] {
            assert!(
                calls.iter().any(|site| site["caller"] == caller
                    && site["line"] == line
                    && site["symbol"] == selector),
                "{source}: {answer}"
            );
        }
        assert!(
            answer["findings"]["cryptography"]
                .to_string()
                .contains("library-name"),
            "{answer}"
        );
    }
    let source = format!("{header}\n{forward}\nconst void *choose(void) {{ return {call}; }}");
    let answer = scan("choose.c", &source);
    assert_eq!(sites(&answer).len(), 1, "{answer}");
    assert_eq!(sites(&answer)[0]["caller"], "choose");
    let before = format!(
        "{header}\nvoid before(void) {{ {call}; }}\n{forward}\nvoid after(void) {{ {call}; }}"
    );
    let answer = scan("order.c", &before);
    let calls = sites(&answer);
    assert_eq!(calls.len(), 1, "{answer}");
    assert_eq!(calls[0]["caller"], "after", "{answer}");
    for other in [
        forward,
        "#define PICK custom",
        "#undef PICK",
        "#define EVP_get_digestbyname custom\n#undef EVP_get_digestbyname",
        "#undef EVP_get_digestbyname",
        "#if 0\n#define EVP_get_digestbyname custom\n#endif",
        "#define CAT(a,b) a ## b",
        "int same(void) { return EVP_get_digestbyname == other; }",
        "int same(void) { return other == EVP_get_digestbyname; }",
        "static int EVP_get_digestbyname(const char *n) { return 0; }",
        "void f(void) { lookup other, EVP_get_digestbyname; }",
    ] {
        let text = format!("{header}\n{forward}\n{other}\nvoid f(void) {{ {call}; }}");
        let answer = scan("conflict.c", &text);
        assert!(sites(&answer).is_empty(), "{text}: {answer}");
    }
    for (old, new) in [
        (header, ""),
        (header, "#include \"openssl/evp.h\""),
        (header, "#include <openssl /evp.h>"),
        (header, "#ifdef BUILD\n#include <openssl/evp.h>\n#endif"),
        (header, "#if 1\n#else\n#include <openssl/evp.h>\n#endif"),
        (forward, "#define PICK (n) EVP_get_digestbyname(n)"),
        (forward, "#define PICK(n) EVP_get_digestbyname(other)"),
        (forward, "#define PICK(n) EVP_MD_fetch(ctx, n, NULL)"),
        (forward, "#define PICK(n) EVP_MD_fetch(N ULL, n, NULL)"),
        (forward, "#define PICK(n) EVP_get_cipherbyname(n)"),
        ("choose(void)", "(choose)(void)"),
        ("choose(void)", "(choose(void))"),
        ("return", "lookup (EVP_get_digestbyname) = custom; return"),
        ("return", "return api."),
        ("return", "return api->"),
        (call, r#"sizeof(PICK("sha384"))"#),
        (call, r#"PICK(L"sha384")"#),
        (call, r#"PICK(u8"sha384")"#),
        (call, r#"PICK(R"(sha384)")"#),
        (call, r#"PICK("sha" "384")"#),
        (call, r#"PICK("sha384", other)"#),
        (call, r#"PICK(("sha384"))"#),
        (call, r#"PICK("sha384") + 1"#),
        (call, "PICK(name)"),
    ] {
        let text = source.replace(old, new);
        assert_ne!(text, source);
        let answer = scan("other.cpp", &text);
        assert!(sites(&answer).is_empty(), "{text}: {answer}");
    }
    // A semicolon inside a control expression does not begin a statement.
    for body in [
        r#"for (; PICK("sha384");) { break; }"#,
        r#"for (start(lookup[0]); PICK("sha384"); step()) {}"#,
        r#"for (; sizeof(PICK("sha384")); ) {}"#,
        r#"for (; cond && PICK("sha384"); ) {}"#,
        r#"use(value; PICK("sha384"); );"#,
        r#"items[index; PICK("sha384"); ];"#,
    ] {
        let text = format!("{header}\n{forward}\nvoid choose(void) {{ {body} }}");
        let answer = scan("clause.c", &text);
        assert!(sites(&answer).is_empty(), "{text}: {answer}");
        assert_eq!(answer["detectors"][0]["state"], "partial", "{answer}");
        assert!(has(&answer, "SHA-384"), "{answer}");
        assert!(
            answer["findings"]["cryptography"]
                .to_string()
                .contains("library-name"),
            "{answer}"
        );
    }
    let text = format!(
        "{header}\n{forward}\nconst void *choose(void) {{ use(items[lookup()]);\n{call};\nreturn {call}; }}"
    );
    let answer = scan("statements.c", &text);
    let calls = sites(&answer);
    assert_eq!(calls.len(), 2, "{answer}");
    for line in [4, 5] {
        assert!(
            calls.iter().any(|site| site["caller"] == "choose"
                && site["line"] == line
                && site["symbol"] == "EVP_get_digestbyname"),
            "{answer}"
        );
    }
    let global = format!("{header}\n{forward}\nconst void *item = {call};");
    let answer = scan("global.cpp", &global);
    assert!(
        sites(&answer).is_empty() && has(&answer, "SHA-384"),
        "{answer}"
    );
}

#[test]
fn macros_of_a_hash_table_are_not_nss() {
    let table = "#include \"uthash.h\"\nvoid f(void) { HASH_ADD_INT(all, id, s); HASH_FIND_INT(all, &id, s); HASH_DEL(all, s); }";
    let answer = scan("table.c", table);
    assert_eq!(answer["detectors"][0]["state"], "covered", "{answer}");
    let answer = scan("digest.c", "void f(void) { HASH_Update(c, d, 3); }");
    assert_eq!(answer["detectors"][0]["state"], "partial", "{answer}");
}
