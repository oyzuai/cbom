//! Native source declarations and selection at the point of use.
use super::{folder, fs, Command, Value};

fn native_report(
    file: &str,
    source: &str,
    expected: &[(&str, &str, u64)],
    reason: Option<&str>,
) -> Value {
    let root = folder(file);
    fs::write(root.join(file), source).unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_oyzu-cbom"))
        .current_dir(&root)
        .args(["scan", "--format", "json", "--source", file])
        .output()
        .unwrap();
    fs::remove_dir_all(root).unwrap();
    assert!(output.status.success(), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    let rows = report["records"].as_array().unwrap();
    let mut calls = rows
        .iter()
        .filter(|row| row["evidence"] == "source")
        .map(|row| {
            (
                row["name"].as_str().unwrap(),
                row["caller"].as_str().unwrap(),
                row["line"].as_u64().unwrap(),
            )
        })
        .collect::<Vec<_>>();
    calls.sort_by_key(|(_, _, line)| *line);
    assert_eq!(calls, expected, "{source}\n{report}");
    assert!(report["next"].is_null());
    let coverage = if reason.is_some() {
        "partial"
    } else {
        "covered"
    };
    assert_eq!(rows[0]["coverage"], coverage, "{source}\n{report}");
    if let Some(reason) = reason {
        assert!(
            rows.iter()
                .any(|row| row["unread"].as_str().is_some_and(|s| s.contains(reason))),
            "{source}\n{report}"
        );
    }
    report
}

#[test]
fn native_psa_setup_uses_the_visible_operation() {
    let setup = "psa_key_derivation_operation_t op = PSA_KEY_DERIVATION_OPERATION_INIT;";
    let call = "psa_key_derivation_setup(&op, PSA_ALG_HKDF(PSA_ALG_SHA_256))";
    for extra in [
        "",
        "struct S { int psa_key_derivation_setup; };",
        "union S { int psa_key_derivation_operation_t; };",
        "struct psa_key_derivation_setup { int op; };",
        "struct psa_key_derivation_operation_t { int n; };",
        "void other(void) { int (*psa_key_derivation_setup)(void); }",
        "struct S { int (*psa_key_derivation_setup)(void); int op; };",
    ] {
        let source = format!(
            "#include <psa/crypto.h>\n{extra}\nvoid derive(void) {{ {setup}\n\
             if ({call}) {{ return; }}\n{}\n{}; }}",
            setup.replace(" op ", " second "),
            call.replace("&op", "&second"),
        );
        native_report(
            "derive.c",
            &source,
            &[("HKDF-SHA-256", "derive", 4), ("HKDF-SHA-256", "derive", 6)],
            None,
        );
    }
    let source = format!("#include <psa/crypto.h>\nvoid derive(void) {{ {setup}\n{call}; }}");
    for statement in [
        "psa_key_derivation_setup:",
        "if (op.state == expected) {}",
        "{ int op; change(&op); }",
        "{ callback psa_key_derivation_setup; }",
        "(op);",
    ] {
        let source = source.replace(setup, &format!("{setup} {statement}"));
        native_report("derive.c", &source, &[("HKDF-SHA-256", "derive", 3)], None);
    }
    for declaration in [
        "int (*psa_key_derivation_setup)(void *, int) = local;",
        "callback other, psa_key_derivation_setup;",
        "callback (psa_key_derivation_setup) = local;",
    ] {
        let local = source.replace(setup, &format!("{setup} {declaration}"));
        native_report("derive.c", &local, &[], None);
    }
    native_report(
        "derive.c",
        &source.replace("#include <psa/crypto.h>", ""),
        &[],
        None,
    );
    for change in [
        source.replace("PSA_ALG_HKDF(PSA_ALG_SHA_256)", "choice"),
        source.replace(" = PSA_KEY_DERIVATION_OPERATION_INIT", ""),
        source.replace(
            "#include <psa/crypto.h>",
            "#ifdef PSA\n#include <psa/crypto.h>\n#endif",
        ),
        source.replace("PSA_ALG_SHA_256", "runtime"),
        source.replace(setup, &format!("{setup} change(&op);")),
        source.replace(setup, &format!("{setup} if (x) op = other;")),
        source.replace(setup, &format!("{setup} (op) = other;")),
        source.replace(setup, &format!("{setup} op.state = 0;")),
        source.replace(
            setup,
            &format!("{setup}\n#ifdef CUSTOM\n change(&op);\n#endif"),
        ),
    ] {
        native_report("derive.c", &change, &[], Some("PSA"));
    }
}

#[test]
fn native_psa_setup_window_counts_tokens_on_both_sides() {
    // Count from the operation type through its semicolon to the call,
    // and from the function name through the matching closing parenthesis.
    for extra in [0, 1] {
        let source = format!(
            "#include <psa/crypto.h>\nvoid f(void) {{ psa_key_derivation_operation_t op = \
             PSA_KEY_DERIVATION_OPERATION_INIT; {}\n\
             psa_key_derivation_setup(&op, PSA_ALG_HKDF(PSA_ALG_SHA_256)); }}",
            ";".repeat(256 - 5 + extra)
        );
        let expected = [("HKDF-SHA-256", "f", 3)];
        native_report(
            "window.c",
            &source,
            &expected[..1 - extra],
            (extra == 1).then_some("256"),
        );
    }
    for extra in [0, 1] {
        let source = format!(
            "#include <psa/crypto.h>\nvoid f(void) {{ psa_key_derivation_operation_t op = \
             PSA_KEY_DERIVATION_OPERATION_INIT;\n\
             psa_key_derivation_setup(&op, {}PSA_ALG_HKDF(PSA_ALG_SHA_256){}); }}",
            "(".repeat(123 + extra),
            ")".repeat(123 + extra)
        );
        // A balanced pair adds two tokens. The plain call ends at offset 9.
        native_report(
            "window.c",
            &source,
            &[("HKDF-SHA-256", "f", 3)][..1 - extra],
            (extra == 1).then_some("256"),
        );
    }
}

#[test]
fn native_cng_keeps_established_provider_selectors() {
    let digest = format!(
        "{}#include \"deskvault.h\"\n\n#define DV_ID_PROVIDER BCRYPT_SHA256_ALGORITHM\n\n\
         int dv_item_id(const unsigned char *item, size_t item_len, unsigned char *out)\n{{\n\
         BCRYPT_ALG_HANDLE provider = NULL;\nint rc = DV_ERR;\n\n\
         if (!dv_cng_ok(BCryptOpenAlgorithmProvider(&provider, DV_ID_PROVIDER, NULL, 0)))\n\
         return DV_ERR;\n\nBCryptHash(provider, NULL, 0, item, item_len, out, DV_ID_BYTES); }}",
        "\n".repeat(7)
    );
    native_report(
        "digest.c",
        &digest,
        &[("SHA-256", "dv_item_id", 17)],
        Some("when it runs"),
    );

    let agreement = format!(
        "{}#ifdef _WIN32\n\n#include <windows.h>\n#include <bcrypt.h>\n{}\
         int ta_win_agree_prekey(void)\n{{\nBCRYPT_ALG_HANDLE alg = NULL;\n{}\
         status = BCryptOpenAlgorithmProvider(&alg, BCRYPT_ECDH_P256_ALGORITHM, NULL, 0);\n\
         }}\n#endif",
        "\n".repeat(11),
        "\n".repeat(8),
        "\n".repeat(6)
    );
    native_report(
        "win_cng.c",
        &agreement,
        &[("ECDH-P-256", "ta_win_agree_prekey", 33)],
        Some("conditional"),
    );
    native_report(
        "win_cng.c",
        &agreement.replace("BCRYPT_ECDH_P256_ALGORITHM", "BCRYPT_MLKEM_ALGORITHM"),
        &[],
        Some("CNG"),
    );
}

#[test]
fn native_cng_macro_choice_must_still_be_visible() {
    let header = "#include <bcrypt.h>\n#define PICK BCRYPT_SHA256_ALGORITHM";
    let call = "BCryptOpenAlgorithmProvider(&h, PICK, NULL, 0);";
    for change in [
        "#undef PICK",
        "#define PICK runtime",
        "#ifdef OTHER\n#undef PICK\n#endif",
        "#undef PICK\n#define PICK BCRYPT_MLDSA_ALGORITHM",
        "#define BCRYPT_SHA256_ALGORITHM BCRYPT_MLKEM_ALGORITHM",
        "LPCWSTR BCRYPT_SHA256_ALGORITHM = runtime;",
    ] {
        let source =
            format!("{header}\n{change}\nvoid select(void) {{ BCRYPT_ALG_HANDLE h; {call} }}");
        native_report("macros.c", &source, &[], Some("CNG"));
    }
    let source = format!("{header}\n#if 0\n#undef PICK\n#endif\nvoid select(void) {{ BCRYPT_ALG_HANDLE h; {call} }}\n#undef PICK");
    native_report("macros.c", &source, &[("SHA-256", "select", 6)], None);
}

#[test]
fn native_cng_reads_the_selector_at_the_call() {
    let head = "#include <bcrypt.h>\nvoid choose(void) { BCRYPT_ALG_HANDLE h = 0;";
    let call = "BCryptOpenAlgorithmProvider(&h, BCRYPT_MLDSA_ALGORITHM, NULL, 0);";
    for statement in [
        "",
        ";",
        "(h);",
        "other(&result);",
        "other.h = result;",
        "if (h == expected) {}",
        "struct Info { int BCryptOpenAlgorithmProvider; };",
        "{ int h; take(&h); }",
    ] {
        let source = format!("{head} {statement}\n{call} }}");
        native_report("cng.c", &source, &[("ML-DSA", "choose", 3)], None);
        native_report(
            "cng.c",
            &source.replace("MLDSA", "MLKEM"),
            &[("ML-KEM", "choose", 3)],
            None,
        );
    }
    let source = format!("{head}\n{call} }}");
    for algorithm in ["ML-DSA", "ML-KEM"] {
        let literal = source.replace("BCRYPT_MLDSA_ALGORITHM", &format!("L\"{algorithm}\""));
        native_report("cng.c", &literal, &[(algorithm, "choose", 3)], None);
        native_report(
            "cng.c",
            &literal.replace("NULL, 0", "NULL, flags"),
            &[],
            Some("CNG"),
        );
    }
    let inactive =
        format!("{head}\n#if 1\n;\n#elif OTHER\nreset(&h);\n#else\nreset(&h);\n#endif\n{call} }}");
    native_report("cng.c", &inactive, &[("ML-DSA", "choose", 10)], None);
    native_report(
        "cng.c",
        &inactive.replace("#if 1", "#if CONFIG"),
        &[],
        Some("CNG"),
    );
    for change in [
        source.replace("NULL", "provider"),
        source.replace(", 0);", ", flags);"),
        source.replace(", 0);", ", 1);"),
        source.replace("BCRYPT_MLDSA_ALGORITHM", "selection"),
        source.replace("BCRYPT_MLDSA_ALGORITHM", "L\"BCRYPT_MLDSA_ALGORITHM\""),
        source.replace("&h", "&other"),
        source.replace(head, &format!("{head} reset(&h);")),
        source.replace(head, &format!("{head} if (cond) h = value;")),
        source.replace(head, &format!("{head} (h) = value;")),
        source.replace(head, &format!("{head} h++;")),
        source.replace(head, &format!("{head} h |= bits;")),
        source.replace(head, &format!("{head} h = value; {}", ";".repeat(260))),
    ] {
        native_report("cng.c", &change, &[], Some("CNG"));
    }
    let local_pointer = format!("{head} callback (*BCryptOpenAlgorithmProvider)(int);\n{call} }}");
    native_report("cng.c", &local_pointer, &[], None);
    let local = format!(
        "{head} LPCWSTR BCRYPT_MLDSA_ALGORITHM = BCRYPT_SHA256_ALGORITHM;\n\
         (BCryptOpenAlgorithmProvider);\n{call} }}"
    );
    native_report("cng.c", &local, &[("SHA-256", "choose", 4)], None);
    let changed = local.replace(
        "(BCryptOpenAlgorithmProvider);",
        "mutate(&BCRYPT_MLDSA_ALGORITHM);",
    );
    native_report("cng.c", &changed, &[], Some("CNG"));
    let distant = format!(
        "#include <bcrypt.h>\nvoid choose(void) {{ LPCWSTR BCRYPT_MLDSA_ALGORITHM = BCRYPT_SHA256_ALGORITHM;\n\
         {} BCRYPT_ALG_HANDLE h;\n{call} }}",
        ";".repeat(270)
    );
    native_report("cng.c", &distant, &[], Some("256"));
    for extra in [0, 1] {
        let source = format!("{head} {}\n{call} }}", ";".repeat(251 + extra));
        native_report(
            "cng.c",
            &source,
            &[("ML-DSA", "choose", 3)][..1 - extra],
            (extra == 1).then_some("256"),
        );
        let selector = format!(
            "{}BCRYPT_MLDSA_ALGORITHM{}",
            "(".repeat(123 + extra),
            ")".repeat(123 + extra)
        );
        let source = format!(
            "{head}\n{} }}",
            call.replace("BCRYPT_MLDSA_ALGORITHM", &selector)
        );
        native_report(
            "cng.c",
            &source,
            &[("ML-DSA", "choose", 3)][..1 - extra],
            (extra == 1).then_some("256"),
        );
    }
}

#[test]
fn native_cng_selector_initializers_are_bounded() {
    let scan = |statement: &str, expected: &[(&str, &str, u64)], reason| {
        let program = format!(
            "#include <bcrypt.h>\nvoid choose(void) {{ BCRYPT_ALG_HANDLE h = 0; {statement}\n\
             BCryptOpenAlgorithmProvider(&h, choice, NULL, 0); }}"
        );
        native_report("aliases.c", &program, expected, reason);
    };
    scan(
        "LPCWSTR choice=L\"SHA256\";",
        &[("SHA-256", "choose", 3)],
        None,
    );
    for statement in [
        "LPCWSTR choice = BCRYPT_MLDSA_ALGORITHM;",
        "LPCWSTR a=BCRYPT_MLDSA_ALGORITHM,b=a,c=b,choice=c;",
    ] {
        scan(statement, &[("ML-DSA", "choose", 3)], None);
    }
    for statement in [
        "LPCWSTR a=BCRYPT_MLDSA_ALGORITHM,b=a,c=b,d=c,choice=d;",
        "LPCWSTR a=choice,choice=a;",
        "LPCWSTR choice=BCRYPT_MLDSA_ALGORITHM; choice=runtime;",
        "LPCWSTR choice=BCRYPT_MLDSA_ALGORITHM; if (x) reset(&choice);",
    ] {
        scan(statement, &[], Some("CNG"));
    }
}

#[test]
fn native_cng_distinguishes_bare_names_from_known_selectors() {
    for source in [
        "int BCryptOpenAlgorithmProvider(int, int, int, int);",
        "void choose(void) { int BCryptOpenAlgorithmProvider(int, int, int, int); }",
        "void choose(void) { BCryptOpenAlgorithmProvider(&h, selection, NULL, 0); }",
    ] {
        native_report("noheader.c", source, &[], None);
    }
    for choice in ["BCRYPT_SHA256_ALGORITHM", "L\"SHA256\""] {
        let source =
            format!("void choose(void) {{ BCryptOpenAlgorithmProvider(&h, {choice}, NULL, 0); }}");
        native_report("noheader.c", &source, &[("SHA-256", "choose", 1)], None);
    }
}

#[test]
fn native_cng_persisted_key_needs_a_default_provider() {
    let open = "NCryptOpenStorageProvider(&provider, NULL, 0);";
    let source = format!(
        "#include <ncrypt.h>\nvoid make(void) {{ NCRYPT_PROV_HANDLE provider; NCRYPT_KEY_HANDLE key;\n\
         {open}\nNCryptCreatePersistedKey(provider, &key, BCRYPT_MLKEM_ALGORITHM, NULL, 0, 0); }}"
    );
    native_report("persist.c", &source, &[("ML-KEM", "make", 4)], None);
    for change in [
        source.replace(open, ""),
        source.replace("provider, NULL", "provider, runtime"),
        source.replace("provider, &key", "other, &key"),
        source.replace("BCRYPT_MLKEM_ALGORITHM", "runtime"),
        source.replace("0, 0);", "0, flags);"),
    ] {
        native_report("persist.c", &change, &[], Some("CNG"));
    }
}

#[test]
fn native_grouped_callables_shadow_targets_before_a_comma() {
    native_report(
        "callback.c",
        "#include <psa/crypto.h>\ntypedef int (*callback)(void *, int);\n\
         void derive(void) { psa_key_derivation_operation_t op = PSA_KEY_DERIVATION_OPERATION_INIT;\n\
         callback (psa_key_derivation_setup), other; psa_key_derivation_setup = custom;\n\
         psa_key_derivation_setup(&op, PSA_ALG_HKDF(PSA_ALG_SHA_256)); }",
        &[],
        None,
    );
    let report = native_report(
        "lookup.c",
        "#include <openssl/evp.h>\n#define PICK(n) EVP_get_digestbyname(n)\n\
         typedef int (*lookup)(const char *);\n\
         void choose(void) { lookup (EVP_get_digestbyname), other; EVP_get_digestbyname = custom;\n\
         PICK(\"sha384\"); }",
        &[],
        Some("when it runs"),
    );
    assert!(
        report["records"]
            .as_array()
            .unwrap()
            .iter()
            .any(|row| row["name"] == "SHA-384"
                && row["line"] == 5
                && row["evidence"] == "library-name"),
        "{report}"
    );
}

#[test]
fn native_evp_forwards_after_a_read() {
    let source = "#include <openssl/evp.h>\n#define PICK(n) EVP_get_digestbyname(n)\n\
                  int same(void) { return EVP_get_digestbyname == picker; }\n\
                  void choose(void) { PICK(\"sha384\"); }";
    native_report(
        "evp.c",
        &source.replace("EVP_get_digestbyname == picker", "picker == 0"),
        &[("SHA-384", "choose", 4)],
        Some("when it runs"),
    );
    native_report(
        "evp.c",
        source,
        &[("SHA-384", "choose", 4)],
        Some("when it runs"),
    );
    for change in [
        source.replace("void choose", "#undef PICK\nvoid choose"),
        source.replace("{ PICK", "{ lookup other, EVP_get_digestbyname; PICK"),
        source.replace("{ PICK", "{ lookup (EVP_get_digestbyname) = picker; PICK"),
    ] {
        native_report("evp.c", &change, &[], Some("when it runs"));
    }
}

#[test]
fn native_qt_condition_bindings_end_with_the_statement() {
    for owner in [
        "using Custom::QNetworkAccessManager;",
        "struct QNetworkAccessManager : Mock {};",
    ] {
        let source = format!(
            "#include <QNetworkAccessManager>\nvoid run() {{ {owner} QNetworkAccessManager m; m.connectToHostEncrypted(host); }}"
        );
        native_report("scope.cpp", &source, &[], None);
    }
    native_report(
        "scope.cpp",
        "#include <QNetworkAccessManager>\nvoid run(QNetworkAccessManager &m) {\n\
         if (flag) Mock m; else m.connectToHostEncrypted(host); }",
        &[("TLS", "run", 3)],
        None,
    );
    let call = "m.connectToHostEncrypted(host);";
    for statement in [
        "if (Mock m = make()) CALL else CALL",
        "if (Mock m = make()) if (ok) CALL else CALL else CALL",
        "if (Mock m = make()) do CALL while (again()); else CALL",
        "while (Mock m = make()) CALL",
        "for (Mock m; ok; next()) CALL",
        "for (Mock m : range()) CALL",
        "if (Mock m = make()) try { CALL } catch (...) { CALL } else CALL",
        "try {} catch (Mock &m) { CALL }",
        "switch (Mock m = make()) { default: CALL }",
        "{ Mock first, m; CALL }",
        "{ Mock m; { CALL } }",
    ] {
        let source = format!(
            "#include <QNetworkAccessManager>\nvoid run(QNetworkAccessManager &m) {{\n{}\n{call} }}",
            statement.replace("CALL", call)
        );
        native_report("scope.cpp", &source, &[("TLS", "run", 4)], None);
    }
    let range = format!(
        "#include <QNetworkAccessManager>\nvoid run(QNetworkAccessManager &m) {{\n\
         for (Mock m : (m.connectToHostEncrypted(host), range())) {call}\n{call} }}"
    );
    native_report(
        "scope.cpp",
        &range,
        &[("TLS", "run", 3), ("TLS", "run", 4)],
        None,
    );
    let condition = "#include <QNetworkAccessManager>\nvoid run() {\n\
        if (QNetworkAccessManager * const m = make()) m->connectToHostEncrypted(host);\n\
        else m->connectToHostEncrypted(other);\n m->connectToHostEncrypted(outside); }";
    native_report(
        "scope.cpp",
        condition,
        &[("TLS", "run", 3), ("TLS", "run", 4)],
        None,
    );
}

#[test]
fn native_qt_limits_live_clients() {
    for count in [32, 33] {
        let names = (1..=count)
            .map(|i| format!("m{i}"))
            .collect::<Vec<_>>()
            .join(", ");
        let source = format!(
            "#include <QNetworkAccessManager>\nvoid run() {{ QNetworkAccessManager {names};\n\
             m32.connectToHostEncrypted(host);\nm33.connectToHostEncrypted(host); }}"
        );
        native_report(
            "many.cpp",
            &source,
            &[("TLS", "run", 3)],
            (count == 33).then_some("address"),
        );
    }
}

#[test]
fn native_qt_retains_limits_on_scope_and_declaration_work() {
    let header = "#include <QNetworkAccessManager>\nvoid run() { QNetworkAccessManager m;";
    for extra in [0, 1] {
        // run and m occupy the first two declaration slots.
        let names = (0..9998 + extra)
            .map(|n| format!("int v{n};"))
            .collect::<String>();
        for before in [names, "if(ok) ".repeat(64 + extra)] {
            let source = format!("{header}\n{before}m.connectToHostEncrypted(host); }}");
            native_report(
                "bounded.cpp",
                &source,
                &[("TLS", "run", 3)][..1 - extra],
                (extra == 1).then_some("address"),
            );
        }
    }
    native_report(
        "bounded.cpp",
        &format!("{header} m.connectToHostEncrypted(host;"),
        &[],
        Some("address"),
    );
}

#[test]
fn native_botan_construction_uses_the_top_level_owner() {
    let call = "Botan::SHA_256 digest;";
    native_report(
        "digest.cpp",
        &format!("void run() {{ {call} }}"),
        &[("SHA-256", "run", 1)],
        None,
    );
    let source = format!(
        "#include <botan/sha2_32.h>\nnamespace app {{ namespace Botan {{ struct SHA_256 {{}}; }}\n\
         void other() {{ {call} }} }}\nvoid run() {{ {call} }}"
    );
    native_report("digest.cpp", &source, &[("SHA-256", "run", 4)], None);
    native_report(
        "digest.cpp",
        "#ifdef OTHER\nnamespace Botan = mock;\n#endif\nvoid run() { Botan::SHA_256 digest; }",
        &[],
        Some("Botan"),
    );
    native_report(
        "digest.cpp",
        "#include <botan/sha2_32.h>\nnamespace app { namespace Botan { struct SHA_256 {}; } }\n\
         namespace app { void f() { Botan::SHA_256 digest; } }\nvoid run() { Botan::SHA_256 digest; }",
        &[("SHA-256", "run", 4)],
        None,
    );
    native_report(
        "digest.cpp",
        "#include <botan/sha2_32.h>\nBotan::SHA_256 make_hash(int id);",
        &[],
        None,
    );
    for other in [
        "void run() { mock::Botan::SHA_256 digest; }",
        "namespace Botan = mock; void run() { Botan::SHA_256 digest; }",
        "namespace Botan = mock; void run() { ::Botan::SHA_256 digest; }",
        "void run() { struct Botan { struct SHA_256 {}; }; Botan::SHA_256 digest; }",
        "void run() { auto size = sizeof(Botan::SHA_256); }",
        "void run() { Botan::SHA_256 *digest; }",
    ] {
        native_report("digest.cpp", other, &[], None);
    }
}
