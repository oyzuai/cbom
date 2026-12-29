//! Source call inventory agrees with the planted JVM archives.
use oyzu_cbom::{
    crypto::Cryptography,
    walk::{self, Limits},
};
use serde_json::Value;

fn source(path: &str, code: &str) -> Value {
    let mut reader = Cryptography::of_source([]).naming_all();
    walk::bytes(code.as_bytes(), path, &mut [&mut reader], Limits::default())
}

fn names(report: &Value) -> Vec<&str> {
    report["findings"]["cryptography"]
        .as_array()
        .unwrap()
        .iter()
        .map(|one| one["name"].as_str().unwrap())
        .collect()
}

#[test]
fn groovy_matches_the_compiled_calls() {
    for fixture in [
        "get", "new", "ext", "gstr", "prop", "digest", "url", "url2", "exec", "clean", "nested",
    ] {
        let file = format!("{fixture}.groovy");
        let code = std::fs::read_to_string(format!("tests/corpus/src/jvm/groovy/{file}")).unwrap();
        let mut written = source(&file, &code);
        let archive = format!("groovy40-{fixture}.jar");
        let mut reader = Cryptography::new([]).naming_all();
        let mut built = walk::bytes(
            &std::fs::read(format!("tests/corpus/built/{archive}")).unwrap(),
            &archive,
            &mut [&mut reader],
            Limits::default(),
        );
        assert_eq!(names(&written), names(&built), "{fixture}: {written}");
        oyzu_cbom::join::join(&mut written, &mut [(archive, &mut built)]);
        for item in written["findings"]["cryptography"].as_array().unwrap() {
            assert_eq!(
                item["occurrences"][0]["ships"], "yes",
                "{fixture}: {written}"
            );
        }
    }
}

#[test]
fn groovy_build_files_follow_explicit_imports() {
    for file in ["build.gradle", "Jenkinsfile", "task.groovy"] {
        let report=source(file,"import java.security.MessageDigest as Digest\n// Digest.getInstance('MD5')\ntasks { Digest.getInstance('SHA-256') }");
        assert_eq!(names(&report), ["SHA-256"], "{report}");
        assert_eq!(
            report["findings"]["cryptography"][0]["occurrences"][0]["line"],
            3
        );
        let dynamic = source(
            file,
            r#"import javax.crypto.Cipher
Cipher.getInstance("AES-${privateMarker}")"#,
        );
        assert!(names(&dynamic).is_empty() && !dynamic.to_string().contains("privateMarker"));
        assert_eq!(dynamic["detectors"][0]["state"], "partial", "{dynamic}");
    }
}

#[test]
fn groovy_class_and_algorithm_bindings() {
    let report = source(
        "GroovyCall.groovy",
        include_str!("corpus/src/jvm/GroovyCall.groovy"),
    );
    assert_eq!(names(&report), ["MD5"], "{report}");
    let changed = source(
        "task.groovy",
        "def a = 'MD5'; a = parameter; java.security.MessageDigest.getInstance(a)",
    );
    assert!(names(&changed).is_empty(), "{changed}");
}

#[test]
fn groovy_receiver_types_end_with_the_method() {
    let report = source(
        "task.groovy",
        r#"class T {
      def typed(String x, javax.net.ssl.SSLSocket s) {}
      def unknown() { x.md5(); s.enabledProtocols = ["TLSv1"] }
    }"#,
    );
    assert!(names(&report).is_empty(), "{report}");
    assert_eq!(report["detectors"][0]["state"], "partial", "{report}");
}
