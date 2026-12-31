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
        let archive = format!("groovy40-{fixture}.jar");
        compare_jar(
            &file,
            &code,
            &archive,
            &std::fs::read(format!("tests/corpus/built/{archive}")).unwrap(),
        );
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

fn compare_jar(file: &str, code: &str, archive: &str, bytes: &[u8]) {
    let mut written = source(file, code);

    let mut reader = Cryptography::new([]).naming_all();
    let mut built = walk::bytes(bytes, archive, &mut [&mut reader], Limits::default());
    assert_eq!(names(&written), names(&built), "{file}: {written}");
    oyzu_cbom::join::join(&mut written, &mut [(archive.to_owned(), &mut built)]);
    for item in written["findings"]["cryptography"].as_array().unwrap() {
        assert_eq!(item["occurrences"][0]["ships"], "yes", "{file}: {written}");
    }
}

#[test]
fn scala_sources_match_their_jars() {
    for fixture in ["sget", "slazy", "sclean"] {
        let file = format!("{fixture}.scala");
        let code = std::fs::read_to_string(format!("tests/corpus/src/jvm/scala/{file}")).unwrap();
        let archive = format!("scala213-{fixture}.jar");
        compare_jar(
            &file,
            &code,
            &archive,
            &std::fs::read(format!("tests/corpus/built/{archive}")).unwrap(),
        );
    }
    compare_jar(
        "ScalaThree.scala",
        include_str!("corpus/src/jvm/ScalaThree.scala"),
        "scala3-planted.jar",
        include_bytes!("made/jvm/scala3-planted.jar"),
    );
}

#[test]
fn scala_imports_literals_and_unknowns() {
    for (file, code) in [
        (
            "build.sbt",
            "ThisBuild / name := \"demo\"\nimport java.security.MessageDigest\nMessageDigest.getInstance(\"SHA-256\")",
        ),
        (
            "A.scala",
            "import java.security.{MessageDigest => D}\nD.getInstance(\"SHA-256\")",
        ),
        (
            "B.scala",
            "import java.security.MessageDigest as D\nD.getInstance(\"SHA-256\")",
        ),
    ] {
        let report = source(file, code);
        assert_eq!(names(&report), ["SHA-256"], "{report}");
    }
    for code in [
        r#"import java.security.{MessageDigest => _, _}; MessageDigest.getInstance("MD5")"#,
        r#"import java.security.{MessageDigest as D, *}; MessageDigest.getInstance("MD5")"#,
        "def first =\n  val a = \"MD5\"\ndef second = java.security.MessageDigest.getInstance(a)",
        "implicit def digest(x: String) = other(x)",
        "def make = macro other.impl",
    ] {
        let report = source("A.scala", code);
        assert!(names(&report).is_empty(), "{report}");
        assert_eq!(report["detectors"][0]["state"], "partial", "{report}");
    }
    for fixture in ["sinterp", "smap", "sstruct"] {
        let code =
            std::fs::read_to_string(format!("tests/corpus/src/jvm/scala/{fixture}.scala")).unwrap();
        let report = source("A.scala", &code);
        assert!(names(&report).is_empty(), "{report}");
        assert_eq!(report["detectors"][0]["state"], "partial", "{report}");
    }
}

#[test]
fn scala_qualified_tls_setters_remain_unresolved() {
    for method in ["setEnabledProtocols", "setEnabledCipherSuites"] {
        let code = format!("def f(s: Session) = s.engine.{method}(privateMarker)");
        let report = source("Session.scala", &code);
        assert!(names(&report).is_empty(), "{report}");
        assert_eq!(report["detectors"][0]["state"], "partial", "{report}");
        assert!(!report.to_string().contains("privateMarker"));
    }
}

#[test]
fn clojure_sources_match_their_jars() {
    for fixture in ["cget", "cclean"] {
        let file = format!("{fixture}.clj");
        let code = std::fs::read_to_string(format!("tests/corpus/src/jvm/clojure/{file}")).unwrap();
        let archive = format!("clojure112-{fixture}.jar");
        compare_jar(
            &file,
            &code,
            &archive,
            &std::fs::read(format!("tests/corpus/built/{archive}")).unwrap(),
        );
    }
    let code = include_str!("corpus/src/jvm/samples/clojure_call.clj");
    compare_jar(
        "clojure_call.clj",
        code,
        "clojure12-source.jar",
        include_bytes!("corpus/built/clojure12-source.jar"),
    );
    assert_eq!(names(&source("clojure_call.clj", code)), ["SHA-512"]);
}

#[test]
fn clojure_runs_are_distinct_from_version_data() {
    for (file, code) in [
        (
            "deps.edn",
            r#"{:aliases {:do {:main-opts ["-e" "(java.security.MessageDigest/getInstance \"SHA-256\")"]}}}"#,
        ),
        (
            "project.clj",
            r#"(defproject demo "SHA1") (java.security.MessageDigest/getInstance "SHA-256")"#,
        ),
        (
            "demo.cljc",
            r#"(ns demo (:import java.security.MessageDigest)) (MessageDigest/getInstance "SHA-256")"#,
        ),
    ] {
        let answer = source(file, code);
        assert_eq!(names(&answer), ["SHA-256"], "{answer}")
    }
    for (file, code) in [
        (
            "deps.edn",
            r#"{:aliases {:run {:main-opts ["-i" "init.clj" "run.clj" "-e" "(java.security.MessageDigest/getInstance \"MD5\")"]}}}"#,
        ),
        (
            "deps.edn",
            r#"{:deps {org.example/SHA1 {:mvn/version "2"}} :notes "(java.security.MessageDigest/getInstance \"MD5\")"}"#,
        ),
        (
            "project.clj",
            r#"(defproject example "SHA1" :dependencies [[example/MD5 "2"]])"#,
        ),
        (
            "demo.clj",
            r#"; (java.security.MessageDigest/getInstance "SHA1")
        (comment (java.security.MessageDigest/getInstance "SHA1"))
        #_(java.security.MessageDigest/getInstance "MD5")
        '(javax.crypto.Cipher/getInstance "DES")"#,
        ),
    ] {
        let answer = source(file, code);
        assert!(names(&answer).is_empty(), "{answer}")
    }
    let report = source(
        "demo.clj",
        r#"(ns a (:import java.security.MessageDigest)) (ns b) (MessageDigest/getInstance "MD5")"#,
    );
    assert!(names(&report).is_empty(), "{report}");
    assert_eq!(report["detectors"][0]["state"], "partial", "{report}");
    for fixture in ["cbean", "cfld", "cgetd", "cnewd", "csetp"] {
        let code =
            std::fs::read_to_string(format!("tests/corpus/src/jvm/clojure/{fixture}.clj")).unwrap();
        let report = source("A.clj", &code);
        assert!(names(&report).is_empty(), "{report}");
        assert_eq!(report["detectors"][0]["state"], "partial", "{report}");
    }
}

#[test]
fn clojure_direct_dot_forms_are_distinct_from_indirect_calls() {
    for code in [
        r#"(. java.security.MessageDigest getInstance "SHA-256")"#,
        r#"(. java.security.MessageDigest (getInstance "SHA-256"))"#,
        r#"(ns a (:import java.security.MessageDigest)) (. MessageDigest (getInstance "SHA-256"))"#,
    ] {
        let report = source("form.clj", code);
        assert_eq!(names(&report), ["SHA-256"], "{report}");
        assert_eq!(report["detectors"][0]["state"], "covered", "{report}");
    }
    for code in [
        r#"(.setEnabledCipherSuites receiver suites)"#,
        r#"(. receiver (setEnabledCipherSuites suites))"#,
        r#"(clojure.core/defmacro choose [] (java.security.MessageDigest/getInstance "MD5"))"#,
        r#"(. java.security.MessageDigest (getInstance privateMarker))"#,
    ] {
        let report = source("form.clj", code);
        assert_eq!(report["detectors"][0]["state"], "partial", "{report}");
        assert!(names(&report).is_empty(), "{report}");
        assert!(!report.to_string().contains("privateMarker"));
    }
}
