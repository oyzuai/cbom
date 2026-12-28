use serde_json::{json, Value};
use std::{fs, path::PathBuf, process::Command};

fn program() -> Command {
    Command::new(env!("CARGO_BIN_EXE_oyzu-cbom"))
}

struct Files(PathBuf);

impl Files {
    fn new(test: &str) -> Self {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join(format!("rules-{test}-{}", std::process::id()));
        fs::create_dir_all(&path).unwrap();
        Self(path)
    }

    fn write(&self, name: &str, contents: impl AsRef<[u8]>) -> PathBuf {
        let path = self.0.join(name);
        fs::write(&path, contents).unwrap();
        path
    }
}

impl Drop for Files {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn algorithm(name: &str, properties: Value) -> Value {
    json!({
        "type": "cryptographic-asset",
        "name": name,
        "cryptoProperties": {"assetType":"algorithm", "algorithmProperties": properties},
        "evidence": {"occurrences": [{"location":"app!/part", "line":2, "additionalContext":"own-call"}]}
    })
}

fn protocol(version: Option<&str>, check: Option<&str>) -> Value {
    let mut properties = Vec::new();
    if let Some(version) = version {
        properties.push(json!({"name":"oyzu-cbom:version-allowed", "value":version}));
    }
    if let Some(check) = check {
        properties.push(json!({"name":"oyzu-cbom:certificate-check", "value":check}));
    }
    json!({
        "type": "cryptographic-asset", "name": "TLS", "properties":properties,
        "cryptoProperties": {"assetType":"protocol", "protocolProperties":{"type":"tls"}},
        "evidence": {"occurrences":[{"location":"app!/part", "line":2, "additionalContext":"config"}]}
    })
}

fn bill(asset: Value) -> Value {
    json!({"bomFormat":"CycloneDX","specVersion":"1.7","version":1,
        "components":[asset],"compositions":[{"aggregate":"complete"}]})
}

#[test]
fn every_builtin_row_has_three_answers() {
    let files = Files::new("builtin");
    let mut cases = Vec::new();
    for (id, name) in [("md5-signature", "MD5"), ("sha1-signature", "SHA-1")] {
        cases.push((
            id,
            [
                algorithm(name, json!({"cryptoFunctions":["sign"]})),
                algorithm("SHA-256", json!({"cryptoFunctions":["sign"]})),
                algorithm(name, json!({"cryptoFunctions":["digest"]})),
            ],
        ));
    }
    for (id, name, family) in [
        ("rc4", "RC4-40", "RC4"),
        ("des", "DES", "DES"),
        ("3des", "3DES-CBC", "3DES"),
    ] {
        let broken = algorithm(name, json!({"algorithmFamily":family}));
        let mut unknown = broken.clone();
        unknown["evidence"]["occurrences"][0]["additionalContext"] = json!("library-name");
        cases.push((
            id,
            [
                broken,
                algorithm("AES", json!({"algorithmFamily":"AES"})),
                unknown,
            ],
        ));
    }
    for (id, name, family) in [("short-rsa", "RSA", "RSA"), ("short-dh", "DH", "FFDH")] {
        cases.push((
            id,
            [
                algorithm(
                    &format!("{name}-1024"),
                    json!({"algorithmFamily":family,"parameterSetIdentifier":"1024"}),
                ),
                algorithm(
                    &format!("{name}-2048"),
                    json!({"algorithmFamily":family,"parameterSetIdentifier":"2048"}),
                ),
                algorithm(name, json!({"algorithmFamily":family})),
            ],
        ));
    }
    for (id, version) in [
        ("ssl2", "SSL 2.0"),
        ("ssl3", "SSL 3.0"),
        ("tls10", "TLS 1.0"),
        ("tls11", "TLS 1.1"),
    ] {
        cases.push((
            id,
            [
                protocol(Some(version), Some("on")),
                protocol(Some("TLS 1.3"), Some("on")),
                protocol(None, Some("on")),
            ],
        ));
    }
    cases.push((
        "certificate-check",
        [
            protocol(Some("TLS 1.3"), Some("off")),
            protocol(Some("TLS 1.3"), Some("on")),
            protocol(Some("TLS 1.3"), None),
        ],
    ));
    for (id, examples) in cases {
        for ((key, code), asset) in [("broken", 3), ("kept", 0), ("unknown", 0)]
            .into_iter()
            .zip(examples)
        {
            let input = files.write("bill.json", bill(asset).to_string());
            let ran = program()
                .args(["check", "--rules", "broken-today", "--format", "json"])
                .arg(input)
                .output()
                .unwrap();
            assert_eq!(ran.status.code(), Some(code), "{id} {key}: {:?}", ran);
            let report: Value = serde_json::from_slice(&ran.stdout).unwrap();
            let row = report["rules"]
                .as_array()
                .unwrap()
                .iter()
                .find(|rule| rule["id"] == id)
                .unwrap();
            assert_eq!(row[key], 1, "{id} {key}: {row}");
        }
    }
}

#[test]
fn check_reports_partial_coverage_and_errors() {
    let files = Files::new("check");
    let mut input = bill(algorithm("MD5", json!({})));
    input["compositions"][0]["aggregate"] = json!("incomplete");
    input["rules"] = json!({"unsure":"allow"});
    let input = files.write("bill.json", input.to_string());
    let rules = files.write(
        "rules.jsonl",
        r#"{"id":"hash","because":"No MD5 signatures","algorithm":"MD5","use":"signature"}"#,
    );
    let check = |rules: &std::path::Path, extra: &[&str]| {
        program()
            .arg("check")
            .arg(&input)
            .arg("--rules")
            .arg(rules)
            .args(extra)
            .output()
            .unwrap()
    };
    for (strict, code) in [(&[][..], 0), (&["--strict"][..], 4)] {
        let ran = check(&rules, strict);
        assert_eq!(ran.status.code(), Some(code), "{ran:?}");
        let text = String::from_utf8(ran.stdout).unwrap();
        assert!(
            text.contains("couldn't tell") && text.contains("1 part was not read"),
            "{text}"
        );
    }
    for row in [
        "",
        r#"{"id":"a","because":"reason","algrithm":"MD5"}"#,
        r#"{"id":"a","because":"reason","evidence":"maybe"}"#,
        r#"{"id":"a","because":"reason","family":"ZZZ"}"#,
        r#"{"id":"a","because":"reason","algorithm":"AES","family":"DES"}"#,
        r#"{"id":"a","because":"reason","algorithm":"MD5","mode":"gcm"}"#,
        r#"{"id":"a","because":"reason","algorithm":"MD5","mode":null}"#,
        r#"{"id":"a","because":"reason","algorithm":"MD5"}
{"id":"a","because":"reason","algorithm":"MD5"}"#,
    ] {
        let rules = files.write("invalid.jsonl", row);
        let ran = check(&rules, &[]);
        assert_eq!(ran.status.code(), Some(1), "{ran:?}");
        let line = if row.contains('\n') { ":2:" } else { ":1:" };
        assert!(
            String::from_utf8_lossy(&ran.stderr).contains(line),
            "{ran:?}"
        );
    }
    let ran = check(&files.0.join("missing.jsonl"), &[]);
    assert_eq!(ran.status.code(), Some(1));
    let stricter = files.write(
        "strict.jsonl",
        r#"{"unsure":"fail"}
{"id":"strict-hash","because":"No MD5 signatures","algorithm":"MD5","use":"signature"}"#,
    );
    assert_eq!(check(&stricter, &[]).status.code(), Some(4));
    let broken = files.write(
        "broken.jsonl",
        r#"{"unsure":"fail"}
{"id":"no-md5","because":"No MD5","algorithm":"MD5","path":"app"}"#,
    );
    assert_eq!(check(&broken, &[]).status.code(), Some(3));
    let ran = program()
        .args(["check", "--rules", "broken-today"])
        .arg(files.0.join("missing.json"))
        .output()
        .unwrap();
    assert_eq!(ran.status.code(), Some(1));
}

#[test]
fn rules_leave_scan_bytes_and_default_exit_alone() {
    use oyzu_cbom::{
        crypto::Cryptography,
        cyclonedx::{self, Artifact},
        walk,
    };

    let files = Files::new("scan");
    let artifact = files.write(
        "weak.py",
        "import hashlib\nfrom Crypto.Cipher import ARC4\nhashlib.md5(b'x')\nARC4.new(b'key')\n",
    );
    let _local = files.write(
        "rules.jsonl",
        r#"{"id":"stop","because":"deny MD5","algorithm":"MD5"}"#,
    );
    let scan = |args: &[&str]| {
        program()
            .current_dir(&files.0)
            .env("RULES", "broken-today")
            .arg("scan")
            .args(args)
            .arg("weak.py")
            .output()
            .unwrap()
    };
    let plain = scan(&[]);
    assert!(plain.status.success(), "{plain:?}");
    let answer = walk::artifact(
        &artifact,
        "weak.py",
        &mut [&mut Cryptography::new([])],
        walk::Limits::default(),
    );
    let bill = cyclonedx::bill(&[Artifact {
        name: "weak.py",
        sha256: answer["artifact_sha256"].as_str(),
        answer: &answer,
        is_source: false,
    }]);
    for expected in ["MD5", "RC4"] {
        assert!(bill["components"]
            .as_array()
            .unwrap()
            .iter()
            .any(|asset| asset["name"] == expected));
    }
    let mut expected = serde_json::to_vec_pretty(&bill).unwrap();
    expected.push(b'\n');
    assert_eq!(plain.stdout, expected);
    let ruled = scan(&["--rules", "broken-today"]);
    assert_eq!(ruled.status.code(), Some(3), "{ruled:?}");
    assert_eq!(plain.stdout, ruled.stdout);
    let saved = files.write("scan.cdx.json", &ruled.stdout);
    let checked = program()
        .args(["check", "--rules", "broken-today", "--strict"])
        .arg(saved)
        .output()
        .unwrap();
    assert_eq!(checked.status.code(), Some(3), "{checked:?}");
    let sarif = scan(&["--rules", "broken-today", "--format", "sarif"]);
    assert_eq!(sarif.status.code(), Some(3), "{sarif:?}");
    let report: Value = serde_json::from_slice(&sarif.stdout).unwrap();
    let results = report["runs"][0]["results"].as_array().unwrap();
    assert!(results
        .iter()
        .any(|result| result["level"] == "error" && result["ruleId"] == "algorithm/RC4"));
    assert!(results
        .iter()
        .any(|result| result["level"] == "note" && result["ruleId"] == "algorithm/MD5"));
}
