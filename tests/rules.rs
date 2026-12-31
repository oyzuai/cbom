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

fn with_use(mut asset: Value, use_as: &str) -> Value {
    let facts = json!({"occurrence":0,"uses":[use_as]});
    asset["properties"] = json!([{"name":"oyzu-cbom:occurrence-use","value":facts.to_string()}]);
    asset
}

fn protocol(version: Option<&str>, check: Option<&str>) -> Value {
    let mut properties = Vec::new();
    if let Some(version) = version {
        let facts = json!({"occurrence":0,"versions":{"list":[version]}});
        properties.push(json!({"name":"oyzu-cbom:occurrence-versions", "value":facts.to_string()}));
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

fn complete_bill(mut asset: Value) -> Value {
    asset["bom-ref"] = json!("sample-algorithm");
    let mut document = bill(asset);
    document["metadata"]["tools"]["components"] = json!([{"name":"oyzu-cbom"}]);
    document["metadata"]["component"] = json!({
        "type":"file", "name":"sample", "bom-ref":"sample",
        "properties":[{"name":"oyzu-cbom:coverage","value":"covered"}]
    });
    document["compositions"][0]["assemblies"] = json!(["sample"]);
    document
}

fn dated_check(path: &std::path::Path, set: &std::ffi::OsStr, date: Option<&str>) -> Value {
    let mut command = program();
    command.arg("check").arg(path).arg("--rules").arg(set);
    command.args(["--format", "json"]);
    if let Some(date) = date {
        command.args(["--as-of", date]);
    }
    let ran = command.output().unwrap();
    let report: Value = serde_json::from_slice(&ran.stdout).unwrap_or_else(|_| panic!("{ran:?}"));
    assert_eq!(
        ran.status.code(),
        report["status"].as_i64().map(|n| n as i32)
    );
    report
}

const NIST_ROWS: [(&str, &str, &str, u64); 6] = [
    ("rsa-transition", "RSA-2048", "", 112),
    ("ec-transition", "EC-P-256", "", 128),
    ("ecdsa-transition", "ECDSA-P-256", "ECDSA", 128),
    ("eddsa-transition", "Ed25519", "EdDSA", 128),
    ("ffdh-transition", "DH-ffdhe2048", "FFDH", 112),
    ("ecdh-transition", "X25519", "ECDH", 128),
];

#[test]
fn nist_public_key_rows_follow_the_published_dates() {
    let files = Files::new("nist-transition");
    let set = "nist-ir-8547".as_ref();
    for (id, name, family, level) in NIST_ROWS {
        let mut properties = json!({"classicalSecurityLevel":level});
        if !family.is_empty() {
            properties["algorithmFamily"] = json!(family);
        }
        let mut missing = properties.clone();
        missing
            .as_object_mut()
            .unwrap()
            .remove("classicalSecurityLevel");
        let mut library = algorithm(name, properties.clone());
        library["evidence"]["occurrences"][0]["additionalContext"] = json!("library-name");
        let forbidden = files.write(
            "observed.json",
            complete_bill(algorithm(name, properties)).to_string(),
        );
        let no_parameters = if id == "ffdh-transition" { "DH" } else { name };
        let unknown = files.write(
            "unknown.json",
            bill(algorithm(no_parameters, missing)).to_string(),
        );
        let library = files.write("library.json", bill(library).to_string());
        let kept = files.write(
            "different.json",
            bill(algorithm(
                "ML-KEM-768",
                json!({"algorithmFamily":"ML-KEM","classicalSecurityLevel":192}),
            ))
            .to_string(),
        );
        for (day, deprecated, active) in [
            ("2030-12-31", false, false),
            ("2031-01-01", true, false),
            ("2031-01-02", true, false),
            ("2035-12-31", true, false),
            ("2036-01-01", true, true),
            ("2036-01-02", true, true),
        ] {
            let got = dated_check(&forbidden, set, Some(day));
            let row = rule(&got, id);
            assert_eq!(row["deprecated_from"], "2031-01-01");
            assert_eq!(row["disallowed_from"], "2036-01-01");
            assert_eq!(row["deprecated"], deprecated);
            assert_eq!(row["active"], active);
            assert_eq!(row["broken"], u8::from(active));
            assert_eq!(row["kept"], 0);
            assert_eq!(row["scheduled"], u8::from(!active));
            assert_eq!(
                row["scheduled_at"].as_array().unwrap().len(),
                usize::from(!active)
            );
            assert_eq!(got["status"], if active { 3 } else { 0 });
        }
        let after = Some("2036-01-01");
        assert_eq!(rule(&dated_check(&unknown, set, after), id)["unknown"], 1);
        assert_eq!(rule(&dated_check(&library, set, after), id)["unknown"], 1);
        assert_eq!(rule(&dated_check(&kept, set, after), id)["kept"], 1);
        let baseline = dated_check(&forbidden, set, None);
        let explicit = dated_check(&forbidden, set, Some("2026-12-28"));
        assert_eq!(baseline["as_of"], "2026-12-28");
        assert_eq!(baseline["as_of_source"], "baseline");
        assert_eq!(explicit["as_of_source"], "option");
        assert_eq!(baseline["rules"], explicit["rules"]);
        let strict = program()
            .arg("check")
            .arg(&forbidden)
            .args(["--rules", "nist-ir-8547", "--strict"])
            .output()
            .unwrap();
        assert!(strict.status.success(), "{strict:?}");
    }
}

fn nist_source(files: &Files, filenames: &[&std::path::Path], date: &str) -> Value {
    let command = || {
        let mut cmd = program();
        cmd.arg("scan");
        for path in filenames {
            if path.extension().is_some_and(|ext| ext == "go") {
                cmd.arg("--source");
            }
            cmd.arg(path);
        }
        cmd
    };
    let scan = command().output().unwrap();
    assert!(scan.status.success(), "{scan:?}");
    let saved = files.write("source.cdx.json", &scan.stdout);
    let report = dated_check(&saved, "nist-ir-8547".as_ref(), Some(date));
    let live = command()
        .args([
            "--rules",
            "nist-ir-8547",
            "--as-of",
            date,
            "--format",
            "json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&live.stdout).unwrap(),
        report,
        "{live:?}"
    );
    assert_eq!(
        live.status.code(),
        report["status"].as_i64().map(|n| n as i32)
    );
    report
}

#[test]
fn nist_ssh_hybrid_and_standalone_at_the_same_place() {
    let files = Files::new("nist-ssh");
    let path = files.write(
        "sshd_config",
        "KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com\n",
    );
    let report = nist_source(&files, &[&path], "2036-01-01");
    assert_eq!(report["status"], 0, "{report}");
    assert_eq!(rule(&report, "ecdh-transition")["broken"], 0, "{report}");
    fs::write(
        &path,
        "KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n",
    )
    .unwrap();
    let report = nist_source(&files, &[&path], "2036-01-01");
    assert_eq!(report["status"], 3, "{report}");
    assert_eq!(rule(&report, "ecdh-transition")["broken"], 1, "{report}");
}

#[test]
fn nist_ssh_knows_a_complete_exchange_list_at_its_scope() {
    let files = Files::new("ssh-exchange-scope");
    for (name, contents) in [
        (
            "sshd_config",
            "Ciphers aes256-ctr\nKexAlgorithms mlkem768x25519-sha256\nMACs hmac-sha2-256\n",
        ),
        (
            "connect.sh",
            "#!/bin/sh\nssh -o KexAlgorithms=mlkem768x25519-sha256 -c aes256-ctr h\n",
        ),
    ] {
        let path = files.write(name, contents);
        let report = nist_source(&files, &[&path], "2036-01-01");
        for id in ["ecdh-transition", "ffdh-transition"] {
            assert_eq!(rule(&report, id)["unknown"], 0, "{report}");
        }
        let strict = program()
            .arg("scan")
            .arg(&path)
            .args([
                "--rules",
                "nist-ir-8547",
                "--as-of",
                "2036-01-01",
                "--strict",
            ])
            .output()
            .unwrap();
        assert!(strict.status.success(), "{strict:?}");
    }
}

#[test]
fn nist_ssh_classifies_cipher_only_and_named_exchanges() {
    let files = Files::new("ssh-named-exchange");
    for (name, text, broken, unknown) in [
        ("sshd_config", "Ciphers aes256-gcm@openssh.com\n", 0, 1),
        ("sshd_config", "KexAlgorithms curve25519-sha256\n", 1, 0),
        (
            "connect.sh",
            "#!/bin/sh\nssh -oKexAlgorithms=curve25519-sha256 h\n",
            1,
            0,
        ),
    ] {
        let path = files.write(name, text);
        let report = nist_source(&files, &[&path], "2036-01-01");
        let ecdh = rule(&report, "ecdh-transition");
        assert_eq!(
            (ecdh["broken"].as_u64(), ecdh["unknown"].as_u64()),
            (Some(broken), Some(unknown)),
            "{report}"
        );
        assert_eq!(
            rule(&report, "ffdh-transition")["unknown"],
            unknown,
            "{report}"
        );
        for id in ["ecdsa-transition", "tdea-encryption"] {
            let row = rule(&report, id);
            assert_eq!(row["broken"], 0, "{report}");
            assert_eq!(row["unknown"], 0, "{report}");
        }
    }
}

#[test]
fn nist_ssh_leaves_unresolved_exchange_lists_open() {
    let files = Files::new("ssh-exchange-open");
    let path = files.write("ssh_config", "");
    for exchange in [
        "Host internal\n    KexAlgorithms mlkem768x25519-sha256",
        "Match host internal\n    KexAlgorithms mlkem768x25519-sha256",
        "KexAlgorithms +mlkem768x25519-sha256",
        "KexAlgorithms ^mlkem768x25519-sha256",
        "KexAlgorithms -curve25519-sha256",
        "KexAlgorithms mlkem*",
        "KexAlgorithms mlkem768x25519-sha256,unknown-group",
    ] {
        fs::write(&path, format!("Ciphers aes256-ctr\n{exchange}\n")).unwrap();
        let report = nist_source(&files, &[&path], "2036-01-01");
        for id in ["ecdh-transition", "ffdh-transition"] {
            assert_eq!(rule(&report, id)["broken"], 0, "{report}");
            assert!(
                rule(&report, id)["unknown_at"]
                    .to_string()
                    .contains("ssh_config:1"),
                "{report}"
            );
        }
    }
}

#[test]
fn nist_digest_direction_at_separate_go_and_openssl_calls() {
    let files = Files::new("nist-direction");
    let go = files.write(
        "sign.go",
        r#"package app
import ("crypto"; "crypto/rand"; "crypto/rsa")
func sign(k *rsa.PrivateKey, d []byte) ([]byte, error) {
    return rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA1, d)
}
func verify(k *rsa.PublicKey, d, s []byte) error {
    return rsa.VerifyPKCS1v15(k, crypto.SHA1, d, s)
}
"#,
    );
    let c = files.write(
        "sign.c",
        r#"#include <openssl/evp.h>
void test(EVP_MD_CTX *c) {
    EVP_DigestSignInit(c, NULL, EVP_sha1(), NULL, EVP_RSA_gen(2048));
    EVP_DigestVerifyInit(c, NULL, EVP_sha1(), NULL, EVP_RSA_gen(2048));
}
"#,
    );
    let report = nist_source(&files, &[&go, &c], "2026-12-28");
    let sha1 = rule(&report, "sha1-generation");
    assert_eq!(sha1["broken"], 2, "{sha1}");
    let paths = sha1["broken_at"].to_string();
    assert!(
        paths.contains("sign.go:4") && paths.contains("sign.c:3"),
        "{sha1}"
    );
    assert!(
        !paths.contains("sign.go:7") && !paths.contains("sign.c:4"),
        "{sha1}"
    );
}

#[test]
fn nist_numbered_dh_and_generic_ec_keys() {
    let files = Files::new("nist-key-settings");
    let dh = files.write(
        "sshd_config",
        "KexAlgorithms diffie-hellman-group14-sha256,diffie-hellman-group1-sha1\n",
    );
    let ec = files.write(
        "keys.py",
        r#"from cryptography.hazmat.primitives.asymmetric import ec
ec.generate_private_key(ec.SECP256R1())
"#,
    );
    let report = nist_source(&files, &[&dh], "2036-01-01");
    let ffdh = rule(&report, "ffdh-transition");
    assert_eq!(ffdh["broken"], 1, "{report}");
    assert_eq!(ffdh["unknown"], 1, "{report}");
    let report = nist_source(&files, &[&ec], "2036-01-01");
    assert_eq!(rule(&report, "ec-transition")["broken"], 1, "{report}");
    for id in ["ecdh-transition", "ecdsa-transition"] {
        assert_eq!(rule(&report, id)["broken"], 0, "{report}");
    }
    for (name, id) in [
        ("RSA-1024", "rsa-transition"),
        ("DH-1024", "ffdh-transition"),
        ("EC-P-192", "ec-transition"),
    ] {
        let saved = files.write(
            "weak.json",
            bill(algorithm(name, json!({"classicalSecurityLevel":80}))).to_string(),
        );
        assert_eq!(
            rule(
                &dated_check(&saved, "nist-ir-8547".as_ref(), Some("2036-01-01")),
                id
            )["unknown"],
            1,
            "{name}"
        );
    }
}

#[test]
fn nist_partial_assets_stay_open_and_known_other_families_are_kept() {
    let files = Files::new("nist-incomplete");
    let date = Some("2036-01-01");
    let set = "nist-ir-8547".as_ref();
    for properties in [
        json!({}),
        json!({"algorithmFamily":"ECDSA"}),
        json!({"classicalSecurityLevel":128}),
        json!({"cryptoFunctions":["sign"]}),
        json!({"parameterSetIdentifier":"P-256"}),
        json!({"primitive":"signature"}),
    ] {
        let mut asset = algorithm("Unmapped", properties);
        asset.as_object_mut().unwrap().remove("name");
        let saved = files.write("partial.json", bill(asset).to_string());
        let report = dated_check(&saved, set, date);
        for row in report["rules"].as_array().unwrap() {
            assert_eq!(row["unknown"], 1, "{row}");
        }
    }
    let saved = files.write(
        "rsa.json",
        bill(algorithm("RSA-2048", json!({"classicalSecurityLevel":112}))).to_string(),
    );
    let report = dated_check(&saved, set, date);
    for id in ["ecdsa-transition", "ecdh-transition", "ffdh-transition"] {
        assert_eq!(rule(&report, id)["kept"], 1, "{report}");
    }
}

#[test]
fn nist_date_and_scheduled_examples_are_in_all_reports() {
    let files = Files::new("nist-report");
    let der =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/made/rules/DigiCertGlobalRootCA.der");
    let ran = program()
        .arg("scan")
        .arg(&der)
        .args(["--rules", "nist-ir-8547", "--format", "sarif"])
        .output()
        .unwrap();
    assert!(ran.status.success(), "{ran:?}");
    let text = String::from_utf8(ran.stderr).unwrap();
    assert!(text.starts_with("Checked as of 2026-12-28"), "{text}");
    assert!(text.contains("scheduled at:"), "{text}");
    let sarif: Value = serde_json::from_slice(&ran.stdout).unwrap();
    let report = &sarif["properties"]["oyzu-cbom:rules"];
    assert_eq!(report["as_of"], "2026-12-28");
    assert_eq!(report["as_of_source"], "baseline");
    assert_eq!(rule(report, "rsa-transition")["scheduled"], 1);
    let saved = files.write(
        "empty.json",
        json!({"bomFormat":"CycloneDX","specVersion":"1.7","components":[]}).to_string(),
    );
    let today = dated_check(&saved, "nist-ir-8547".as_ref(), Some("today"));
    assert_eq!(today["as_of_source"], "today");
    let day: oyzu_cbom::rules::Date = today["as_of"].as_str().unwrap().parse().unwrap();
    let dated = dated_check(&saved, "nist-ir-8547".as_ref(), Some(&day.to_string()));
    assert_eq!(dated["rules"], today["rules"]);
}

#[test]
fn nist_all_classical_tls_groups_and_a_mixed_list() {
    let files = Files::new("nist-tls-groups");
    let path = files.write("nginx.conf", "ssl_ecdh_curve X25519:prime256v1;\n");
    let report = nist_source(&files, &[&path], "2036-01-01");
    assert_eq!(
        rule(&report, "tls-key-exchange-transition")["broken"],
        1,
        "{report}"
    );
    fs::write(&path, "ssl_ecdh_curve X25519:X25519MLKEM768;\n").unwrap();
    let report = nist_source(&files, &[&path], "2036-01-01");
    assert_eq!(
        rule(&report, "tls-key-exchange-transition")["unknown"],
        1,
        "{report}"
    );
}

#[test]
fn nist_tls_uses_a_complete_nginx_list_beside_a_program() {
    let files = Files::new("nginx-and-program");
    let nginx = files.write("nginx.conf", "ssl_ecdh_curve X25519:prime256v1;\n");
    let program = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/built/clean.jar");
    let report = nist_source(&files, &[&nginx, &program], "2036-01-01");
    let saved: Value =
        serde_json::from_slice(&fs::read(files.0.join("source.cdx.json")).unwrap()).unwrap();
    let tls = saved["components"]
        .as_array()
        .unwrap()
        .iter()
        .find(|asset| asset["name"] == "TLS")
        .unwrap();
    assert!(
        tls["properties"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|property| property["name"] == "oyzu-cbom:occurrence-use")
            .filter_map(|property| serde_json::from_str::<Value>(property["value"].as_str()?).ok())
            .any(|facts| {
                let place = facts["occurrence"].as_u64().unwrap() as usize;
                tls["evidence"]["occurrences"][place]["symbol"] == "ssl_ecdh_curve"
                    && facts["uses"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|word| word == "tls-classical-groups")
            }),
        "{tls}"
    );
    let row = rule(&report, "tls-key-exchange-transition");
    assert_eq!(row["broken"], 1, "{report}");
    assert_eq!(row["unknown"], 0, "{report}");
    assert_eq!(report["status"], 3, "{report}");
}

#[test]
fn nist_tls_requires_a_complete_offer_to_keep_a_setting() {
    let files = Files::new("nginx-offer-coverage");
    let nginx = files.write("nginx.conf", "");
    let unrelated = files.write("another.conf", "ssl_ecdh_curve future-group;\n");
    for groups in [
        "X25519MLKEM768",
        "X25519MLKEM768:future9",
        "X25519MLKEM768:$x",
        "X25519MLKEM768:auto",
        "DEFAULT:X25519MLKEM768",
    ] {
        fs::write(&nginx, format!("ssl_ecdh_curve {groups};\n")).unwrap();
        let report = nist_source(&files, &[&nginx], "2036-01-01");
        let row = rule(&report, "tls-key-exchange-transition");
        assert_eq!(row["broken"], 0, "{report}");
        assert_eq!(
            row["unknown"],
            u64::from(groups != "X25519MLKEM768"),
            "{groups}: {report}"
        );
    }
    for (groups, broken) in [("X25519MLKEM768", 0), ("X25519:prime256v1", 1)] {
        fs::write(&nginx, format!("ssl_ecdh_curve {groups};\n")).unwrap();
        let report = nist_source(&files, &[&nginx, &unrelated], "2036-01-01");
        let row = rule(&report, "tls-key-exchange-transition");
        assert_eq!(row["broken"], broken, "{report}");
        assert_eq!(row["unknown"], 1, "{report}");
        assert!(
            row["unknown_at"].to_string().contains("another.conf:1"),
            "{report}"
        );
    }
}

fn offered_group_place(line: u64) -> Value {
    json!({"location":"nginx.conf","line":line,"symbol":"ssl_ecdh_curve",
        "additionalContext":"config from column 3"})
}

fn offered_x25519(lines: &[u64]) -> Value {
    let mut component = algorithm(
        "X25519",
        json!({
            "primitive":"key-agree","algorithmFamily":"ECDH","parameterSetIdentifier":"X25519",
            "classicalSecurityLevel":128
        }),
    );
    component["evidence"]["occurrences"] = json!(lines
        .iter()
        .copied()
        .map(offered_group_place)
        .collect::<Vec<_>>());
    component
}

fn offered_modern(name: &str, line: u64) -> Value {
    let properties = if name.starts_with("ML-KEM-") {
        json!({"primitive":"kem","algorithmFamily":"ML-KEM","parameterSetIdentifier":"768"})
    } else {
        json!({"primitive":"key-agree"})
    };
    let mut component = algorithm(name, properties);
    component["evidence"]["occurrences"] = json!([offered_group_place(line)]);
    component
}

/// The protocol asset in #175 aggregates group names. Each group asset carries
/// the place where that group was offered.
fn offered_tls(lines: &[u64], groups: &[&str]) -> Value {
    let mut component = protocol(None, None);
    component["evidence"]["occurrences"] = json!(lines
        .iter()
        .copied()
        .map(offered_group_place)
        .collect::<Vec<_>>());
    component["cryptoProperties"]["protocolProperties"]["cipherSuites"] =
        json!([{"tlsGroups":groups}]);
    let mut properties = vec![
        json!({"name":"oyzu-cbom:groups-from","value":"config"}),
        json!({"name":"oyzu-cbom:coverage","value":"covered"}),
    ];
    properties.extend(
        groups
            .iter()
            .map(|group| json!({"name":"oyzu-cbom:group-allowed","value":group})),
    );
    component["properties"] = json!(properties);
    component
}

fn check_offered_tls(files: &Files, components: &[Value]) -> Value {
    let mut saved = bill(Value::Null);
    saved["components"] = json!(components);
    let input = files.write("offered.cdx.json", saved.to_string());
    dated_check(&input, "nist-ir-8547".as_ref(), Some("2036-01-01"))
}

#[test]
fn saved_tls_group_offers_follow_the_choices_in_each_setting() {
    let files = Files::new("saved-tls-offers");
    let classical = offered_x25519(&[3]);
    let hybrid = offered_modern("X25519 + ML-KEM-768", 3);
    let mixed_groups = &["X25519", "X25519MLKEM768"];
    let report = check_offered_tls(
        &files,
        &[
            offered_tls(&[3], mixed_groups),
            classical.clone(),
            hybrid.clone(),
        ],
    );
    assert_eq!(report["status"], 0, "{report}");
    let tls = rule(&report, "tls-key-exchange-transition");
    assert_eq!(tls["unknown"], 1, "{tls}");
    assert!(
        tls["unknown_at"]
            .to_string()
            .contains("offers both classical and hybrid"),
        "{tls}"
    );
    let ecdh = rule(&report, "ecdh-transition");
    assert_eq!(ecdh["broken"], 0, "{ecdh}");
    assert!(
        ecdh["unknown_at"].to_string().contains("nginx.conf:3"),
        "{ecdh}"
    );
    assert!(
        ecdh["unknown_at"]
            .to_string()
            .contains("offers both classical and hybrid"),
        "{ecdh}"
    );

    let report = check_offered_tls(&files, &[classical, offered_tls(&[3], &["X25519"])]);
    assert_eq!(report["status"], 3, "{report}");
    assert_eq!(rule(&report, "tls-key-exchange-transition")["broken"], 1);
    assert_eq!(rule(&report, "ecdh-transition")["broken"], 0);

    for (names, algorithm) in [
        (&["X25519MLKEM768"][..], hybrid.clone()),
        (&["MLKEM768"][..], offered_modern("ML-KEM-768", 3)),
    ] {
        let report = check_offered_tls(&files, &[algorithm, offered_tls(&[3], names)]);
        assert_eq!(report["status"], 0, "{report}");
        let tls = rule(&report, "tls-key-exchange-transition");
        assert_eq!(tls["unknown"], 0, "{tls}");
        assert_eq!(tls["kept"], 2, "{tls}");
    }

    let report = check_offered_tls(
        &files,
        &[
            offered_tls(&[3, 9], mixed_groups),
            offered_x25519(&[3, 9]),
            hybrid,
        ],
    );
    let tls = rule(&report, "tls-key-exchange-transition");
    assert_eq!(tls["broken_at"], json!(["nginx.conf:9"]), "{tls}");
    assert!(
        tls["unknown_at"].to_string().contains("nginx.conf:3"),
        "{tls}"
    );
    assert_eq!(rule(&report, "ecdh-transition")["broken"], 0, "{report}");
}

#[test]
fn saved_tls_offers_leave_program_calls_independent() {
    let files = Files::new("saved-tls-and-call");
    let mut x25519 = offered_x25519(&[3]);
    x25519["evidence"]["occurrences"].as_array_mut().unwrap().push(json!({
        "location":"server.go","line":7,"symbol":"crypto/ecdh.X25519","additionalContext":"own-call"
    }));
    let report = check_offered_tls(
        &files,
        &[
            x25519,
            offered_tls(&[3], &["X25519", "X25519MLKEM768"]),
            offered_modern("X25519 + ML-KEM-768", 3),
        ],
    );
    assert_eq!(report["status"], 3, "{report}");
    let ecdh = rule(&report, "ecdh-transition");
    assert_eq!(ecdh["broken_at"], json!(["server.go:7"]), "{ecdh}");
    assert_eq!(
        rule(&report, "tls-key-exchange-transition")["broken"],
        0,
        "{report}"
    );
}

#[test]
fn unlinked_or_omitted_tls_group_places_stay_unknown() {
    let files = Files::new("saved-tls-unlinked");
    let tls = offered_tls(&[3, 9], &["X25519", "X25519MLKEM768"]);
    let hybrid = offered_modern("X25519 + ML-KEM-768", 3);
    let mut without_line = offered_x25519(&[3]);
    without_line["evidence"]["occurrences"][0]
        .as_object_mut()
        .unwrap()
        .remove("line");
    let mut omitted = offered_x25519(&[3]);
    omitted["properties"] =
        json!([{"name":"oyzu-cbom:occurrences","value":"2 in nginx.conf, 1 listed"}]);
    for classical in [without_line, omitted] {
        let report = check_offered_tls(&files, &[tls.clone(), classical, hybrid.clone()]);
        assert_eq!(report["status"], 0, "{report}");
        for id in ["ecdh-transition", "tls-key-exchange-transition"] {
            let row = rule(&report, id);
            assert_eq!(row["broken"], 0, "{row}");
            assert!(
                row["unknown_at"]
                    .to_string()
                    .contains("cannot tell which TLS groups belong"),
                "{row}"
            );
        }
    }
    let note = "nginx.conf:3 (ssl_ecdh_curve): names a group that is not known";
    let detail = json!({"count":1,"example":"nginx.conf:3 (ssl_ecdh_curve)","note":note});
    let coverage = json!({"name":"server","type":"application","properties":[
        {"name":"oyzu-cbom:not-read","value":note},
        {"name":"oyzu-cbom:not-read-detail","value":detail.to_string()}
    ]});
    let report = check_offered_tls(
        &files,
        &[
            coverage,
            offered_tls(&[3, 9], &["X25519"]),
            offered_x25519(&[3, 9]),
        ],
    );
    let tls = rule(&report, "tls-key-exchange-transition");
    assert_eq!(tls["broken_at"], json!(["nginx.conf:9"]), "{tls}");
    assert!(
        tls["unknown_at"].to_string().contains("nginx.conf:3"),
        "{tls}"
    );
}

#[test]
fn saved_other_tls_groups_still_need_read_coverage() {
    let files = Files::new("tls-offer-evidence");
    let mut tls = offered_tls(&[3], &["X25519MLKEM768"]);
    tls["properties"].as_array_mut().unwrap().push(json!({
        "name":"oyzu-cbom:occurrence-use",
        "value":json!({"occurrence":0,"uses":["tls-other-groups"]}).to_string(),
    }));
    let note = "nginx.conf:3 (ssl_ecdh_curve): some groups were not read";
    let coverage = json!({"name":"server","type":"application","properties":[
        {"name":"oyzu-cbom:not-read","value":note},
        {"name":"oyzu-cbom:not-read-detail",
            "value":json!({"count":1,"example":"nginx.conf:3 (ssl_ecdh_curve)","note":note}).to_string()}
    ]});
    let report = check_offered_tls(
        &files,
        &[coverage, tls, offered_modern("X25519 + ML-KEM-768", 3)],
    );
    let row = rule(&report, "tls-key-exchange-transition");
    assert_eq!(row["broken"], 0, "{report}");
    assert_eq!(row["unknown"], 1, "{report}");
}

#[test]
fn saved_tls_transition_uses_occurrence_list_and_coverage_facts() {
    let files = Files::new("tls-occurrence-coverage");
    let classical = ["tls-classical-groups"].as_slice();
    let partial = ["tls-other-groups"].as_slice();
    let modern = ["tls-other-groups", "tls-groups-complete"].as_slice();
    for (group, facts, example, count, broken, unknown) in [
        ("X25519", classical, "server!/other", 2, 1, 0),
        ("X25519MLKEM768", modern, "server!/other", 2, 0, 0),
        ("X25519", partial, "server!/other", 2, 0, 1),
        ("X25519", &[], "server!/other", 1, 1, 0),
        ("X25519", &[], "server!/nginx.conf", 1, 0, 1),
        ("X25519", &[], "server!/other", 2, 0, 1),
    ] {
        let mut tls = offered_tls(&[3], &[group]);
        tls["bom-ref"] = json!("tls");
        if !facts.is_empty() {
            tls["properties"].as_array_mut().unwrap().push(json!({
                "name":"oyzu-cbom:occurrence-use",
                "value":json!({"occurrence":0,"uses":facts}).to_string()
            }));
        }
        let mut algorithm = if group == "X25519" {
            offered_x25519(&[3])
        } else {
            offered_modern("X25519 + ML-KEM-768", 3)
        };
        for item in [&mut tls, &mut algorithm] {
            item["evidence"]["occurrences"][0]["location"] = json!("server!/nginx.conf");
        }
        let note = "could not read some settings";
        let mut document = complete_bill(tls);
        document["components"][0]["bom-ref"] = json!("tls");
        document["metadata"]["tools"]["components"] = json!([{"name":"oyzu-cbom"}]);
        document["components"].as_array_mut().unwrap().extend([
            algorithm,
            json!({"type":"file","name":"server","bom-ref":"artifact:1:server","properties":[
                {"name":"oyzu-cbom:not-read","value":note},
                {"name":"oyzu-cbom:not-read-detail",
                    "value":json!({"count":count,"example":example,"note":note}).to_string()}
            ]}),
        ]);
        document["dependencies"] = json!([{"ref":"artifact:1:server","dependsOn":["tls"]}]);
        let input = files.write("coverage.cdx.json", document.to_string());
        let report = dated_check(&input, "nist-ir-8547".as_ref(), Some("2036-01-01"));
        let row = rule(&report, "tls-key-exchange-transition");
        assert_eq!(row["broken"], broken, "{group} {facts:?}: {report}");
        assert_eq!(row["unknown"], unknown, "{group} {facts:?}: {report}");
    }
}

#[test]
fn saved_hpke_requires_a_known_key_exchange() {
    let files = Files::new("hpke-exchange");
    for (name, parameter, unknown) in [
        ("HPKE", None, 1),
        ("HPKE", Some("ML-KEM-768"), 0),
        ("HPKE", Some("X25519MLKEM768"), 0),
        ("HPKE-ML-KEM-768", Some("ML-KEM-768"), 0),
    ] {
        let mut properties = json!({});
        if let Some(parameter) = parameter {
            properties["parameterSetIdentifier"] = json!(parameter);
        }
        let saved = files.write(
            "hpke.cdx.json",
            complete_bill(algorithm(name, properties)).to_string(),
        );
        let report = dated_check(&saved, "nist-ir-8547".as_ref(), Some("2036-01-01"));
        let row = rule(&report, "ecdh-transition");
        assert_eq!(row["broken"], 0, "{report}");
        assert_eq!(row["unknown"], unknown, "{report}");
    }
}

#[test]
fn saved_key_derivation_keeps_public_key_rules_out_of_scope() {
    let files = Files::new("kdf-transition");
    for name in ["HKDF-SHA-256", "HMAC-SHA-256", "SHA-256"] {
        let asset = with_use(algorithm(name, json!({})), "keyderive");
        let saved = files.write("derivation.cdx.json", complete_bill(asset).to_string());
        let ran = program()
            .arg("check")
            .arg(saved)
            .args([
                "--rules",
                "nist-ir-8547",
                "--as-of",
                "2036-01-01",
                "--strict",
                "--format",
                "json",
            ])
            .output()
            .unwrap();
        assert!(ran.status.success(), "{name}: {ran:?}");
        let report: Value = serde_json::from_slice(&ran.stdout).unwrap();
        for id in [
            "rsa-transition",
            "ec-transition",
            "ecdsa-transition",
            "eddsa-transition",
            "ffdh-transition",
            "ecdh-transition",
        ] {
            let row = rule(&report, id);
            assert_eq!(row["broken"], 0, "{report}");
            assert_eq!(row["unknown"], 0, "{report}");
        }
    }
    let asset = with_use(algorithm("SHA-1", json!({})), "keyderive");
    let saved = files.write("derivation.cdx.json", complete_bill(asset).to_string());
    let set = files.write(
        "digest.jsonl",
        r#"{"id":"digest","because":"Limit SHA-1","algorithm":"SHA-1"}"#,
    );
    let report = dated_check(&saved, set.as_os_str(), Some("2036-01-01"));
    assert_eq!(rule(&report, "digest")["broken"], 1, "{report}");
}

#[test]
fn grouped_coverage_leaves_possible_tls_settings_open() {
    let files = Files::new("tls-coverage-scope");
    for (name, group) in [
        ("X25519", "X25519"),
        ("X25519 + ML-KEM-768", "X25519MLKEM768"),
    ] {
        let mut other = offered_group_place(3);
        other["location"] = json!("another.conf");
        let coverage = json!({"name":"server","type":"application","properties":[
            {"name":"oyzu-cbom:not-read","value":"2 times, such as in nginx.conf:3 (ssl_ecdh_curve): names a group that is not known"}
        ]});
        let mut tls = offered_tls(&[3, 9], &[group]);
        let mut algorithm = if group == "X25519" {
            offered_x25519(&[3, 9])
        } else {
            offered_modern(name, 3)
        };
        if group != "X25519" {
            algorithm["evidence"]["occurrences"]
                .as_array_mut()
                .unwrap()
                .push(offered_group_place(9));
        }
        for asset in [&mut tls, &mut algorithm] {
            asset["evidence"]["occurrences"]
                .as_array_mut()
                .unwrap()
                .push(other.clone());
        }
        let report = check_offered_tls(&files, &[coverage, tls, algorithm]);
        let row = rule(&report, "tls-key-exchange-transition");
        assert_eq!(row["unknown"], 3, "{row}");
        assert_eq!(row["broken"], 0, "{row}");
        assert_eq!(row["kept"], 3, "{row}");
    }
}

#[test]
fn custom_family_rules_judge_classical_tls_offers() {
    let files = Files::new("tls-family");
    let hybrid = "X25519MLKEM768";
    for (family, group, member) in [
        ("ECDH", "X25519", offered_x25519(&[3])),
        ("FFDH", "ffdhe3072", {
            let mut member = algorithm(
                "DH-ffdhe3072",
                json!({
                    "primitive":"key-agree","algorithmFamily":"FFDH","parameterSetIdentifier":"ffdhe3072"
                }),
            );
            member["evidence"]["occurrences"] = json!([offered_group_place(3)]);
            member
        }),
    ] {
        let both = json!({"id":"custom","because":"Local key agreement policy","family":family,
            "at_least_level":112,"disallowed_from":"2020-01-01"});
        let tls = json!({"id":"classical-offers","because":"Local TLS policy",
            "tls_classical_groups":true,"disallowed_from":"2036-01-01"});
        for (rows, date, custom_broken) in [
            (both.to_string(), "2036-01-01", 1),
            (format!("{both}\n{tls}"), "2035-12-31", 1),
            (format!("{both}\n{tls}"), "2036-01-01", 0),
        ] {
            let set = files.write("own.jsonl", rows);
            let mut bill = bill(offered_tls(&[3], &[group]));
            bill["components"]
                .as_array_mut()
                .unwrap()
                .push(member.clone());
            let saved = files.write("offer.json", bill.to_string());
            let report = dated_check(&saved, set.as_os_str(), Some(date));
            assert_eq!(report["status"], 3, "{report}");
            assert_eq!(rule(&report, "custom")["broken"], custom_broken, "{report}");

            bill["components"] = json!([
                offered_tls(&[3], &[group, hybrid]),
                member.clone(),
                offered_modern("X25519 + ML-KEM-768", 3)
            ]);
            let saved = files.write("offer.json", bill.to_string());
            let report = dated_check(&saved, set.as_os_str(), Some(date));
            assert_eq!(rule(&report, "custom")["unknown"], 1, "{report}");
            assert_eq!(report["status"], 0, "{report}");
        }
    }
}

#[test]
fn live_and_saved_reports_use_the_same_tls_offer() {
    use oyzu_cbom::{
        cyclonedx::{self, Artifact},
        rules::Rules,
        sarif,
    };
    let place = json!({"location":"nginx.conf","line":3,"symbol":"ssl_ecdh_curve",
            "caller":"column 3","evidence":"config"});
    let findings = json!({
        "detectors": [{"name":"cryptography","state":"covered"}],
        "findings": {"cryptography":[
            {"name":"TLS","kind":"protocol","groups":["X25519","X25519MLKEM768"],
                "groups_from":"config","groups_usage":"allowed","occurrences":[place]},
            {"name":"X25519","kind":"algorithm","primitive":"key-agree","family":"ECDH",
                "parameter":"X25519","occurrences":[place]},
            {"name":"X25519 + ML-KEM-768","kind":"algorithm","primitive":"key-agree","occurrences":[place]}
        ]}
    });
    let artifacts = [Artifact {
        name: "nginx.conf",
        sha256: None,
        answer: &findings,
        is_source: true,
    }];
    let rules = Rules::load("nist-ir-8547".as_ref())
        .unwrap()
        .as_of(Some("2036-01-01".parse().unwrap()));
    let saved = cyclonedx::bill(&artifacts);
    let live = serde_json::to_value(rules.scan(&artifacts, false).unwrap()).unwrap();
    let checked = serde_json::to_value(
        rules
            .check_bytes(saved.to_string().as_bytes(), false)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(live, checked);
    assert_eq!(live["status"], 0, "{live}");
    assert_eq!(
        rule(&live, "tls-key-exchange-transition")["unknown_at"],
        json!(["nginx.conf:3 (the setting offers both classical and hybrid or ML-KEM groups)"])
    );
    let mut report = rules.scan_sarif(&artifacts, false).unwrap();
    let output = sarif::log_with_report(&[(&artifacts[0], None)], Some(&mut report));
    let results = output["runs"][0]["results"].as_array().unwrap();
    assert_eq!(results.len(), 3, "{output}");
    assert!(
        results.iter().all(|finding| finding["level"] == "note"),
        "{output}"
    );
}

#[test]
fn numbered_tree_settings_keep_their_offer() {
    let files = Files::new("numbered-tree");
    let mut settings = [
        offered_tls(&[2], &["X25519", "X25519MLKEM768"]),
        offered_x25519(&[2]),
        offered_modern("X25519 + ML-KEM-768", 2),
    ];
    for component in &mut settings {
        component["evidence"]["occurrences"][0] = json!({
            "location":"envoy.yaml","line":2,"symbol":"ecdh_curves",
            "additionalContext":"config from setting 1"
        });
    }
    let report = check_offered_tls(&files, &settings);
    let row = rule(&report, "tls-key-exchange-transition");
    assert_eq!(report["status"], 0, "{report}");
    assert_eq!(
        row["unknown_at"],
        json!(["envoy.yaml:2 (the setting offers both classical and hybrid or ML-KEM groups)"])
    );
}

#[test]
fn sarif_reports_a_classical_tls_offer_at_its_setting() {
    use oyzu_cbom::{cyclonedx::Artifact, rules::Rules, sarif};

    let setting = |line| {
        json!({"location":"nginx.conf","line":line,"symbol":"ssl_ecdh_curve",
            "caller":"column 3","evidence":"config"})
    };
    let classical = setting(3);
    let mixed = setting(9);
    let answer = json!({"detectors":[{"name":"cryptography","state":"covered"}],
    "findings":{"cryptography":[
        {"name":"TLS","kind":"protocol","groups":["X25519","X25519MLKEM768"],
            "groups_from":"config","groups_usage":"allowed","occurrences":[classical,mixed]},
        {"name":"X25519","kind":"algorithm","primitive":"key-agree","family":"ECDH",
            "parameter":"X25519","occurrences":[classical,mixed]},
        {"name":"X25519 + ML-KEM-768","kind":"algorithm","primitive":"key-agree",
            "occurrences":[mixed]}
    ]}});
    let artifacts = [Artifact {
        name: "nginx.conf",
        sha256: None,
        answer: &answer,
        is_source: true,
    }];
    let rules = Rules::load("nist-ir-8547".as_ref())
        .unwrap()
        .as_of(Some("2036-01-01".parse().unwrap()));
    let mut report = rules.scan_sarif(&artifacts, false).unwrap();
    assert_eq!(report.status(), 3);
    let output = sarif::log_with_report(&[(&artifacts[0], None)], Some(&mut report));
    let results = output["runs"][0]["results"].as_array().unwrap();
    let errors: Vec<_> = results
        .iter()
        .filter(|row| row["level"] == "error")
        .collect();
    assert_eq!(errors.len(), 1, "{output}");
    assert_eq!(
        errors[0]["properties"]["brokenRule"],
        "tls-key-exchange-transition"
    );
    assert_eq!(
        errors[0]["locations"][0]["physicalLocation"]["region"]["startLine"],
        3
    );
    assert!(
        results.iter().any(|row| row["level"] == "note"
            && row["locations"][0]["physicalLocation"]["region"]["startLine"] == 9),
        "{output}"
    );
}

#[test]
fn saved_tls_hybrids_use_exact_aliases() {
    let files = Files::new("saved-tls-aliases");
    for (compact, expanded) in [
        ("X25519MLKEM768", "X25519 + ML-KEM-768"),
        ("SecP256r1MLKEM768", "secp256r1 + ML-KEM-768"),
        ("SecP384r1MLKEM1024", "secp384r1 + ML-KEM-1024"),
    ] {
        for (named, reported) in [(compact, expanded), (expanded, compact)] {
            let report = check_offered_tls(
                &files,
                &[offered_tls(&[3], &[named]), offered_modern(reported, 3)],
            );
            assert_eq!(report["status"], 0, "{report}");
            assert_eq!(
                rule(&report, "tls-key-exchange-transition")["unknown"],
                0,
                "{report}"
            );
            let ecdh = rule(&report, "ecdh-transition");
            assert_eq!(ecdh["kept"], 2, "{ecdh}");
            assert_eq!(ecdh["unknown"], 0, "{ecdh}");
        }
    }
    let fake = "X25519 + ML-KEM-512";
    let report = check_offered_tls(
        &files,
        &[offered_tls(&[3], &[fake]), offered_modern(fake, 3)],
    );
    let tls = rule(&report, "tls-key-exchange-transition");
    assert_eq!(tls["unknown"], 2, "{tls}");
    assert!(
        tls["unknown_at"]
            .to_string()
            .contains("cannot tell which TLS groups belong"),
        "{tls}"
    );
    let standalone = check_offered_tls(&files, &[offered_modern(fake, 3)]);
    let ecdh = rule(&standalone, "ecdh-transition");
    assert_eq!(ecdh["unknown"], 1, "{ecdh}");
    assert_eq!(ecdh["kept"], 0, "{ecdh}");
}

#[test]
fn nist_cipher_and_hash_rows_distinguish_legacy_use() {
    let files = Files::new("nist-symmetric");
    let set = "nist-ir-8547".as_ref();
    for (id, name, disallowed, legacy, limited) in [
        ("tdea-encryption", "3DES", "encrypt", "decrypt", true),
        ("sha1-generation", "SHA-1", "sign", "verify", false),
    ] {
        for (operation, answer, status) in [
            (json!([disallowed]), "broken", 3),
            (json!([legacy]), "kept", 0),
            (json!([]), "unknown", 0),
        ] {
            let input = files.write(
                "bill.json",
                bill(algorithm(name, json!({"cryptoFunctions":operation}))).to_string(),
            );
            let got = dated_check(&input, set, None);
            assert_eq!(rule(&got, id)[answer], 1, "{got}");
            assert_eq!(got["status"], status, "{got}");
        }
        if limited {
            let input = files.write(
                "boundary.json",
                bill(algorithm(name, json!({"cryptoFunctions":[disallowed]}))).to_string(),
            );
            for (date, status) in [("2023-12-31", 0), ("2024-01-01", 3), ("2024-01-02", 3)] {
                assert_eq!(dated_check(&input, set, Some(date))["status"], status);
            }
        }
    }
    let mut aggregate = algorithm("SHA-1", json!({"cryptoFunctions":["sign"]}));
    aggregate["evidence"]["occurrences"]
        .as_array_mut()
        .unwrap()
        .push(json!({"location":"app!/other","additionalContext":"own-call"}));
    let input = files.write("two-places.json", bill(aggregate).to_string());
    assert_eq!(
        rule(&dated_check(&input, set, None), "sha1-generation")["unknown"],
        2
    );
}

#[test]
fn show_round_trips_the_exact_rules_and_set_options() {
    let files = Files::new("show");
    let mut library = algorithm("RC4", json!({}));
    library["evidence"]["occurrences"][0]["additionalContext"] = json!("library-name");
    let mut observed = bill(library);
    observed["components"]
        .as_array_mut()
        .unwrap()
        .push(algorithm("RSA-2048", json!({"classicalSecurityLevel":112})));
    let input = files.write("bill.json", observed.to_string());
    for set in ["broken-today", "nist-ir-8547"] {
        let ran = program().args(["check", "--show", set]).output().unwrap();
        assert!(ran.status.success(), "{ran:?}");
        let original = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("src/rules")
            .join(format!("{set}.jsonl"));
        assert_eq!(ran.stdout, fs::read(original).unwrap());
        let exported = files.write("copy.jsonl", &ran.stdout);
        for date in [None, Some("2036-01-01")] {
            let named = dated_check(&input, set.as_ref(), date);
            if set == "broken-today" {
                assert_eq!(rule(&named, "rc4")["unknown"], 1);
            }
            assert_eq!(named, dated_check(&input, exported.as_os_str(), date));
        }
    }
    for args in [
        &["check", "--show", "unknown"][..],
        &["scan", "--show", "broken-today"],
        &["check", "--show", "broken-today", "--strict"],
        &["check", "--show", "broken-today", "--as-of", "2036-01-01"],
        &["check", "--show", "broken-today", "--rules", "broken-today"],
    ] {
        let ran = program().args(args).output().unwrap();
        assert!(!ran.status.success() && ran.stdout.is_empty(), "{ran:?}");
    }
}

#[test]
fn dates_are_explicit_and_validate_the_calendar() {
    let files = Files::new("dates");
    let input = files.write(
        "bill.json",
        complete_bill(algorithm("RC4", json!({}))).to_string(),
    );
    let path = files.write("dates.jsonl", r#"{"id":"scheduled","because":"Example.","algorithm":"RC4","disallowed_from":"2040-02-29"}"#);
    assert_eq!(dated_check(&input, path.as_os_str(), None)["status"], 0);
    for (date, status) in [("2040-02-28", 0), ("2040-02-29", 3), ("2040-03-01", 3)] {
        assert_eq!(
            dated_check(&input, path.as_os_str(), Some(date))["status"],
            status
        );
    }
    let mut library = algorithm("RC4", json!({}));
    library["evidence"]["occurrences"][0]["additionalContext"] = json!("library-name");
    let input_unknown = files.write("unknown.json", complete_bill(library).to_string());
    let future = files.write("future.jsonl", concat!(
        "{\"unsure\":\"fail\",\"library_evidence\":\"unknown\"}\n",
        "{\"id\":\"future\",\"because\":\"Example.\",\"algorithm\":\"RC4\",\"disallowed_from\":\"2040-02-29\"}\n",
    ));
    assert_eq!(
        dated_check(&input_unknown, future.as_os_str(), None)["status"],
        0
    );
    assert_eq!(
        dated_check(&input_unknown, future.as_os_str(), Some("2040-02-29"))["status"],
        4
    );
    for date in [
        "",
        "0000-01-01",
        "2036-1-01",
        "2036-01-1",
        "2036-01-00",
        "2036-04-31",
        "2036-13-01",
        "2036-001-01",
        "2100-02-29",
        "２０３６-01-01",
        "2036-01-01Z",
    ] {
        let ran = program()
            .arg("check")
            .arg(&input)
            .arg("--rules")
            .arg(&path)
            .args(["--as-of", date])
            .output()
            .unwrap();
        assert_eq!(ran.status.code(), Some(2), "{date:?}: {ran:?}");
        assert!(
            String::from_utf8_lossy(&ran.stderr).contains("YYYY-MM-DD"),
            "{date:?}: {ran:?}"
        );
    }
    for command in ["scan", "check"] {
        let ran = program()
            .arg(command)
            .arg(&input)
            .args(["--as-of", "2036-01-01"])
            .output()
            .unwrap();
        assert_eq!(ran.status.code(), Some(2), "{ran:?}");
        assert!(
            String::from_utf8_lossy(&ran.stderr).contains("--as-of requires --rules"),
            "{ran:?}"
        );
    }
    let repeated = program()
        .arg("check")
        .arg(&input)
        .arg("--rules")
        .arg(&path)
        .args(["--as-of", "2040-02-28", "--as-of", "2040-02-29"])
        .output()
        .unwrap();
    assert_eq!(repeated.status.code(), Some(2), "{repeated:?}");
    for content in [
        r#"{"id":"invalid","because":"Example.","algorithm":"RC4","disallowed_from":"2040-02-30"}"#,
        r#"{"id":"invalid","because":"Example.","algorithm":"RC4","deprecated_from":"2041-01-01","disallowed_from":"2040-02-29"}"#,
        r#"{"id":"invalid","because":"Example.","disallowed_from":"2040-02-29"}"#,
    ] {
        let path = files.write("bad.jsonl", content);
        let ran = program()
            .arg("check")
            .arg(&input)
            .arg("--rules")
            .arg(path)
            .output()
            .unwrap();
        assert_eq!(ran.status.code(), Some(1), "{ran:?}");
        assert!(
            String::from_utf8_lossy(&ran.stderr).contains("bad.jsonl:1:"),
            "{ran:?}"
        );
    }
}

#[test]
fn nist_names_hybrid_and_standalone_offers_without_calling_them_negotiated() {
    let files = Files::new("hybrid");
    let input = files.write("nginx.conf", "ssl_ecdh_curve X25519:X25519MLKEM768;\n");
    let plain = program().arg("scan").arg(&input).output().unwrap();
    assert!(plain.status.success(), "{plain:?}");
    let bill = files.write("nginx.json", &plain.stdout);
    let set = "nist-ir-8547";
    let report = dated_check(&bill, set.as_ref(), Some("2036-01-01"));
    assert_eq!(report["status"], 0, "{report}");
    assert_eq!(
        report["tls_groups_offered"],
        json!(["X25519", "X25519MLKEM768"])
    );
    for date in [None, Some("2026-12-28"), Some("2036-01-01")] {
        let mut command = program();
        command.arg("scan").arg(&input).args(["--rules", set]);
        if let Some(date) = date {
            command.args(["--as-of", date]);
        }
        let ran = command.output().unwrap();
        assert!(ran.status.success(), "{ran:?}");
        assert_eq!(ran.stdout, plain.stdout);
    }
    let hybrid = files.write("composite.json", superimposed_hybrid().to_string());
    let report = dated_check(&hybrid, set.as_ref(), Some("2036-01-01"));
    assert_eq!(rule(&report, "ecdh-transition")["kept"], 1, "{report}");
}

fn superimposed_hybrid() -> Value {
    bill(algorithm(
        "X25519MLKEM768",
        json!({
            "algorithmFamily":"ECDH", "parameterSetIdentifier":"X25519MLKEM768", "classicalSecurityLevel":128
        }),
    ))
}

#[test]
fn nist_on_a_published_root_and_a_compiled_jar() {
    let files = Files::new("nist-real");
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let set = "nist-ir-8547";
    for (path, id) in [
        (
            "tests/made/rules/DigiCertGlobalRootCA.der",
            "sha1-generation",
        ),
        ("tests/corpus/built/arrays.jar", "sha1-generation"),
    ] {
        let ran = program().arg("scan").arg(root.join(path)).output().unwrap();
        assert!(ran.status.success(), "{ran:?}");
        let input = files.write("real.json", &ran.stdout);
        let report = dated_check(&input, set.as_ref(), None);
        assert_eq!(report["status"], 0, "{path}: {report}");
        assert!(
            rule(&report, id)["unknown"].as_u64().unwrap() > 0,
            "{path}: {report}"
        );
        let live = program()
            .arg("scan")
            .arg(root.join(path))
            .args(["--rules", set, "--format", "json"])
            .output()
            .unwrap();
        assert!(live.status.success(), "{path}: {live:?}");
        assert_eq!(
            serde_json::from_slice::<Value>(&live.stdout).unwrap(),
            report
        );
    }
}

#[test]
fn every_builtin_row_has_three_answers() {
    let files = Files::new("builtin");
    let mut cases = Vec::new();
    for (id, name) in [("md5-signature", "MD5"), ("sha1-signature", "SHA-1")] {
        cases.push((
            id,
            [
                with_use(
                    algorithm(
                        name,
                        json!({"primitive":"hash","cryptoFunctions":["digest"]}),
                    ),
                    "signature",
                ),
                with_use(
                    algorithm(
                        "SHA-256",
                        json!({"primitive":"hash","cryptoFunctions":["digest"]}),
                    ),
                    "signature",
                ),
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

fn rule<'a>(report: &'a Value, id: &str) -> &'a Value {
    report["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == id)
        .unwrap()
}

fn round_trip(files: &Files, args: &[&std::ffi::OsStr]) -> (Value, Value) {
    round_trip_with_rules(files, args, "broken-today".as_ref())
}

fn round_trip_with_rules(
    files: &Files,
    args: &[&std::ffi::OsStr],
    rules: &std::ffi::OsStr,
) -> (Value, Value) {
    let plain = program().arg("scan").args(args).output().unwrap();
    assert!(plain.status.success(), "{plain:?}");
    let path = files.write("saved.cdx.json", &plain.stdout);
    let live = program()
        .args(["scan", "--format", "json", "--rules"])
        .arg(rules)
        .args(args)
        .output()
        .unwrap();
    let saved = program()
        .args(["check", "--format", "json", "--rules"])
        .arg(rules)
        .arg(path)
        .output()
        .unwrap();
    assert_eq!(live.status, saved.status, "{live:?} {saved:?}");
    (
        serde_json::from_slice(&saved.stdout).unwrap(),
        serde_json::from_slice(&live.stdout).unwrap(),
    )
}

#[test]
fn sha1_root_certificate_reports_the_signature() {
    let files = Files::new("root-signature");
    let path =
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/made/rules/DigiCertGlobalRootCA.der");
    let (saved, live) = round_trip(&files, &[path.as_os_str()]);
    for report in [saved, live] {
        assert_eq!(report["status"], 3, "{report}");
        assert_eq!(rule(&report, "sha1-signature")["broken"], 1);
        assert_eq!(rule(&report, "short-rsa")["broken"], 0);
    }
}

#[test]
fn java_signature_and_checksum_keep_their_own_uses() {
    let files = Files::new("java-signature");
    let input = Files::new("java-input");
    let signing = input.write(
        "Signing.java",
        r#"import java.security.Signature;
class Signing { Object use() throws Exception { return Signature.getInstance("SHA1withRSA"); } }"#,
    );
    let checksum = input.write("Checksum.java", r#"import java.security.MessageDigest;
class Checksum { Object use(byte[] x) throws Exception { return MessageDigest.getInstance("SHA-1").digest(x); } }"#);
    let (saved, live) = round_trip(&files, &["--source".as_ref(), input.0.as_os_str()]);
    for report in [saved, live] {
        let sha1 = rule(&report, "sha1-signature");
        assert_eq!(sha1["broken"], 1, "{sha1}");
        assert!(
            sha1["broken_at"]
                .to_string()
                .contains(signing.file_name().unwrap().to_str().unwrap()),
            "{sha1}"
        );
        assert!(
            !sha1["broken_at"]
                .to_string()
                .contains(checksum.file_name().unwrap().to_str().unwrap()),
            "{sha1}"
        );
    }
}

#[test]
fn node_rsa_sha1_is_a_signature_use() {
    let files = Files::new("node-signature");
    let node = files.write(
        "sign.js",
        "const crypto = require('node:crypto');\ncrypto.createSign('RSA-SHA1');\ncrypto.createHash('sha1');\n",
    );
    let (saved, live) = round_trip(&files, &[node.as_os_str()]);
    for report in [saved, live] {
        assert_eq!(rule(&report, "sha1-signature")["broken"], 1, "{report}");
    }
}

#[test]
fn csharp_signatures_use_the_hash_from_their_own_arguments() {
    let files = Files::new("csharp-signatures");
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/built/joined.dll");
    let (saved, live) = round_trip(&files, &[path.as_os_str()]);
    for report in [saved, live] {
        let sha1 = rule(&report, "sha1-signature");
        // Flow uses the older string overload. Pair uses a HashAlgorithmName.
        assert!(
            sha1["broken"].as_u64().is_some_and(|count| count >= 2),
            "{sha1}"
        );
    }
}

#[test]
fn an_asset_wide_use_does_not_label_each_location() {
    use oyzu_cbom::rules::Rules;
    let mut asset = algorithm(
        "SHA-1",
        json!({"primitive":"hash","cryptoFunctions":["sign"]}),
    );
    asset["evidence"]["occurrences"]
        .as_array_mut()
        .unwrap()
        .push(json!({"location":"app!/another","additionalContext":"own-call"}));
    let rules = Rules::load("broken-today".as_ref()).unwrap();
    let report = rules
        .check_bytes(bill(asset).to_string().as_bytes(), false)
        .unwrap();
    let row = serde_json::to_value(report).unwrap();
    assert_eq!(rule(&row, "sha1-signature")["unknown"], 2, "{row}");
}

#[test]
fn corpus_scan_and_saved_cbom_agree() {
    use oyzu_cbom::{
        crypto::Cryptography,
        cyclonedx::{self, Artifact},
        rules::Rules,
        walk,
    };
    let built = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/built");
    let rules = Rules::load("broken-today".as_ref()).unwrap();
    let nist = Rules::load("nist-ir-8547".as_ref())
        .unwrap()
        .as_of(Some("2036-01-01".parse().unwrap()));
    let mut tallies = [[0_u64; 2]; 5];
    let mut inputs: Vec<_> = fs::read_dir(built)
        .unwrap()
        .map(|entry| entry.unwrap())
        .collect();
    inputs.sort_by_key(std::fs::DirEntry::file_name);
    for input in inputs {
        let name = input.file_name().into_string().unwrap();
        let answer = walk::artifact(
            &input.path(),
            &name,
            &mut [&mut Cryptography::new([])],
            walk::Limits::default(),
        );
        let artifacts = [Artifact {
            name: &name,
            sha256: answer["artifact_sha256"].as_str(),
            answer: &answer,
            is_source: false,
        }];
        let saved = serde_json::to_vec_pretty(&cyclonedx::bill(&artifacts)).unwrap();
        let live = rules.scan(&artifacts, false).unwrap();
        let checked = rules
            .check_bytes(&saved, false)
            .unwrap_or_else(|reason| panic!("{name}: {reason}"));
        assert_eq!(live.status(), checked.status(), "{name}");
        let broken = |report| {
            let out = serde_json::to_value(report).unwrap();
            out["rules"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|row| row["broken"].as_u64().unwrap() != 0)
                .map(|row| row["id"].as_str().unwrap().to_owned())
                .collect::<Vec<_>>()
        };
        assert_eq!(broken(live), broken(checked), "{name}");
        let live = serde_json::to_value(nist.scan(&artifacts, false).unwrap()).unwrap();
        let checked = serde_json::to_value(nist.check_bytes(&saved, false).unwrap()).unwrap();
        assert_eq!(live, checked, "{name}");
        for (total, id) in tallies.iter_mut().zip([
            "ecdsa-transition",
            "ecdh-transition",
            "sha1-generation",
            "ffdh-transition",
            "ec-transition",
        ]) {
            let row = rule(&live, id);
            total[0] += row["broken"].as_u64().unwrap();
            total[1] += row["unknown"].as_u64().unwrap();
        }
    }
    use std::io::Write as _;
    writeln!(std::io::stdout().lock(),
        "NIST built corpus (broken, unknown): ECDSA {:?}, ECDH {:?}, SHA-1 generation {:?}, FFDH {:?}, EC {:?}",
        tallies[0], tallies[1], tallies[2], tallies[3], tallies[4]
    ).unwrap();
}

#[test]
fn a_saved_bill_can_exceed_the_old_size_limit() {
    use oyzu_cbom::{cyclonedx, rules::Rules};
    let mut large = bill(algorithm("SHA-256", json!({"primitive":"hash"})));
    large["metadata"]["description"] = json!("a".repeat(17 << 20));
    let bytes = cyclonedx::encode(&large).unwrap();
    assert!(bytes.len() > 16 << 20);
    assert_eq!(
        Rules::load("broken-today".as_ref())
            .unwrap()
            .check_bytes(&bytes, false)
            .unwrap()
            .status(),
        0
    );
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
    let files = Files::new("scan");
    files.write(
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
    let expected = include_str!("made/rules/weak-v0.2.0.cdx.json").replace("\r\n", "\n");
    let old: Value = serde_json::from_str(&expected).unwrap();
    let mut normalized: Value = serde_json::from_slice(&plain.stdout).unwrap();
    // Check each scanner's version before comparing the rest of the two bills.
    let previous = &old["metadata"]["tools"]["components"][0]["version"];
    let current = &mut normalized["metadata"]["tools"]["components"][0]["version"];
    assert_eq!(previous.as_str(), Some("0.2.0"));
    assert_eq!(current.as_str(), Some(env!("CARGO_PKG_VERSION")));
    *current = previous.clone();
    // v0.2.0 did not record occurrence use. Adding it also changes the serial.
    assert_ne!(normalized["serialNumber"], old["serialNumber"]);
    normalized["serialNumber"] = old["serialNumber"].clone();
    let comparison = normalized["metadata"]
        .as_object_mut()
        .unwrap()
        .remove("properties")
        .unwrap();
    let version = &comparison[0]["value"];
    assert!(version.as_str().is_some_and(|version| !version.is_empty()));
    assert_eq!(
        comparison,
        json!([{"name": "oyzu-cbom:reader-version", "value": version}])
    );
    let mut use_facts = 0;
    let mut path_statuses = 0;
    let mut occurrence_refs = 0;
    for asset in normalized["components"].as_array_mut().unwrap() {
        if let Some(properties) = asset["properties"].as_array_mut() {
            properties.retain(|property| {
                if property["name"] == "oyzu-cbom:unread-paths" {
                    assert_eq!(property["value"], "complete");
                    path_statuses += 1;
                    return false;
                }
                let use_fact = property["name"] == "oyzu-cbom:occurrence-use";
                use_facts += usize::from(use_fact);
                !use_fact
            });
        }
        if let Some(places) = asset
            .get_mut("evidence")
            .and_then(|evidence| evidence["occurrences"].as_array_mut())
        {
            for place in places {
                let reference = place.as_object_mut().unwrap().remove("bom-ref").unwrap();
                assert!(reference
                    .as_str()
                    .is_some_and(|reference| reference.starts_with("occurrence:1:")));
                occurrence_refs += 1;
            }
        }
    }
    assert!(use_facts > 0);
    assert_eq!((path_statuses, occurrence_refs), (1, 2));
    assert_eq!(
        serde_json::to_string_pretty(&normalized).unwrap() + "\n",
        expected
    );
    let ruled = scan(&["--rules", "broken-today"]);
    assert_eq!(ruled.status.code(), Some(3), "{ruled:?}");
    assert!(plain.stdout == ruled.stdout, "rules changed the CBOM bytes");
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
    let compared = scan(&[
        "--baseline",
        "scan.cdx.json",
        "--rules",
        "broken-today",
        "--format",
        "sarif",
    ]);
    assert_eq!(compared.status.code(), Some(3), "{compared:?}");
    let report: Value = serde_json::from_slice(&compared.stdout).unwrap();
    assert!(
        report["runs"][0]["results"]
            .as_array()
            .unwrap()
            .iter()
            .any(|result| {
                result["level"] == "error"
                    && result["ruleId"] == "algorithm/RC4"
                    && result["baselineState"] == "unchanged"
            }),
        "{report}"
    );
}

#[test]
fn tls_versions_belong_to_the_setting_that_names_them() {
    let files = Files::new("tls-versions");
    let max = files.write(
        "max.js",
        "const tls = require('node:tls');\ntls.connect({maxVersion: 'TLSv1.2'});\n",
    );
    let python = files.write("max.py", "import ssl\nc = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)\nc.maximum_version = ssl.TLSVersion.TLSv1_2\n");
    for path in [&max, &python] {
        let (saved, live) = round_trip(&files, &[path.as_os_str()]);
        for report in [saved, live] {
            for id in ["ssl2", "ssl3", "tls10", "tls11"] {
                assert_eq!(rule(&report, id)["kept"], 0, "{path:?} {report}");
                assert_eq!(rule(&report, id)["broken"], 0, "{path:?} {report}");
                assert_ne!(rule(&report, id)["unknown"], 0, "{path:?} {report}");
            }
        }
    }
    let min = files.write("min.js", "const tls = require('node:tls');\ntls.connect({minVersion: 'TLSv1', maxVersion: 'TLSv1.2'});\ntls.connect({minVersion: 'TLSv1.3'});\n");
    let nginx = files.write(
        "nginx.conf",
        "server {\n ssl_protocols TLSv1.2 TLSv1.3;\n}\n",
    );
    let request = files.write(
        "request.py",
        "import requests\nrequests.get('https://example.com')\n",
    );
    let paths = [min.as_os_str(), nginx.as_os_str(), request.as_os_str()];
    let (saved, live) = round_trip(&files, &paths);
    for report in [saved, live] {
        for id in ["tls10", "tls11"] {
            let row = rule(&report, id);
            assert_eq!(row["broken"], 1, "{row}");
            assert!(
                row["broken_at"][0].as_str().unwrap().ends_with("min.js:2"),
                "{row}"
            );
            assert_eq!(row["kept"], 2, "{row}");
            assert!(
                row["unknown_at"].to_string().contains("request.py"),
                "{row}"
            );
        }
    }
    let sarif = program()
        .args(["scan", "--rules", "broken-today", "--format", "sarif"])
        .args(paths)
        .output()
        .unwrap();
    assert_eq!(sarif.status.code(), Some(3));
    let sarif: Value = serde_json::from_slice(&sarif.stdout).unwrap();
    let errors: Vec<_> = sarif["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|result| result["level"] == "error")
        .collect();
    assert_eq!(errors.len(), 1, "{errors:?}");
    assert_eq!(
        errors[0]["properties"]["tls_versions"],
        json!({"min":"TLS 1.0","max":"TLS 1.2"}),
    );
    assert_eq!(
        errors[0]["locations"][0]["physicalLocation"]["region"]["startLine"],
        2
    );

    let mut legacy = bill(protocol(None, None));
    legacy["components"][0]["properties"] =
        json!([{"name":"oyzu-cbom:version-allowed","value":"TLS 1.3"}]);
    let report = saved_report(legacy.clone());
    assert_eq!(rule(&report, "tls10")["unknown"], 1, "{report}");
    legacy["components"][0]["evidence"]["occurrences"]
        .as_array_mut()
        .unwrap()
        .push(json!({"location":"app!/elsewhere","additionalContext":"config"}));
    let report = saved_report(legacy);
    assert_eq!(rule(&report, "tls10")["unknown"], 2, "{report}");
}

fn saved_report(document: Value) -> Value {
    let rules = oyzu_cbom::rules::Rules::load("broken-today".as_ref()).unwrap();
    serde_json::to_value(
        rules
            .check_bytes(document.to_string().as_bytes(), false)
            .unwrap(),
    )
    .unwrap()
}

#[test]
fn named_tls_versions_break_rules_at_the_setting() {
    let files = Files::new("named-tls");
    let mut answers = Vec::new();
    for (name, source, tls10, tls11) in [
        (
            "legacy.py",
            "import ssl\ncontext = ssl.SSLContext(ssl.PROTOCOL_TLSv1)\n",
            "broken",
            "kept",
        ),
        (
            "stdlib.py",
            "import ssl\ncontext = ssl._create_stdlib_context(ssl.PROTOCOL_TLSv1)\n",
            "broken",
            "kept",
        ),
        (
            "httpd.conf",
            "SSLProtocol TLSv1 TLSv1.1\n",
            "kept",
            "broken",
        ),
        ("httpd.conf", "SSLProtocol TLSv1\n", "broken", "kept"),
        (
            "Legacy.java",
            "import javax.net.ssl.SSLSocket;\nclass Legacy { void configure(SSLSocket s) { s.setEnabledProtocols(new String[]{\"TLSv1\"}); } }\n",
            "broken",
            "kept",
        ),
        (
            "Legacy.cs",
            "using System.Net.Security;\nusing System.Security.Authentication;\nclass Legacy { void Configure(SslClientAuthenticationOptions o) { o.EnabledSslProtocols = SslProtocols.Tls; } }\n",
            "broken",
            "kept",
        ),
        (
            "legacy.c",
            "#include <openssl/ssl.h>\nSSL_CTX *context(void) { return SSL_CTX_new(TLSv1_method()); }\n",
            "broken",
            "kept",
        ),
    ] {
        let path = files.write(name, source);
        let (saved, live) = round_trip(&files, &["--source".as_ref(), path.as_os_str()]);
        assert_eq!(saved, live, "{name}");
        answers.push((
            name,
            rule(&live, "tls10")[tls10].as_u64().unwrap() > 0,
            rule(&live, "tls11")[tls11].as_u64().unwrap() > 0,
            live["status"] == 3,
        ));
    }
    assert!(
        answers
            .iter()
            .all(|(_, tls10, tls11, exit)| *tls10 && *tls11 && *exit),
        "{answers:?}"
    );
}

#[test]
fn a_named_version_is_reported_in_sarif() {
    let files = Files::new("tls-named-sarif");
    let config = files.write("httpd.conf", "SSLProtocol all +TLSv1\n");
    let output = program()
        .args(["scan", "--rules", "broken-today", "--format", "sarif"])
        .arg(config)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3), "{output:?}");
    let sarif: Value = serde_json::from_slice(&output.stdout).unwrap();
    let errors: Vec<_> = sarif["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|result| result["level"] == "error")
        .collect();
    assert_eq!(errors.len(), 1, "{sarif}");
    assert_eq!(
        errors[0]["properties"]["tls_versions"],
        json!({"named":["TLS 1.0"]}),
    );
}

#[test]
fn compiler_built_tls_settings_carry_their_versions() {
    let files = Files::new("compiled-tls-settings");
    let built = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/built");
    for (artifact, version, setter, field) in [
        (
            "planted.jar",
            "TLS 1.3",
            "SSLSocket.setEnabledProtocols",
            "list",
        ),
        (
            "Planted.dll",
            "TLS 1.2",
            "SslServerAuthenticationOptions.set_EnabledSslProtocols",
            "list",
        ),
    ] {
        let rules = files.write(
            "versions.jsonl",
            json!({
                "id":"version", "because":"Read the chosen version.", "protocol_version":version,
            })
            .to_string(),
        );
        let input = built.join(artifact);
        let (saved, live) = round_trip_with_rules(&files, &[input.as_os_str()], rules.as_os_str());
        assert_eq!(saved, live, "{artifact}");
        assert!(
            rule(&live, "version")["broken"].as_u64().unwrap() > 0,
            "{artifact}: {live}"
        );

        let cbom: Value =
            serde_json::from_slice(&fs::read(files.0.join("saved.cdx.json")).unwrap()).unwrap();
        let facts = cbom["components"]
            .as_array()
            .unwrap()
            .iter()
            .any(|component| {
                component["properties"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .any(|property| {
                        if property["name"] != "oyzu-cbom:occurrence-versions" {
                            return false;
                        }
                        let fact: Value =
                            serde_json::from_str(property["value"].as_str().unwrap()).unwrap();
                        let index = fact["occurrence"].as_u64().unwrap() as usize;
                        component["evidence"]["occurrences"][index]["symbol"] == setter
                            && fact["versions"][field] == json!([version])
                    })
            });
        assert!(facts, "{artifact}: {setter}");
    }
}

#[test]
fn tls_names_in_exclusions_and_other_expressions_do_not_break_rules() {
    let files = Files::new("tls-exclusions");
    for (name, source) in [
        (
            "options.py",
            "import ssl\nc = ssl.SSLContext(ssl.PROTOCOL_TLS)\nc.options |= ssl.OP_NO_TLSv1\n",
        ),
        (
            "options.c",
            "#include <openssl/ssl.h>\nvoid f(SSL_CTX *c) { SSL_CTX_set_options(c, SSL_OP_NO_TLSv1); }\n",
        ),
        ("httpd.conf", "SSLProtocol all -TLSv1\n"),
        (
            "Mask.cs",
            "using System.Net.Security;\nusing System.Security.Authentication;\nclass Mask { void Configure(SslClientAuthenticationOptions o, SslProtocols flags) { o.EnabledSslProtocols = flags & ~SslProtocols.Tls; } }\n",
        ),
        (
            "Compare.cs",
            "using System.Security.Authentication;\nclass Compare { bool IsOld(SslProtocols p) { if (p == SslProtocols.Tls) return true; return false; } }\n",
        ),
        (
            "Log.java",
            "class Log { void f() { System.out.println(\"TLSv1\"); } }\n",
        ),
        (
            "java.security",
            "jdk.tls.disabledAlgorithms=TLSv1, TLSv1.1\n",
        ),
    ] {
        let path = files.write(name, source);
        let (saved, live) = round_trip(&files, &["--source".as_ref(), path.as_os_str()]);
        assert_eq!(saved, live, "{name}");
        for id in ["tls10", "tls11"] {
            assert_eq!(rule(&live, id)["broken"], 0, "{name}: {live}");
        }
    }
}

#[test]
fn unread_tls_settings_remain_open() {
    let files = Files::new("tls-shared-places");
    for (name, source, kept) in [
        (
            "Shared.java",
            "import javax.net.ssl.SSLSocket;\nclass Shared { void configure(SSLSocket s, String[] defaults) { s.setEnabledProtocols(new String[]{\"TLSv1.2\"}); s.setEnabledProtocols(defaults); } }\n",
            0,
        ),
        (
            "shared.py",
            "import ssl\ndef configure(use_default, version):\n    return ssl.SSLContext(version) if use_default else ssl.SSLContext(ssl.PROTOCOL_TLSv1_2)\n",
            0,
        ),
        (
            "shared.c",
            "#include <openssl/ssl.h>\nvoid configure(SSL_CTX *c, int fallback) { SSL_CTX_set_min_proto_version(c, TLS1_2_VERSION); SSL_CTX_set_min_proto_version(c, fallback); }\n",
            1,
        ),
        (
            "haproxy.cfg",
            "frontend f\n    bind :443 ssl ssl-min-ver TLSv1.2 ssl-min-ver \"${VERSION}\"\n",
            0,
        ),
        (
            "Shared.cs",
            "using System.Net.Security;\nusing System.Security.Authentication;\nclass Shared { void Configure(SslClientAuthenticationOptions o, SslProtocols p) { o.EnabledSslProtocols = SslProtocols.Tls12; o.EnabledSslProtocols = p; } }\n",
            0,
        ),
    ] {
        let input = files.write(name, source);
        let (saved, live) = round_trip(&files, &["--source".as_ref(), input.as_os_str()]);
        assert_eq!(saved, live, "{name}");
        let row = rule(&live, "tls10");
        assert_eq!(row["kept"], kept, "{name}: {row}");
        assert!(row["unknown"].as_u64().unwrap() > 0, "{name}: {row}");
    }
}

#[test]
fn saved_tls_facts_keep_named_allowances_at_an_open_place() {
    for version in [json!({"list":["TLS 1.0"]}), json!({"min":"TLS 1.0"})] {
        for pair in [
            [version.clone(), json!({"open":true})],
            [json!({"open":true}), version],
        ] {
            let mut input = bill(protocol(None, None));
            input["components"][0]["properties"] = json!(pair.map(|versions| json!({
                "name":"oyzu-cbom:occurrence-versions",
                "value":json!({"occurrence":0,"versions":versions}).to_string(),
            })));
            let report = saved_report(input);
            assert_eq!(rule(&report, "tls10")["broken"], 1, "{report}");
            assert_eq!(rule(&report, "tls11")["unknown"], 1, "{report}");
        }
    }
}

#[test]
fn the_tls_occurrence_limit_keeps_an_example_for_each_version() {
    let files = Files::new("tls-occurrence-limit");
    let mut source = "import ssl\n".to_owned();
    source.push_str(&"ssl.SSLContext(ssl.PROTOCOL_TLSv1_2)\n".repeat(40));
    source.push_str("ssl.SSLContext(ssl.PROTOCOL_TLSv1)\n");
    let input = files.write("contexts.py", source);
    let (saved, live) = round_trip(&files, &["--source".as_ref(), input.as_os_str()]);
    assert_eq!(saved, live);
    let tls10 = rule(&live, "tls10");
    assert_eq!(tls10["broken"], 1, "{live}");
    assert!(
        tls10["broken_at"][0]
            .as_str()
            .unwrap()
            .ends_with("contexts.py:42"),
        "{tls10}"
    );
    let cbom: Value =
        serde_json::from_slice(&fs::read(files.0.join("saved.cdx.json")).unwrap()).unwrap();
    let tls = cbom["components"]
        .as_array()
        .unwrap()
        .iter()
        .find(|asset| asset["name"] == "TLS")
        .unwrap();
    let visible = tls["evidence"]["occurrences"].as_array().unwrap();
    assert_eq!(visible.len(), 20);
    assert!(
        visible.iter().any(|place| place["line"] == 42),
        "{visible:?}"
    );
}

#[test]
fn shared_tls_lists_keep_each_named_version() {
    let files = Files::new("tls-list-allowances");
    for (name, source, kept) in [
        (
            "nginx.conf",
            "server {\n ssl_protocols TLSv1;\n ssl_protocols TLSv1.2;\n}\n",
            1,
        ),
        (
            "Lists.java",
            "import javax.net.ssl.SSLSocket;\nclass Lists { void configure(SSLSocket s) { s.setEnabledProtocols(new String[]{\"TLSv1.2\"}); s.setEnabledProtocols(new String[]{\"TLSv1\"}); } }\n",
            0,
        ),
        (
            "lists.py",
            "import ssl\ndef configure(b):\n    return ssl.SSLContext(ssl.PROTOCOL_TLSv1_2) if b else ssl.SSLContext(ssl.PROTOCOL_TLSv1)\n",
            0,
        ),
    ] {
        let input = files.write(name, source);
        let (saved, live) = round_trip(&files, &["--source".as_ref(), input.as_os_str()]);
        assert_eq!(saved, live, "{name}");
        assert_eq!(rule(&live, "tls10")["broken"], 1, "{name}: {live}");
        assert_eq!(rule(&live, "tls10")["kept"], 0, "{name}: {live}");
        assert_eq!(rule(&live, "tls11")["kept"], kept, "{name}: {live}");
    }
}

#[test]
fn templated_haproxy_options_leave_tls_versions_open() {
    let files = Files::new("haproxy-protocol-template");
    let input = files.write(
        "haproxy.cfg",
        "frontend f\n  bind :443 ssl force-tlsv12 \"${EXTRA}\"\n",
    );
    let rule_file = files.write(
        "tls.jsonl",
        concat!(
            "{\"id\":\"tls10\",\"because\":\"Check TLS 1.0\",\"protocol_version\":\"TLS 1.0\"}\n",
            "{\"id\":\"tls12\",\"because\":\"Check TLS 1.2\",\"protocol_version\":\"TLS 1.2\"}\n",
        ),
    );
    let (saved, live) = round_trip_with_rules(&files, &[input.as_os_str()], rule_file.as_os_str());
    assert_eq!(saved, live);
    let tls10 = rule(&live, "tls10");
    assert_eq!(tls10["kept"], 0, "{live}");
    assert_eq!(tls10["unknown"], 1, "{live}");
    assert!(
        tls10["unknown_at"][0]
            .as_str()
            .unwrap()
            .ends_with("haproxy.cfg:2"),
        "{live}"
    );
    let tls12 = rule(&live, "tls12");
    assert_eq!(tls12["broken"], 0, "{live}");
    assert_eq!(tls12["kept"], 0, "{live}");
    assert_eq!(tls12["unknown"], 1, "{live}");
    assert!(
        tls12["unknown_at"][0]
            .as_str()
            .unwrap()
            .ends_with("haproxy.cfg:2"),
        "{live}"
    );
}

#[test]
fn dotnet_runtime_protocol_values_are_reported_as_open() {
    let files = Files::new("dotnet-open-versions");
    for expression in [
        "o.EnabledSslProtocols = p;",
        "o.EnabledSslProtocols |= SslProtocols.Tls;",
        "var v = SslProtocols.Tls; for (int i = 0; i != 3; i++) { o.EnabledSslProtocols = v; v = p; }",
    ] {
        let input = files.write("Options.cs", format!("using System.Net.Security;\nusing System.Security.Authentication;\nclass Options {{ void Configure(SslClientAuthenticationOptions o, SslProtocols p) {{ {expression} }} }}\n"));
        let (saved, live) = round_trip(&files, &["--source".as_ref(), input.as_os_str()]);
        assert_eq!(saved, live);
        let row = rule(&live, "tls10");
        assert_eq!(row["broken"], 0, "{expression}: {live}");
        assert_eq!(row["kept"], 0, "{expression}: {live}");
        let cbom = fs::read_to_string(files.0.join("saved.cdx.json")).unwrap();
        assert!(
            cbom.contains("sets .NET TLS protocols that could not be read"),
            "{expression}: {cbom}"
        );
    }
}

#[test]
fn ssl_stream_authentication_reads_its_protocol_argument() {
    let files = Files::new("ssl-stream-versions");
    let input = files.write(
        "Stream.cs",
        r#"using System.Net.Security;
using System.Security.Authentication;
class Stream {
    void Configure(SslStream s) {
        s.AuthenticateAsClient("example.com", null, SslProtocols.Tls, true);
        s.AuthenticateAsClientAsync("example.com", null, SslProtocols.Tls, true);
        s.AuthenticateAsServer(null, false, SslProtocols.Tls, true);
        s.AuthenticateAsServerAsync(null, false, SslProtocols.Tls, true);
    }
}"#,
    );
    let (saved, live) = round_trip(&files, &["--source".as_ref(), input.as_os_str()]);
    assert_eq!(saved, live);
    assert_eq!(rule(&live, "tls10")["broken"], 4, "{live}");
}

#[test]
fn openssl_version_specific_methods_give_the_whole_list() {
    let files = Files::new("openssl-legacy-versions");
    for (prefix, version) in [
        ("SSLv2", "SSL 2.0"),
        ("SSLv3", "SSL 3.0"),
        ("DTLSv1", "DTLS 1.0"),
        ("DTLSv1_2", "DTLS 1.2"),
    ] {
        let source = ["method", "client_method", "server_method"]
            .map(|end| format!("const SSL_METHOD *a_{end}(void) {{ return {prefix}_{end}(); }}\n"))
            .concat();
        let input = files.write("legacy.c", format!("#include <openssl/ssl.h>\n{source}"));
        let rules = files.write(
            "legacy.jsonl",
            format!(
                "{}\n{}\n",
                json!({"id":"version","because":"Read the chosen method.","protocol_version":version}),
                json!({"id":"other","because":"Check a version outside the list.","protocol_version":"TLS 1.3"})
            ),
        );
        let (saved, live) = round_trip_with_rules(
            &files,
            &["--source".as_ref(), input.as_os_str()],
            rules.as_os_str(),
        );
        assert_eq!(saved, live);
        assert_eq!(rule(&live, "version")["broken"], 3, "{prefix}: {live}");
        assert_eq!(rule(&live, "version")["unknown"], 0, "{prefix}: {live}");
        assert_eq!(rule(&live, "other")["kept"], 3, "{prefix}: {live}");
    }
}

#[test]
fn apache_protocol_edits_can_produce_a_complete_list() {
    let files = Files::new("apache-complete-protocols");
    for expression in ["-all +TLSv1.2", "+TLSv1.2", "all TLSv1.2"] {
        let input = files.write("httpd.conf", format!("SSLProtocol {expression}\n"));
        let (saved, live) = round_trip(&files, &[input.as_os_str()]);
        assert_eq!(saved, live);
        assert_eq!(rule(&live, "tls10")["kept"], 1, "{expression}: {live}");
    }
}

#[test]
fn flexible_tls_settings_leave_versions_open() {
    let files = Files::new("flexible-tls");
    for (name, source) in [
        (
            "generic.py",
            "import ssl\nc = ssl.SSLContext(ssl.PROTOCOL_TLS)\n",
        ),
        (
            "client.py",
            "import ssl\nc = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)\n",
        ),
        (
            "generic.c",
            "#include <openssl/ssl.h>\nSSL_CTX *context(void) { return SSL_CTX_new(TLS_method()); }\n",
        ),
        (
            "compat.c",
            "#include <openssl/ssl.h>\nSSL_CTX *context(void) { return SSL_CTX_new(SSLv23_method()); }\n",
        ),
        (
            "Default.cs",
            "using System.Net.Security;\nusing System.Security.Authentication;\nclass Default { void Configure(SslClientAuthenticationOptions o) { o.EnabledSslProtocols = SslProtocols.None; } }\n",
        ),
        ("httpd.conf", "SSLProtocol all\n"),
    ] {
        let path = files.write(name, source);
        let (saved, live) = round_trip(&files, &["--source".as_ref(), path.as_os_str()]);
        assert_eq!(saved, live, "{name}");
        let row = rule(&live, "tls10");
        assert_eq!(row["broken"], 0, "{name}: {row}");
        assert_eq!(row["kept"], 0, "{name}: {row}");
        assert!(row["unknown"].as_u64().unwrap() > 0, "{name}: {row}");
    }
}

#[test]
fn saved_tls_lists_keep_allowances_and_conflicting_bounds_stay_open() {
    let allowed = json!({"named":["TLS 1.0"]});
    for (other, broken) in [
        (None, 1),
        (Some(json!({"max":"TLS 1.3"})), 1),
        (Some(json!({"list":["TLS 1.2"]})), 1),
        (Some(json!({"min":"TLS 1.2"})), 1),
    ] {
        let mut input = bill(protocol(None, None));
        let properties: Vec<_> = std::iter::once(allowed.clone())
            .chain(other)
            .map(|versions| {
                json!({"name":"oyzu-cbom:occurrence-versions",
                       "value":json!({"occurrence":0,"versions":versions}).to_string()})
            })
            .collect();
        input["components"][0]["properties"] = json!(properties);
        let report = saved_report(input);
        let row = rule(&report, "tls10");
        assert_eq!(row["broken"], broken, "{row}");
        assert_eq!(row["kept"], 0, "{row}");
        assert_eq!(row["unknown"], 1 - broken, "{row}");
        let row = rule(&report, "tls11");
        assert_eq!(row["unknown"], 1, "{row}");
    }
}

#[test]
fn same_line_tls_findings_keep_their_rule_and_location() {
    let files = Files::new("same-line-tls");
    for (name, contents, line, version_kind) in [
        (
            "options.js",
            "const tls = require('node:tls');\ntls.connect({minVersion: 'TLSv1'}); tls.connect({minVersion: 'TLSv1.1'});\n",
            2,
            "min",
        ),
        (
            "options.c",
            "#include <openssl/ssl.h>\nvoid configure(SSL_CTX *a, SSL_CTX *b) {\n    SSL_CTX_set_min_proto_version(a, TLS1_VERSION); SSL_CTX_set_min_proto_version(b, TLS1_1_VERSION);\n}\n",
            3,
            "min",
        ),
        (
            "nginx.conf",
            "http {\n    server { ssl_protocols TLSv1; } server { ssl_protocols TLSv1.1; }\n}\n",
            2,
            "list",
        ),
    ] {
        let input = files.write(name, contents);
        let output = program()
            .args(["scan", "--rules", "broken-today", "--format", "sarif"])
            .arg(input)
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(3), "{name}: {output:?}");
        let sarif: Value = serde_json::from_slice(&output.stdout).unwrap();
        let errors: Vec<_> = sarif["runs"][0]["results"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|result| result["level"] == "error")
            .collect();
        assert_eq!(errors.len(), 2, "{name}: {sarif}");
        for (id, version) in [("tls10", "TLS 1.0"), ("tls11", "TLS 1.1")] {
            let result = errors
                .iter()
                .find(|result| result["properties"]["brokenRule"] == id)
                .unwrap_or_else(|| panic!("{name}: {id} missing in {sarif}"));
            let properties = &result["properties"];
            let expected = if version_kind == "list" {
                json!([version])
            } else {
                json!(version)
            };
            assert_eq!(properties["tls_versions"][version_kind], expected, "{name}: {result}");
            let location = &result["locations"][0]["physicalLocation"];
            assert_eq!(location["region"]["startLine"], line, "{name}: {result}");
            assert!(location["artifactLocation"]["uri"].as_str().unwrap().ends_with(name), "{result}");
        }
    }
}

#[test]
fn saved_version_facts_combine_in_every_order() {
    let facts = [
        json!({"list":["TLS 1.0"]}),
        json!({"min":"TLS 1.2"}),
        json!({"open":true}),
    ];
    for order in [
        [0, 1, 2],
        [0, 2, 1],
        [1, 0, 2],
        [1, 2, 0],
        [2, 0, 1],
        [2, 1, 0],
    ] {
        let mut asset = protocol(None, None);
        asset["properties"] = json!(order.map(|index| json!({
            "name":"oyzu-cbom:occurrence-versions",
            "value":json!({"occurrence":0,"versions":facts[index]}).to_string()
        })));
        let report = saved_report(bill(asset));
        assert_eq!(rule(&report, "tls10")["broken"], 1, "{report}");
        assert_eq!(rule(&report, "tls11")["unknown"], 1, "{report}");
    }
}

#[test]
fn saved_version_conflicts_leave_other_facts_available() {
    let mut asset = protocol(None, None);
    let hidden = json!({
        "location":"hidden","versions":{"conflict":true},"certificate_check":"off","ships":"yes"
    });
    asset["properties"].as_array_mut().unwrap().extend([
        json!({"name":"oyzu-cbom:occurrence-versions",
            "value":json!({"occurrence":0,"versions":{"conflict":true}}).to_string()}),
        json!({"name":"oyzu-cbom:occurrence-certificate-check",
            "value":json!({"occurrence":0,"value":"off"}).to_string()}),
        json!({"name":"oyzu-cbom:occurrence-ships",
            "value":json!({"occurrence":0,"value":"yes"}).to_string()}),
        json!({"name":"oyzu-cbom:occurrences","value":"2 in 1 file, 1 listed"}),
        json!({"name":"oyzu-cbom:retained-evidence",
            "value":json!({"prefix":"","places":{(hidden.to_string()):1}}).to_string()}),
    ]);
    let rules = oyzu_cbom::rules::Rules::parse(
        br#"{"id":"check","because":"Check this fact","certificate_check":"off"}
{"id":"shipped-check","because":"Check shipped settings","certificate_check":"off","ships":"yes"}
{"id":"version","because":"Check configured versions","protocol_version":"TLS 1.0"}"#,
    )
    .unwrap();
    let report = serde_json::to_value(
        rules
            .check_bytes(bill(asset).to_string().as_bytes(), false)
            .unwrap(),
    )
    .unwrap();
    assert_eq!(rule(&report, "check")["broken"], 2, "{report}");
    assert_eq!(rule(&report, "shipped-check")["broken"], 2, "{report}");
    assert_eq!(rule(&report, "version")["unknown"], 2, "{report}");
}

#[test]
fn third_party_algorithm_names_require_a_certain_mapping() {
    let input: Value = serde_json::from_str(include_str!("made/rules/kit.json")).unwrap();
    let report = saved_report(input);
    for id in ["sha1-signature", "3des"] {
        assert_eq!(rule(&report, id)["broken"], 1, "{report}");
    }
    assert_eq!(rule(&report, "rc4")["broken"], 2, "{report}");
    for name in ["unknown-algorithm", "", "RSA1024", "DES56"] {
        let report = saved_report(bill(algorithm(
            name,
            json!({
                "primitive":"block-cipher","algorithmFamily":"DES","parameterSetIdentifier":"1024"
            }),
        )));
        for id in [
            "md5-signature",
            "sha1-signature",
            "rc4",
            "des",
            "3des",
            "short-rsa",
            "short-dh",
        ] {
            assert_eq!(rule(&report, id)["unknown"], 1, "{name:?} {report}");
        }
    }
    for (name, id) in [
        ("sha1WithRsa", "sha1-signature"),
        ("desEDE", "3des"),
        ("arcfour", "rc4"),
    ] {
        let report = saved_report(bill(algorithm(name, json!({}))));
        assert_eq!(rule(&report, id)["broken"], 1, "{name} {report}");
    }
}

#[test]
fn openssl_header_identifies_a_tls_maximum() {
    let files = Files::new("openssl-tls-max");
    let path = files.write("max.c", "#include <openssl/ssl.h>\nvoid set(SSL_CTX *ctx) {\n    SSL_CTX_set_max_proto_version(ctx, TLS1_2_VERSION);\n}\n");
    let output = program().arg("scan").arg(path).output().unwrap();
    assert!(output.status.success(), "{output:?}");
    let rules = oyzu_cbom::rules::Rules::parse(
        br#"{"id":"new","because":"Check the explicit upper bound","protocol_version":"TLS 1.3"}"#,
    )
    .unwrap();
    let report = serde_json::to_value(rules.check_bytes(&output.stdout, false).unwrap()).unwrap();
    assert_eq!(rule(&report, "new")["kept"], 1, "{report}");
}

#[test]
fn one_tls_bound_leaves_the_unbounded_side_open() {
    let rules = oyzu_cbom::rules::Rules::parse(
        br#"{"id":"low","because":"Check TLS 1.1","protocol_version":"TLS 1.1"}
{"id":"endpoint","because":"Check TLS 1.2","protocol_version":"TLS 1.2"}
{"id":"high","because":"Check TLS 1.3","protocol_version":"TLS 1.3"}"#,
    )
    .unwrap();
    for (versions, low, high) in [
        (json!({"min":"TLS 1.2"}), "kept", "unknown"),
        (json!({"max":"TLS 1.2"}), "unknown", "kept"),
    ] {
        let mut asset = protocol(None, None);
        let facts = json!({"occurrence":0,"versions":versions});
        asset["properties"] =
            json!([{"name":"oyzu-cbom:occurrence-versions","value":facts.to_string()}]);
        let report = rules
            .check_bytes(bill(asset).to_string().as_bytes(), false)
            .unwrap();
        let report = serde_json::to_value(report).unwrap();
        assert_eq!(rule(&report, "low")[low], 1, "{report}");
        assert_eq!(rule(&report, "endpoint")["broken"], 1, "{report}");
        assert_eq!(rule(&report, "high")[high], 1, "{report}");
    }
}

#[test]
fn pbes1_names_the_cipher_and_hash_when_the_scheme_identifies_them() {
    let files = Files::new("pbes1");
    let java = files.write(
        "Password.java",
        r#"import javax.crypto.Cipher;
class Password {
    Object cipher() throws Exception { return Cipher.getInstance("PBEWithMD5AndDES"); }
}"#,
    );
    let (saved, live) = round_trip(&files, &["--source".as_ref(), java.as_os_str()]);
    for report in [saved, live] {
        assert_eq!(rule(&report, "des")["broken"], 1, "{report}");
        assert_eq!(rule(&report, "md5-signature")["broken"], 0, "{report}");
    }
    let report = saved_report(bill(algorithm("PBES1", json!({"primitive":"other"}))));
    for id in ["des", "3des", "rc4"] {
        assert_eq!(rule(&report, id)["unknown"], 1, "{report}");
    }
}

#[test]
fn java_padding_belongs_to_the_cipher() {
    let files = Files::new("java-padding");
    let input = files.write(
        "Ciphers.java",
        r#"import javax.crypto.Cipher;
class Ciphers {
    Object rsa() throws Exception { return Cipher.getInstance("RSA/ECB/NoPadding"); }
    Object pbe() throws Exception { return Cipher.getInstance("PBEWithMD5AndDES/CBC/PKCS5Padding"); }
}"#,
    );
    let output = program()
        .args(["scan", "--source"])
        .arg(input)
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    let document: Value = serde_json::from_slice(&output.stdout).unwrap();
    let properties = |name| {
        &document["components"]
            .as_array()
            .unwrap()
            .iter()
            .find(|asset| asset["name"] == name)
            .unwrap_or_else(|| panic!("{name} missing: {document}"))["cryptoProperties"]
            ["algorithmProperties"]
    };
    assert_eq!(properties("RSA")["padding"], "raw");
    assert_eq!(properties("DES-CBC")["padding"], "pkcs7");
    assert!(properties("MD5").get("padding").is_none(), "{document}");
}

#[test]
fn pkcs8_names_3des_and_sha1_without_claiming_a_signature() {
    let files = Files::new("pbes1-pkcs8");
    // pbeWithSHAAnd3-KeyTripleDES-CBC (RFC 7292, C), and zeros where a key would be.
    let mut key = vec![0x30, 0x40, 0x30, 0x1c, 0x06, 0x0a];
    key.extend(b"\x2a\x86\x48\x86\xf7\x0d\x01\x0c\x01\x03");
    key.extend(b"\x30\x0e\x04\x08saltsalt\x02\x02\x08\x00\x04\x20");
    key.extend([0; 32]);
    let input = files.0.join("key.der");
    fs::write(&input, key).unwrap();
    let (saved, live) = round_trip(&files, &[input.as_os_str()]);
    for report in [saved, live] {
        assert_eq!(rule(&report, "3des")["broken"], 1, "{report}");
        assert_eq!(rule(&report, "sha1-signature")["broken"], 0, "{report}");
    }
    let document: Value =
        serde_json::from_slice(&fs::read(files.0.join("saved.cdx.json")).unwrap()).unwrap();
    assert!(
        document["components"]
            .as_array()
            .unwrap()
            .iter()
            .any(|one| one["name"] == "SHA-1"),
        "{document}"
    );
}

#[test]
fn pkcs8_records_an_encrypted_key_with_an_unrecognized_scheme() {
    let files = Files::new("pkcs8-encrypted");
    // An unlisted identifier in the PKCS #12 PBE arc, with an opaque payload.
    let input = files.write(
        "key.der",
        b"\x30\x12\x30\x0c\x06\x0a\x2a\x86\x48\x86\xf7\x0d\x01\x0c\x01\x7f\x04\x02\x00\x00",
    );
    let ran = program().arg("scan").arg(input).output().unwrap();
    assert!(ran.status.success(), "{ran:?}");
    let report: Value = serde_json::from_slice(&ran.stdout).unwrap();
    let components = report["components"].as_array().unwrap();
    assert!(
        components
            .iter()
            .any(|asset| asset["name"] == "Encrypted private key"),
        "{report}"
    );
    assert!(
        !components
            .iter()
            .any(|asset| asset["cryptoProperties"]["assetType"] == "algorithm"),
        "{report}"
    );
}

#[test]
fn openssl_mac_and_open_keys_do_not_prove_a_signature() {
    let files = Files::new("openssl-digest-sign");
    let mac = files.write("hmac.c", include_str!("made/rules/hmac.c"));
    let key = files.write(
        "key.c",
        r#"#include <openssl/evp.h>
void open(EVP_MD_CTX *c, EVP_PKEY *key) {
    EVP_DigestSignInit(c, NULL, EVP_sha1(), NULL, key);
}
void sign(EVP_MD_CTX *c) {
    EVP_DigestSignInit(c, NULL, EVP_sha1(), NULL,
        EVP_PKEY_Q_keygen(NULL, NULL, "RSA", 2048));
}"#,
    );
    let (saved, live) = round_trip(&files, &[mac.as_os_str(), key.as_os_str()]);
    for report in [saved, live] {
        let row = rule(&report, "sha1-signature");
        assert_eq!(row["broken"], 1, "{row}");
        assert!(
            row["broken_at"][0].as_str().unwrap().ends_with("key.c:6"),
            "{row}"
        );
        assert!(row["unknown_at"].to_string().contains("key.c:3"), "{row}");
    }
}

#[test]
fn export_can_exceed_the_gate_token_limit() {
    use oyzu_cbom::{cyclonedx, rules::Rules, sarif};
    let answer = json!({});
    let artifacts: Vec<_> = (0..110_000)
        .map(|_| cyclonedx::Artifact {
            name: "app",
            sha256: None,
            answer: &answer,
            is_source: false,
        })
        .collect();
    let rules = Rules::load("broken-today".as_ref()).unwrap();
    let document = cyclonedx::bill(&artifacts);
    let bytes = cyclonedx::encode(&document).unwrap();
    let sarif_error = rules
        .check_document_for_sarif(&document, false)
        .err()
        .unwrap();
    drop(document);
    let paths: Vec<_> = artifacts.iter().map(|artifact| (artifact, None)).collect();
    let log = sarif::log_with_rules(&paths, Some(&rules));
    assert!(
        format!("{log:?}") == format!("Err({sarif_error:?})"),
        "the public helper must return the evaluation error"
    );
    for error in [
        rules.check_bytes(&bytes, false).err().unwrap(),
        rules.scan(&artifacts, false).err().unwrap(),
        sarif_error,
    ] {
        assert!(error.contains("CBOM asks for too much work"), "{error}");
    }
}

#[test]
fn go_rsa_records_sign_and_verify_functions() {
    let files = Files::new("go-sign-functions");
    let go = files.write(
        "sign.go",
        r#"package app
import ("crypto"; "crypto/rand"; "crypto/rsa"; "crypto/sha1")
func sign(k *rsa.PrivateKey, d []byte) ([]byte, error) {
    h := sha1.Sum(d)
    return rsa.SignPKCS1v15(rand.Reader, k, crypto.SHA1, h[:])
}
func verify(k *rsa.PublicKey, d, s []byte) error {
    h := sha1.Sum(d)
    return rsa.VerifyPKCS1v15(k, crypto.SHA1, h[:], s)
}
"#,
    );
    let scan = program()
        .args(["scan", "--source"])
        .arg(go)
        .output()
        .unwrap();
    assert!(scan.status.success(), "{scan:?}");
    let document: Value = serde_json::from_slice(&scan.stdout).unwrap();
    let asset = document["components"]
        .as_array()
        .unwrap()
        .iter()
        .find(|asset| asset["name"] == "RSASSA-PKCS1")
        .unwrap_or_else(|| panic!("{document}"));
    assert_eq!(
        asset["cryptoProperties"]["algorithmProperties"]["cryptoFunctions"],
        json!(["sign", "verify"]),
        "{asset}"
    );
}

#[test]
fn every_builtin_row_is_open_without_any_facts() {
    let report = saved_report(bill(json!({"type":"cryptographic-asset"})));
    for row in report["rules"].as_array().unwrap() {
        assert_eq!(row["kept"], 0, "{row}");
        assert_eq!(row["unknown"], 1, "{row}");
    }
}

#[test]
fn a_partial_use_list_cannot_rule_out_an_unrecognized_use() {
    let rules = oyzu_cbom::rules::Rules::parse(
        br#"{"id":"signature","because":"Check signature use","algorithm":"RSA","use":"signature"}"#,
    )
    .unwrap();
    for (uses, answer) in [
        (json!(["cipher"]), "kept"),
        (json!(["cipher", "vendor-defined"]), "unknown"),
    ] {
        let mut asset = algorithm("RSA", json!({}));
        let facts = json!({"occurrence":0,"uses":uses});
        asset["properties"] =
            json!([{"name":"oyzu-cbom:occurrence-use","value":facts.to_string()}]);
        let report = rules
            .check_bytes(bill(asset).to_string().as_bytes(), false)
            .unwrap();
        assert_eq!(
            rule(&serde_json::to_value(report).unwrap(), "signature")[answer],
            1
        );
    }
}

#[test]
fn custom_rule_fields_stay_open_without_observations() {
    let fields = json!({
        "algorithm":"RSA", "family":"FFDH", "min_bits":2048, "min_level":112,
        "mode":"cbc", "curve":"P-256", "protocol_version":"TLS 1.1", "use":"signature",
        "evidence":"own-call", "ships":"yes", "certificate_check":"off", "path":"app"
    });
    let lines = fields
        .as_object()
        .unwrap()
        .iter()
        .map(|(field, value)| {
            let mut rule =
                json!({"id":field,"because":"Test a rule with no observation for its field"});
            rule[field] = value.clone();
            rule.to_string()
        })
        .collect::<Vec<_>>()
        .join("\n");
    let rules = oyzu_cbom::rules::Rules::parse(lines.as_bytes()).unwrap();
    let input = bill(json!({"type":"cryptographic-asset"}));
    let report = serde_json::to_value(
        rules
            .check_bytes(input.to_string().as_bytes(), false)
            .unwrap(),
    )
    .unwrap();
    for row in report["rules"].as_array().unwrap() {
        assert_eq!(row["kept"], 0, "{row}");
        assert_eq!(row["unknown"], 1, "{row}");
    }
}

#[test]
fn rules_require_objects_and_possible_sizes() {
    use oyzu_cbom::rules::Rules;
    for row in [
        r#"["r","reason","MD5"]"#,
        r#"{"id":"r","because":"reason","algorithm":"MD5","min_bits":128}"#,
    ] {
        let input = format!("\n{row}\n");
        let error = Rules::parse(input.as_bytes()).err().expect("invalid rule");
        assert!(error.starts_with("2:"), "{error}");
    }
}

#[test]
fn rule_paths_use_archive_boundaries() {
    let rules = oyzu_cbom::rules::Rules::parse(
        br#"{"id":"scope","because":"Limit the rule","algorithm":"MD5","path":"app"}"#,
    )
    .unwrap();
    for (path, status) in [("app!/one", 3), ("app/one", 3), ("app!other/one", 0)] {
        let mut asset = algorithm("MD5", json!({}));
        asset["evidence"]["occurrences"][0]["location"] = json!(path);
        assert_eq!(
            rules
                .check_bytes(bill(asset).to_string().as_bytes(), false)
                .unwrap()
                .status(),
            status
        );
    }
}

#[test]
fn path_scope_can_exclude_an_unknown_algorithm() {
    let rules = oyzu_cbom::rules::Rules::parse(
        br#"{"id":"scope","because":"Limit the rule","algorithm":"MD5","path":"app"}"#,
    )
    .unwrap();
    for (path, status) in [("elsewhere/part", 0), ("app/part", 4)] {
        let mut asset = algorithm("unlisted", json!({}));
        asset["evidence"]["occurrences"][0]["location"] = json!(path);
        let mut input = bill(json!({
            "type":"file", "name":"example",
            "properties":[{"name":"oyzu-cbom:coverage","value":"covered"}],
            "components":[asset]
        }));
        input["metadata"]["tools"]["components"] = json!([{"name":oyzu_cbom::TOOL}]);
        assert_eq!(
            rules
                .check_bytes(input.to_string().as_bytes(), true)
                .unwrap()
                .status(),
            status
        );
    }
}

#[test]
fn a_single_certificate_setting_answers_for_its_path() {
    let rules = oyzu_cbom::rules::Rules::parse(
        br#"{"id":"scope","because":"Check certificates here","certificate_check":"off","path":"app"}"#,
    )
    .unwrap();
    for (check, status) in [("on", 0), ("off", 3), ("hostname-off", 3)] {
        let input = bill(protocol(None, Some(check)));
        assert_eq!(
            rules
                .check_bytes(input.to_string().as_bytes(), false)
                .unwrap()
                .status(),
            status,
            "{check}"
        );
    }
}

#[test]
fn nginx_reports_explicit_certificate_verification() {
    let files = Files::new("nginx-verification");
    let input = files.write(
        "nginx.conf",
        "server {\n proxy_pass https://upstream;\n proxy_ssl_verify on;\n}\n",
    );
    let (saved, live) = round_trip(&files, &[input.as_os_str()]);
    for report in [saved, live] {
        assert_eq!(rule(&report, "certificate-check")["kept"], 1, "{report}");
    }
}

#[test]
fn check_rejects_a_directory() {
    let files = Files::new("directory-report");
    let rules = oyzu_cbom::rules::Rules::load("broken-today".as_ref()).unwrap();
    let error = rules
        .check(&files.0, false)
        .err()
        .expect("a directory is not a report");
    assert!(error.contains("expected a regular file"), "{error}");
}

#[test]
fn a_combined_certificate_setting_does_not_answer_for_a_place() {
    let mut asset = protocol(None, Some("on"));
    asset["evidence"]["occurrences"]
        .as_array_mut()
        .unwrap()
        .push(json!({"location":"app!/elsewhere","additionalContext":"config"}));
    let report = saved_report(bill(asset));
    let row = rule(&report, "certificate-check");
    assert_eq!(row["kept"], 0, "{row}");
    assert_eq!(row["unknown"], 2, "{row}");
}

#[test]
fn hash_security_declarations_are_per_call_in_every_report() {
    let files = Files::new("hash-declarations");
    let input = files.write("calls.py", "import hashlib\nhashlib.md5()\n");
    let scan = |format: &str| {
        let out = program()
            .args(["scan", "--format", format])
            .arg(&input)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        String::from_utf8(out.stdout).unwrap()
    };
    let old = files.write(
        "old.json",
        program().arg("scan").arg(&input).output().unwrap().stdout,
    );
    files.write(
        "calls.py",
        "import hashlib\nhashlib.md5(usedforsecurity=False)\n",
    );
    let new = files.write(
        "new.json",
        program().arg("scan").arg(&input).output().unwrap().stdout,
    );
    let diff = program()
        .args(["diff", "--format", "json"])
        .arg(&old)
        .arg(&new)
        .output()
        .unwrap();
    let report: Value = serde_json::from_slice(&diff.stdout).unwrap();
    let changes = report["changes"].as_array().unwrap();
    assert!(
        changes
            .iter()
            .any(|c| c["state"] == "new" && c["usedforsecurity"] == false),
        "{report}"
    );
    assert!(
        changes
            .iter()
            .any(|c| c["state"] == "gone" && c.get("usedforsecurity").is_none()),
        "{report}"
    );
    files.write(
        "calls.py",
        "import hashlib\nhashlib.md5(usedforsecurity=False)\nhashlib.md5()\n",
    );
    assert!(scan("text").contains("Author declares usedforsecurity=False at 1 listed place"));
    let sarif: Value = serde_json::from_str(&scan("sarif")).unwrap();
    let results = sarif["runs"][0]["results"].as_array().unwrap();
    assert_eq!(
        results
            .iter()
            .filter(|r| r["properties"]["usedforsecurity"] == false)
            .count(),
        1,
        "{sarif}"
    );
    let rules = files.write("calls.jsonl",r#"{"id":"declared","because":"Review the declaration.","algorithm":"MD5","declared_non_security":true}
{"id":"other","because":"Review other uses.","algorithm":"MD5","declared_non_security":false}"#);
    let bill = files.write(
        "saved.json",
        program().arg("scan").arg(&input).output().unwrap().stdout,
    );
    for (cmd, file) in [("scan", input), ("check", bill)] {
        let made = program()
            .args([cmd, "--format", "json", "--rules"])
            .arg(&rules)
            .arg(file)
            .output()
            .unwrap();
        assert_eq!(made.status.code(), Some(3), "{made:?}");
        let result: Value = serde_json::from_slice(&made.stdout).unwrap();
        for id in ["declared", "other"] {
            assert_eq!(rule(&result, id)["broken"], 1, "{result}");
        }
    }
}
