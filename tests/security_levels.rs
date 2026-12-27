//! The renderers are checked with isolated findings and with a built corpus artifact.

use oyzu_cbom::{
    crypto::Cryptography,
    cyclonedx::{self, Artifact},
    sarif,
    walk::{self, Limits},
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{fmt::Write as _, path::Path};

fn finding(name: &str, primitive: &str, family: Option<&str>, parameter: Option<&str>) -> Value {
    let mut out = json!({
        "kind": "algorithm", "name": name, "primitive": primitive, "seen": 1,
        "occurrences": [{"location": "sample", "symbol": "call", "evidence": "own-call", "line": 2}]
    });
    if let Some(family) = family {
        out["family"] = json!(family);
    }
    if let Some(parameter) = parameter {
        out["parameter"] = json!(parameter);
    }
    out
}

fn output(findings: &[Value]) -> (Value, Value) {
    let answer = json!({"findings": {"cryptography": findings}});
    let artifacts = [Artifact {
        name: "sample",
        sha256: None,
        is_source: false,
        answer: &answer,
    }];
    (cyclonedx::bill(&artifacts), sarif::log(&artifacts))
}

fn levels(properties: &Value) -> (Option<u64>, Option<u64>) {
    let read = |key: &str| {
        properties
            .get(key)
            .map(|value: &Value| value.as_u64().unwrap())
    };
    (
        read("classicalSecurityLevel"),
        read("nistQuantumSecurityLevel"),
    )
}

fn check(finding: Value, classical: Option<u64>, quantum: Option<u64>, oid: Option<&str>) {
    let (bill, log) = output(std::slice::from_ref(&finding));
    let crypto = &bill["components"][1]["cryptoProperties"];
    let name = &finding["name"];
    assert_eq!(
        levels(&crypto["algorithmProperties"]),
        (classical, quantum),
        "CycloneDX {name}"
    );
    assert_eq!(crypto.get("oid"), oid.map(Value::from).as_ref(), "{name}");

    let run = &log["runs"][0];
    let rule = &run["tool"]["driver"]["rules"][0];
    assert_eq!(
        levels(&rule["properties"]),
        (classical, quantum),
        "SARIF {name}"
    );
    assert_eq!(rule["properties"]["tags"], json!(["cryptography"]));
    assert_eq!(rule["defaultConfiguration"]["level"], "note");
    assert_eq!(run["results"][0]["level"], "note");
}

#[test]
fn a_planted_java_digest_has_levels_and_an_identifier() {
    let name = "planted.jar";
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/corpus/built")
        .join(name);
    let mut detector = Cryptography::new([]);
    let answer = walk::artifact(&path, name, &mut [&mut detector], Limits::default());
    let artifacts = [Artifact {
        name,
        sha256: None,
        is_source: false,
        answer: &answer,
    }];
    let bill = cyclonedx::bill(&artifacts);
    let digest = bill["components"]
        .as_array()
        .unwrap()
        .iter()
        .find(|component| component["name"] == "SHA-256")
        .unwrap();
    let crypto = &digest["cryptoProperties"];
    assert_eq!(levels(&crypto["algorithmProperties"]), (Some(128), Some(2)));
    assert_eq!(crypto["oid"], "2.16.840.1.101.3.4.2.1");
}

#[test]
fn published_levels_and_exact_identifiers_are_written() {
    let mut gcm = finding("AES-GCM-128", "ae", Some("AES"), Some("128"));
    gcm["mode"] = json!("gcm");
    check(gcm, Some(128), Some(1), Some("2.16.840.1.101.3.4.1.6"));
    check(
        finding("SHA-256", "hash", Some("SHA-2"), Some("256")),
        Some(128),
        Some(2),
        Some("2.16.840.1.101.3.4.2.1"),
    );
    check(
        finding("RSA-3072", "other", None, Some("3072")),
        Some(128),
        Some(0),
        None,
    );
    check(
        finding("ML-KEM-768", "kem", Some("ML-KEM"), Some("768")),
        None,
        Some(3),
        Some("2.16.840.1.101.3.4.4.2"),
    );
    check(
        finding("ML-DSA-44", "signature", Some("ML-DSA"), Some("44")),
        None,
        Some(2),
        Some("2.16.840.1.101.3.4.3.17"),
    );
    check(
        finding(
            "SLH-DSA-SHAKE-192f",
            "signature",
            Some("SLH-DSA"),
            Some("SHAKE-192f"),
        ),
        None,
        Some(3),
        Some("2.16.840.1.101.3.4.3.29"),
    );
}

#[test]
fn elliptic_curves_of_every_size_have_quantum_level_zero() {
    for (curve, classical) in [
        ("P-192", Some(80)),
        ("P-224", Some(112)),
        ("P-256", Some(128)),
        ("P-384", Some(192)),
        ("P-521", Some(256)),
        ("4096", None),
    ] {
        check(
            finding(
                &format!("ECDSA-{curve}"),
                "signature",
                Some("ECDSA"),
                Some(curve),
            ),
            classical,
            Some(0),
            None,
        );
    }
    check(
        finding("X448", "key-agree", Some("ECDH"), Some("X448")),
        Some(224),
        Some(0),
        Some("1.3.101.111"),
    );
    check(
        finding("EC-secp256k1", "other", None, Some("secp256k1")),
        Some(128),
        Some(0),
        Some("1.3.132.0.10"),
    );
    check(finding("EC", "other", None, None), None, Some(0), None);
    check(
        finding("SM2", "other", Some("SM2"), None),
        None,
        Some(0),
        None,
    );
}

#[test]
fn missing_parameters_do_not_supply_levels_or_identifiers() {
    check(finding("RSA", "other", None, None), None, Some(0), None);
    check(
        finding("DSA", "signature", Some("DSA"), None),
        None,
        Some(0),
        None,
    );
    check(
        finding("DH", "key-agree", Some("FFDH"), None),
        None,
        Some(0),
        None,
    );
    check(
        finding("AES-GCM", "ae", Some("AES"), None),
        None,
        None,
        None,
    );
    check(
        finding("AES-CTR-128", "block-cipher", Some("AES"), Some("128")),
        Some(128),
        Some(1),
        None,
    );
    check(
        finding("SLH-DSA", "signature", Some("SLH-DSA"), None),
        None,
        None,
        None,
    );
    check(
        finding("Unlisted-256", "hash", None, Some("256")),
        None,
        None,
        None,
    );
}

#[test]
fn output_stays_deterministic_and_keeps_its_existing_bytes() {
    let mut gcm = finding("AES-GCM-128", "ae", Some("AES"), Some("128"));
    gcm["mode"] = json!("gcm");
    gcm["functions"] = json!(["encrypt"]);
    let findings = [gcm];
    let (mut bill, log) = output(&findings);
    let repeated = output(&findings);
    assert_eq!(bill.to_string(), repeated.0.to_string());
    assert_eq!(log.to_string(), repeated.1.to_string());

    let component = &mut bill["components"][1];
    let crypto = &mut component["cryptoProperties"];
    crypto.as_object_mut().unwrap().remove("oid");
    let algorithm = crypto["algorithmProperties"].as_object_mut().unwrap();
    algorithm.remove("classicalSecurityLevel");
    algorithm.remove("nistQuantumSecurityLevel");
    let before = json!({
        "type": "cryptographic-asset", "name": "AES-GCM-128", "bom-ref": "crypto:algorithm:aes-gcm-128",
        "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {
            "primitive": "ae", "algorithmFamily": "AES", "parameterSetIdentifier": "128", "mode": "gcm",
            "cryptoFunctions": ["encrypt"]
        }},
        "evidence": {"occurrences": [{"location": "sample", "symbol": "call", "line": 2,
            "additionalContext": "own-call"}]},
        "properties": [{"name": "oyzu-cbom:evidence", "value": "own-call"}]
    });
    assert_eq!(component.to_string(), before.to_string());
    let serial = bill
        .as_object_mut()
        .unwrap()
        .remove("serialNumber")
        .unwrap();
    let mut digest = String::new();
    for byte in Sha256::digest(bill.to_string().as_bytes()) {
        write!(digest, "{byte:02x}").unwrap();
    }
    let expected = format!(
        "urn:uuid:{}-{}-8{}-a{}-{}",
        &digest[..8],
        &digest[8..12],
        &digest[13..16],
        &digest[17..20],
        &digest[20..32]
    );
    assert_eq!(serial, expected);
}
