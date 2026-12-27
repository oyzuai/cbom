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
fn configured_slh_dsa_sets_have_the_published_levels_and_identifiers() {
    for (hash, first_oid) in [("SHA2", 20), ("SHAKE", 26)] {
        for (index, (bits, shape, level)) in [
            (128, 's', 1),
            (128, 'f', 1),
            (192, 's', 3),
            (192, 'f', 3),
            (256, 's', 5),
            (256, 'f', 5),
        ]
        .into_iter()
        .enumerate()
        {
            let name = format!("SLH-DSA-{hash}-{bits}{shape}");
            let alias = name.to_ascii_lowercase().replace('-', "_");
            let text = format!("signature: {alias}\n");
            let mut detector = Cryptography::new([]);
            let answer = walk::bytes(
                text.as_bytes(),
                "settings.yaml",
                &mut [&mut detector],
                Limits::default(),
            );
            let algorithms = answer["findings"]["cryptography"].as_array().unwrap();
            assert_eq!(algorithms.len(), 1, "{answer}");
            assert_eq!(algorithms[0]["name"], name);
            assert_eq!(algorithms[0]["occurrences"][0]["evidence"], "config");
            let oid = format!("2.16.840.1.101.3.4.3.{}", first_oid + index);
            check(algorithms[0].clone(), None, Some(level), Some(&oid));
        }
    }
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
fn published_weak_variants_have_quantum_level_zero() {
    for (name, classical, oid) in [
        ("MD2", None, "1.2.840.113549.2.2"),
        ("MD4", None, "1.2.840.113549.2.4"),
        ("MD5", None, "1.2.840.113549.2.5"),
        ("SHA-1", None, "1.3.14.3.2.26"),
        ("SHA-224", Some(112), "2.16.840.1.101.3.4.2.4"),
        ("SHA-512/224", Some(112), "2.16.840.1.101.3.4.2.5"),
        ("SHA3-224", Some(112), "2.16.840.1.101.3.4.2.7"),
    ] {
        check(
            finding(name, "hash", None, None),
            classical,
            Some(0),
            Some(oid),
        );
    }
    check(
        finding("DES", "block-cipher", Some("DES"), None),
        Some(56),
        Some(0),
        None,
    );
    for parameter in [None, Some("112"), Some("168"), Some("2-key"), Some("3-key")] {
        let name = parameter.map_or_else(|| "3DES".to_owned(), |p| format!("3DES-{p}"));
        check(
            finding(&name, "block-cipher", Some("3DES"), parameter),
            None,
            Some(0),
            None,
        );
    }
}

#[test]
fn larger_rsa_moduli_have_published_levels() {
    for (parameter, bits) in [("4096", 152), ("6144", 176), ("8192", 200)] {
        check(
            finding(&format!("RSA-{parameter}"), "other", None, Some(parameter)),
            Some(bits),
            Some(0),
            None,
        );
    }
}

#[test]
fn named_finite_field_groups_have_levels_and_bare_moduli_do_not() {
    for (group, bits) in [
        ("ffdhe2048", 112),
        ("ffdhe3072", 128),
        ("ffdhe4096", 152),
        ("ffdhe6144", 176),
        ("ffdhe8192", 200),
    ] {
        check(
            finding(
                &format!("DH-{group}"),
                "key-agree",
                Some("FFDH"),
                Some(group),
            ),
            Some(bits),
            Some(0),
            None,
        );
    }
    check(
        finding("DH-4096", "key-agree", Some("FFDH"), Some("4096")),
        None,
        Some(0),
        None,
    );
}

#[test]
fn explicit_configuration_keeps_the_group_and_digest_variant() {
    let name = "openssl.cnf";
    let text = include_str!("corpus/src/settings/openssl/openssl.cnf")
        .replace("X25519:P-521", "ffdhe4096")
        .replace("default_md = sha384", "default_md = blake2b-256");
    let mut detector = Cryptography::new([]);
    let answer = walk::bytes(
        text.as_bytes(),
        name,
        &mut [&mut detector],
        Limits::default(),
    );
    let findings = answer["findings"]["cryptography"].as_array().unwrap();
    assert!(findings
        .iter()
        .any(|one| one["name"] == "TLS" && one["groups"] == json!(["ffdhe4096"])));
    let (bill, _) = output(findings);
    let components = bill["components"].as_array().unwrap();
    for (name, classical, quantum) in [("DH-ffdhe4096", 152, Some(0)), ("BLAKE2b-256", 128, None)] {
        let component = components
            .iter()
            .find(|one| one["name"] == name)
            .unwrap_or_else(|| panic!("missing {name}"));
        assert_eq!(
            levels(&component["cryptoProperties"]["algorithmProperties"]),
            (Some(classical), quantum),
        );
    }
}

#[test]
fn cfb_has_key_strengths_without_a_variant_identifier() {
    let mut cfb = finding("AES-CFB-128", "block-cipher", Some("AES"), Some("128"));
    cfb["mode"] = json!("cfb");
    check(cfb, Some(128), Some(1), None);
}

#[test]
fn named_blake2_variants_have_published_collision_strengths() {
    for (name, bits, quantum, oid) in [
        ("BLAKE2b-160", 80, Some(0), "1.3.6.1.4.1.1722.12.2.1.5"),
        ("BLAKE2b-256", 128, None, "1.3.6.1.4.1.1722.12.2.1.8"),
        ("BLAKE2s-224", 112, Some(0), "1.3.6.1.4.1.1722.12.2.2.7"),
    ] {
        check(
            finding(name, "hash", Some("BLAKE2"), None),
            Some(bits),
            quantum,
            Some(oid),
        );
    }
}

#[test]
fn the_chacha20_cipher_has_its_published_classical_strength() {
    check(
        finding("ChaCha20", "stream-cipher", Some("ChaCha20"), None),
        Some(256),
        None,
        None,
    );
}

#[test]
fn unspecified_variants_do_not_inherit_levels() {
    for (name, primitive, family, parameter) in [
        ("RC2", "block-cipher", "RC2", None),
        ("RC4", "stream-cipher", "RC4", None),
        ("SHAKE128", "xof", "SHA-3", Some("128")),
        ("SHAKE256", "xof", "SHA-3", Some("256")),
        ("BLAKE2b", "hash", "BLAKE2", None),
        ("BLAKE2s", "hash", "BLAKE2", None),
    ] {
        check(
            finding(name, primitive, Some(family), parameter),
            None,
            None,
            None,
        );
    }
    for (name, primitive, family) in [
        ("RC2-CBC-40", "block-cipher", "RC2"),
        ("RC4-40", "stream-cipher", "RC4"),
    ] {
        check(
            finding(name, primitive, Some(family), Some("40")),
            None,
            Some(0),
            None,
        );
    }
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
}

#[test]
fn a_change_in_level_changes_the_bill_serial_number() {
    let (mut bill, _) = output(&[finding("SHA-256", "hash", Some("SHA-2"), Some("256"))]);
    let serial = bill
        .as_object_mut()
        .unwrap()
        .remove("serialNumber")
        .unwrap();
    assert_eq!(serial, serial_of(&bill));
    bill["components"][1]["cryptoProperties"]["algorithmProperties"]["classicalSecurityLevel"] =
        json!(129);
    assert_ne!(serial, serial_of(&bill));
}

fn serial_of(bill: &Value) -> String {
    let mut digest = String::new();
    for byte in Sha256::digest(bill.to_string().as_bytes()) {
        write!(digest, "{byte:02x}").unwrap();
    }
    format!(
        "urn:uuid:{}-{}-8{}-a{}-{}",
        &digest[..8],
        &digest[8..12],
        &digest[13..16],
        &digest[17..20],
        &digest[20..32]
    )
}
