use super::{names, scan, state, unread};
use serde_json::json;

#[test]
fn inventory_checksums_are_not_algorithm_settings() {
    let hashes = json!([
        {"alg":"SHA3-256", "content":"a".repeat(64)},
        {"alg":"SHA-384", "content":"B".repeat(96)}
    ]);
    let cyclonedx = json!({
        "bomFormat":"CycloneDX", "specVersion":"1.6", "version":1,
        "metadata":{"component":{"type":"application","name":"app","hashes":hashes},
                    "tools":{"components":[{"type":"application","name":"scanner","hashes":hashes}]}},
        "components":[{"type":"library","name":"widget","hashes":hashes,
                       "externalReferences":[{"type":"distribution","url":"pkg:generic/widget","hashes":hashes}]}]
    });
    let checksum = json!({"algorithm":"SHA3-512", "checksumValue":"a".repeat(128)});
    let spdx = json!({
        "spdxVersion":"SPDX-2.3", "SPDXID":"SPDXRef-DOCUMENT",
        "packages":[{"name":"widget", "checksums":[checksum]}],
        "files":[{"fileName":"widget", "checksums":[{"algorithm":"SHA256","checksumValue":"a".repeat(64)}]}],
        "externalDocumentRefs":[{"externalDocumentId":"DocumentRef-widget","checksum":checksum}]
    });
    for doc in [cyclonedx, spdx] {
        let answer = scan("inventory.json", &doc.to_string());
        assert!(names(&answer).is_empty(), "{answer}");
        assert_eq!(state(&answer), "covered", "{answer}");
    }
}

#[test]
fn a_checksum_exempts_only_its_own_entry() {
    let hash = json!({"alg":"SHA3-256", "content":"a".repeat(64)});
    let mut doc = json!({
        "bomFormat":"CycloneDX", "specVersion":"1.6", "version":1,
        "components":[{"type":"library","name":"widget","hashes":[hash]}],
        "signing":{"alg":"SHA3-384"}
    });
    let answer = scan("bom.cdx.json", &doc.to_string());
    assert_eq!(names(&answer), ["SHA3-384"], "{answer}");

    doc.as_object_mut().unwrap().remove("signing");
    for other in [
        json!({"alg":"SHA3-256"}),
        json!({"alg":"SHA3-256","content":"SECRET"}),
        json!({"alg":"SHA3-256","content":"x".repeat(64)}),
        json!({"alg":"SHA3-256","content":"a".repeat(96)}),
    ] {
        doc["components"][0]["hashes"] = json!([hash, other]);
        let answer = scan("bom.cdx.json", &doc.to_string());
        assert_eq!(names(&answer), ["SHA3-256"], "{answer}");
        assert!(!answer.to_string().contains("SECRET"));
    }
    doc.as_object_mut().unwrap().remove("bomFormat");
    doc["components"][0]["hashes"] = json!([hash]);
    let answer = scan("bom.cdx.json", &doc.to_string());
    assert_eq!(names(&answer), ["SHA3-256"], "{answer}");
}

#[test]
fn malformed_or_over_limit_inventories_stay_unread() {
    let hash = json!({"alg":"SHA3-256", "content":"a".repeat(64)});
    let answer = scan(
        "inventory.json",
        &format!(r#"{{"bomFormat":"CycloneDX","components":[{{"hashes":[{hash}]}}]"#),
    );
    assert!(
        unread(&answer).contains("could not be read to its end"),
        "{answer}"
    );
    let deep = format!(
        r#"{{"spdxVersion":"SPDX-2.3","packages":{}{}}}"#,
        "[".repeat(250),
        "]".repeat(250)
    );
    let answer = scan("inventory.json", &deep);
    assert!(unread(&answer).contains("more settings"), "{answer}");
}

#[test]
fn checksum_context_stays_with_its_document_and_path() {
    let hash = json!({"alg":"SHA3-256", "content":"a".repeat(64)});
    let config = json!({"components":[{"hashes":[hash]}]});
    let yaml = format!("bomFormat: CycloneDX\nspecVersion: '1.6'\n---\n{config}\n");
    assert_eq!(names(&scan("mixed.yaml", &yaml)), ["SHA3-256"]);
    let doc = json!({"bomFormat":"CycloneDX", "specVersion":"1.6", "config":config});
    assert_eq!(names(&scan("mixed.json", &doc.to_string())), ["SHA3-256"]);
    let doc = json!({"bomFormat":"CycloneDX","components":[{"hashes":[
        {"alg":"AES-256","content":"a".repeat(64)}
    ]}]});
    assert_eq!(names(&scan("mixed.json", &doc.to_string())), ["AES-256"]);
    let doc = json!({"spdxVersion":"SPDX-2.3", "files":[{"checksums":[
        {"algorithm":"SHA3-256"}, {"checksumValue":"a".repeat(64)}
    ]}]});
    assert_eq!(names(&scan("mixed.json", &doc.to_string())), ["SHA3-256"]);
}

#[test]
fn cyclonedx_nested_components_and_references_are_inventory_too() {
    let hash = json!({"alg":"SHA3-256", "content":"a".repeat(64)});
    let widget = json!({"type":"library","name":"widget","hashes":[hash]});
    let reference =
        json!({"type":"distribution","url":"https://example.org/widget","hashes":[hash]});
    let doc = json!({
        "bomFormat":"CycloneDX","specVersion":"1.6","version":1,
        "components":[{"type":"library","name":"new","pedigree":{
            "ancestors":[widget],"descendants":[widget],"variants":[widget]
        }}],
        "services":[{"name":"api","externalReferences":[reference]}],
        "formulation":[{"components":[widget]}],
        "annotations":[{"subjects":["a"],"annotator":{"component":widget},
            "timestamp":"2026-01-01T00:00:00Z","text":"note"}]
    });
    let answer = scan("inventory.json", &doc.to_string());
    assert!(names(&answer).is_empty(), "{answer}");
    assert_eq!(state(&answer), "covered", "{answer}");
}

#[test]
fn a_nested_array_is_not_an_inventory_object() {
    let hash = json!({"alg":"SHA3-256", "content":"a".repeat(64)});
    for doc in [
        json!([{"bomFormat":"CycloneDX"},{"components":[{"hashes":[hash]}]}]),
        json!({"bomFormat":"CycloneDX","components":[[[{"hashes":[hash]}]]]}),
        json!({"bomFormat":"CycloneDX","components":[{"hashes":[[[hash]]]}]}),
        json!({"bomFormat":"CycloneDX","metadata":[{"component":{"hashes":[hash]}}]}),
        json!({"spdxVersion":"SPDX-2.3","files":[[{"checksums":[
            {"algorithm":"SHA3-256","checksumValue":"a".repeat(64)}
        ]}]]}),
    ] {
        let answer = scan("inventory.json", &doc.to_string());
        assert_eq!(names(&answer), ["SHA3-256"], "{answer}");
    }
}
