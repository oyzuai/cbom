use serde_json::{json, Value};
use std::{fs, path::Path, process::Command};

const TOOL: &str = env!("CARGO_BIN_EXE_oyzu-cbom");

fn fixture(name: &str) -> String {
    format!("{}/tests/corpus/built/{name}", env!("CARGO_MANIFEST_DIR"))
}

fn run(args: &[&str]) -> Vec<u8> {
    let output = Command::new(TOOL).args(args).output().unwrap();
    assert!(
        output.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

fn write(name: &str, bytes: &[u8]) -> String {
    let tmp = Path::new(env!("CARGO_TARGET_TMPDIR"));
    fs::create_dir_all(tmp).unwrap();
    let path = tmp.join(format!("compare-{}-{name}.json", std::process::id()));
    fs::write(&path, bytes).unwrap();
    path.to_str().unwrap().to_owned()
}

fn json_of(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).unwrap()
}

fn states(report: &Value) -> Vec<(&str, &str)> {
    let mut states: Vec<_> = report["changes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|change| {
            (
                change["algorithm"].as_str().unwrap(),
                change["state"].as_str().unwrap(),
            )
        })
        .collect();
    states.sort_unstable();
    states
}

#[test]
fn compares_rebuilt_artifacts_by_identity_and_place() {
    let old = write("rebuild-old", &run(&["scan", &fixture("compare-1.0.zip")]));
    let new = write("rebuild-new", &run(&["scan", &fixture("compare-2.0.zip")]));
    let args = ["diff", &old, &new, "--format", "json"];
    let result = run(&args);
    assert_eq!(result, run(&args));
    let report = json_of(&result);
    assert_eq!(report["comparable"], false);
    assert_eq!(
        states(&report),
        [
            ("SHA-1", "gone"),
            ("SHA-256", "new-place"),
            ("SHA-256", "stayed"),
            ("SHA-384", "new"),
            ("SHA-512", "not-read"),
        ]
    );
    let markdown = String::from_utf8(run(&["diff", &old, &new, "--format", "markdown"])).unwrap();
    assert!(markdown.starts_with("## Scan comparison\n\n"));
    assert!(markdown.find("Not read this time").unwrap() < markdown.find("New place").unwrap());
}

#[test]
fn scan_baseline_marks_current_sarif_results_and_keeps_cyclonedx() {
    let artifact = fixture("compare-2.0.zip");
    let old = write("scan-old", &run(&["scan", &fixture("compare-1.0.zip")]));
    let output = run(&["scan", &artifact, "--baseline", &old, "--format", "sarif"]);
    let log = json_of(&output);
    let results = log["runs"][0]["results"].as_array().unwrap();
    let mut states: Vec<_> = results
        .iter()
        .map(|result| result["baselineState"].as_str().unwrap())
        .collect();
    states.sort_unstable();
    assert_eq!(states, ["new", "unchanged", "updated"]);
    let bill = json_of(&run(&["scan", &artifact, "--baseline", &old]));
    assert_eq!(bill["bomFormat"], "CycloneDX");
    assert!(bill.to_string().contains("oyzu-cbom:baseline-state"));
    let mut registry = jsonschema::Registry::new();
    for (name, schema) in [
        (
            "cryptography-defs",
            include_bytes!("schemas/cryptography-defs.schema.json").as_slice(),
        ),
        (
            "spdx",
            include_bytes!("schemas/spdx.schema.json").as_slice(),
        ),
        (
            "jsf-0.82",
            include_bytes!("schemas/jsf-0.82.schema.json").as_slice(),
        ),
    ] {
        let address = format!("http://cyclonedx.org/schema/{name}.schema.json");
        registry = registry.add(address, json_of(schema)).unwrap();
    }
    let registry = registry.prepare().unwrap();
    let schema = include_bytes!("schemas/bom-1.7.schema.json");
    let validator = jsonschema::options()
        .with_registry(&registry)
        .build(&json_of(schema))
        .unwrap();
    assert_eq!(
        validator
            .iter_errors(&bill)
            .next()
            .map(|error| error.to_string()),
        None
    );
    let sarif_schema = json_of(include_bytes!("schemas/sarif-2.1.0.schema.json"));
    let validator = jsonschema::validator_for(&sarif_schema).unwrap();
    assert!(validator.is_valid(&log));
    let new = write("sarif-new", &run(&["scan", &artifact]));
    let diff = json_of(&run(&["diff", &old, &new, "--format", "sarif"]));
    assert!(validator.is_valid(&diff));
}

#[test]
fn version_mismatch_leads_the_answer() {
    let original = run(&["scan", &fixture("compare-1.0.zip")]);
    let mut older = json_of(&original);
    older["metadata"]["tools"]["components"][0]["version"] = json!("0.0.1");
    let old = write("version-old", older.to_string().as_bytes());
    let new = write("version-new", &original);
    let text = String::from_utf8(run(&["diff", &old, &new])).unwrap();
    assert!(text
        .lines()
        .next()
        .unwrap()
        .contains("different tool versions"));
    let report = json_of(&run(&["diff", &old, &new, "--format", "json"]));
    assert_eq!(report["comparable"], false);
}

#[test]
fn older_bills_match_versioned_script_names_and_explain_missing_paths() {
    let report = |filename: &str| {
        json!({"bomFormat":"CycloneDX", "specVersion":"1.7", "version":1,
        "metadata":{"tools":[{"name":"oyzu-cbom", "version":"0.1.0"}]},
        "components":[
            {"type":"file", "name":"app.zip", "bom-ref":"artifact:1:app.zip",
                "properties":[{"name":"oyzu-cbom:coverage", "value":"covered"}]},
            {"type":"cryptographic-asset", "name":"SHA-256",
                "cryptoProperties":{"assetType":"algorithm"},
                "evidence":{"occurrences":[{
                    "location":format!("app.zip!/{filename}"), "symbol":"digest",
                    "additionalContext":"own-call from check at source.js:1"
                }]}}
        ]})
        .to_string()
    };
    let old = write("legacy-old", report("app.3f9a.js").as_bytes());
    let new = write("legacy-new", report("app.7c69.js").as_bytes());
    let result = json_of(&run(&["diff", &old, &new, "--format", "json"]));
    assert_eq!(states(&result), [("SHA-256", "stayed")]);
    assert_eq!(result["changes"][0]["caller"], "check");

    let mut empty = json_of(report("app.7c69.js").as_bytes());
    empty["components"].as_array_mut().unwrap().pop();
    let new = write("legacy-empty", empty.to_string().as_bytes());
    let result = json_of(&run(&["diff", &old, &new, "--format", "json"]));
    assert_eq!(result["comparable"], false);
    assert_eq!(states(&result), [("SHA-256", "not-read")]);
}

#[test]
fn scan_baseline_reports_an_invalid_bill_as_an_ordinary_error() {
    let baseline = write("invalid", br#"{"name":"not a scan"}"#);
    let output = Command::new(TOOL)
        .args(["scan", "--baseline", &baseline, &fixture("compare-2.0.zip")])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr).contains("expected a CycloneDX"));
}

#[test]
fn foreign_bills_match_only_names_and_show_unmatched_assets() {
    let bom = |components| {
        json!({"bomFormat":"CycloneDX", "specVersion":"1.6", "version":1,
            "components":components})
        .to_string()
    };
    let asset = |name| {
        json!({"type":"cryptographic-asset", "name":name,
            "cryptoProperties":{"assetType":"algorithm"}})
    };
    let old = write(
        "foreign-old",
        bom(json!([asset("SHA-256"), asset("SHA-1")])).as_bytes(),
    );
    let new = write(
        "foreign-new",
        bom(json!([asset("sha-256"), asset("SHA-512")])).as_bytes(),
    );
    let report = json_of(&run(&["diff", &old, &new, "--format", "json"]));
    assert_eq!(report["comparable"], false);
    assert_eq!(
        states(&report),
        [
            ("SHA-1", "unmatched-old"),
            ("SHA-512", "unmatched-new"),
            ("sha-256", "name-match")
        ]
    );
}

#[test]
fn a_file_that_is_read_less_this_time_has_lost_nothing() {
    let folder =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("less-{}", std::process::id()));
    let bills = ["AES128-SHA", "$mine"].map(|ciphers| {
        let folder = folder.join(ciphers.trim_start_matches('$'));
        fs::create_dir_all(&folder).unwrap();
        let file = folder.join("nginx.conf");
        let text = format!("ssl_protocols TLSv1.2;\nssl_ciphers {ciphers};\n");
        fs::write(&file, text).unwrap();
        let name = format!("less-{}", ciphers.len());
        write(&name, &run(&["scan", file.to_str().unwrap()]))
    });
    let report = json_of(&run(&["diff", &bills[0], &bills[1], "--format", "json"]));
    let states = states(&report);
    assert!(states.contains(&("AES-CBC-128", "not-read")), "{states:?}");
    assert!(
        !states.iter().any(|(_, state)| *state == "gone"),
        "{states:?}"
    );
    fs::remove_dir_all(folder).unwrap();
}
