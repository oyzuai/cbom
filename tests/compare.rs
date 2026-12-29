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
    assert_eq!(report["comparable"], true);
    assert_eq!(
        states(&report),
        [
            ("SHA-1", "gone"),
            ("SHA-256", "new-place"),
            ("SHA-256", "stayed"),
            ("SHA-384", "new"),
            ("SHA-512", "gone"),
        ]
    );
    let markdown = String::from_utf8(run(&["diff", &old, &new, "--format", "markdown"])).unwrap();
    assert!(markdown.starts_with("## Scan comparison\n\n"));
    assert!(markdown.contains("Gone&#44; or its file is"));
}

#[test]
fn a_reread_standalone_file_is_known_to_still_exist() {
    let folder =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("present-{}", std::process::id()));
    fs::create_dir_all(&folder).unwrap();
    let old = folder.join("old.sh");
    let new = folder.join("renamed.sh");
    fs::write(&old, "#!/bin/sh\nsha1sum input.txt\n").unwrap();
    fs::write(&new, "#!/bin/sh\nprintf '%s\\n' input.txt\n").unwrap();
    let old_bill = write("present-old", &run(&["scan", old.to_str().unwrap()]));
    let new_bill = write("present-new", &run(&["scan", new.to_str().unwrap()]));
    let report = json_of(&run(&["diff", &old_bill, &new_bill, "--format", "json"]));
    assert_eq!(states(&report), [("SHA-1", "gone")], "{report}");
    assert!(report["changes"][0]["reason"].is_null(), "{report}");
    fs::remove_dir_all(folder).unwrap();
}

fn compare_fixtures(name: &str, old: &[&str], new: &[&str]) -> Value {
    let scans = [old, new].map(|names| {
        let paths: Vec<_> = names
            .iter()
            .map(|name| fixture(&format!("compare/{name}")))
            .collect();
        let mut args = vec!["scan"];
        args.extend(paths.iter().map(String::as_str));
        run(&args)
    });
    let old = write(&format!("{name}-old"), &scans[0]);
    let new = write(&format!("{name}-new"), &scans[1]);
    json_of(&run(&["diff", &old, &new, "--format", "json"]))
}

#[test]
fn pairs_renamed_single_artifacts_and_versioned_debian_roots() {
    let phantom = "sample_1.0-1_all.deb";
    let renamed = "sample_2.0-1_all.deb";
    let single = compare_fixtures("single", &[phantom], &[renamed]);
    assert_eq!(states(&single), [("SHA-256", "stayed")], "{single}");
    let multi = compare_fixtures(
        "multi",
        &[phantom, "partial-1.0.zip"],
        &[renamed, "partial-1.0.zip"],
    );
    assert!(states(&multi).contains(&("SHA-256", "stayed")), "{multi}");
}

#[test]
fn matches_places_across_image_layers_and_paths_in_several_of_them() {
    for kind in ["docker", "oci"] {
        let old = format!("{kind}-1.tar");
        let new = format!("{kind}-2.tar");
        let report = compare_fixtures(kind, &[&old], &[&new]);
        let result = states(&report);
        assert!(result.contains(&("SHA-256", "stayed")), "{report}");
        // It is in one path of both layers, and one of them has changed.
        assert!(result.contains(&("SHA-384", "stayed")), "{report}");
        assert!(!result.contains(&("SHA-384", "uncertain")), "{report}");
    }
}

#[test]
fn a_scan_compared_with_itself_has_no_doubt() {
    for artifact in [
        "compare/docker-1.tar",
        "chrome-p256/site.der",
        "key-identity.zip",
    ] {
        let bill = write("itself", &run(&["scan", &fixture(artifact)]));
        let report = json_of(&run(&["diff", &bill, &bill, "--format", "json"]));
        let result = states(&report);
        assert!(!result.is_empty(), "{artifact}");
        assert!(
            result.iter().all(|(_, state)| *state == "stayed"),
            "{report}"
        );
        assert_eq!(report["comparable"], true, "{report}");
        assert!(report["artifacts"].is_null(), "{report}");
    }
}

/// One entry of a tar: a file, or a link to what isn't there.
fn entry(name: &str, link: &str, bytes: &[u8]) -> Vec<u8> {
    let mut head = vec![0; 512];
    let mut put =
        |at: usize, text: &str| head[at..at + text.len()].copy_from_slice(text.as_bytes());
    put(0, name);
    put(100, "0000644");
    put(124, &format!("{:011o}", bytes.len()));
    put(148, "        ");
    put(156, if link.is_empty() { "0" } else { "2" });
    put(157, link);
    put(257, "ustar");
    let sum: u32 = head.iter().map(|byte| u32::from(*byte)).sum();
    head[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
    head.extend(bytes);
    head.resize(head.len().next_multiple_of(512), 0);
    head
}

#[test]
fn a_link_that_leads_out_does_not_hide_what_changed() {
    let scan = |version: &str, code: &str| {
        let code = format!("#!/bin/sh\n{code} input.txt\n");
        let mut tar = entry("usr/bin/check.sh", "", code.as_bytes());
        tar.extend(entry("usr/lib/libother.so", "libother.so.1", b""));
        tar.extend([0; 1024]);
        let folder = Path::new(env!("CARGO_TARGET_TMPDIR"));
        let path = folder.join(format!("linked-{}-{version}.tar", std::process::id()));
        fs::write(&path, tar).unwrap();
        let bill = run(&["scan", path.to_str().unwrap()]);
        assert!(String::from_utf8_lossy(&bill).contains("has a link to something"));
        write(&format!("linked-{version}"), &bill)
    };
    let (old, new) = (scan("1.0", "sha1sum"), scan("2.0", "sha256sum"));
    let report = json_of(&run(&["diff", &old, &new, "--format", "json"]));
    assert_eq!(
        states(&report),
        [("SHA-1", "gone"), ("SHA-256", "new")],
        "{report}"
    );
}

#[test]
fn the_text_counts_what_stayed_and_says_when_the_names_differ() {
    let bill = |name: &str| write(&name.replace('/', "-"), &run(&["scan", &fixture(name)]));
    let (old, new) = (bill("compare-1.0.zip"), bill("compare-2.0.zip"));
    let text = String::from_utf8(run(&["diff", &old, &new])).unwrap();
    assert!(text.contains("Stayed: "), "{text}");
    assert!(!text.contains("\nStayed\n"), "{text}");
    assert!(!text.contains("The names differ"), "{text}");

    let other = bill("compare/partial-2.0.zip");
    let text = String::from_utf8(run(&["diff", &old, &other])).unwrap();
    let expected = "The names differ: compare-1.0.zip is compared with partial-2.0.zip.";
    assert!(text.contains(expected), "{text}");
    let report = json_of(&run(&["diff", &old, &other, "--format", "json"]));
    assert_eq!(report["artifacts"]["new"], "partial-2.0.zip", "{report}");
}

#[test]
fn wheel_metadata_directories_do_not_change_call_identity() {
    let report = compare_fixtures(
        "wheel",
        &["sample-1.0-py3-none-any.whl"],
        &["sample-2.0-py3-none-any.whl"],
    );
    assert_eq!(
        states(&report),
        [("SHA-256", "stayed"), ("SHA-384", "stayed")],
        "{report}"
    );
    assert_eq!(report["comparable"], true, "{report}");
}

#[test]
fn explains_a_changed_finding_in_a_file_read_in_part_both_times() {
    let report = compare_fixtures("partial", &["partial-1.0.zip"], &["partial-2.0.zip"]);
    assert_eq!(
        states(&report),
        [("SHA-1", "read-in-part"), ("SHA-512", "read-in-part")],
        "{report}"
    );
    assert!(
        report.to_string().contains("read in part both times"),
        "{report}"
    );
}

#[test]
fn chrome_plan_summary_says_why_it_has_no_baseline_state() {
    let artifact = fixture("chrome-p256/site.der");
    let old = write("chrome", &run(&["scan", &artifact]));
    let log = json_of(&run(&[
        "scan",
        &artifact,
        "--baseline",
        &old,
        "--format",
        "sarif",
    ]));
    let summary = log["runs"][0]["results"]
        .as_array()
        .unwrap()
        .iter()
        .find(|result| result["ruleId"] == "chrome-p256-plan")
        .unwrap();
    assert!(summary["baselineState"].is_null());
    assert!(summary["properties"]["comparisonReason"]
        .as_str()
        .unwrap()
        .contains("per-file summary"));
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
    assert_eq!(states(&result), [("SHA-256", "uncertain")]);
    assert!(result["warnings"].to_string().contains("older bill"));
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
fn legacy_baseline_and_limited_inventory_never_invent_a_removal() {
    let mut legacy = json_of(&run(&["scan", &fixture("compare-1.0.zip")]));
    legacy["metadata"]
        .as_object_mut()
        .unwrap()
        .remove("properties");
    for component in legacy["components"].as_array_mut().unwrap() {
        component["properties"]
            .as_array_mut()
            .unwrap()
            .retain(|property| {
                !matches!(
                    property["name"].as_str(),
                    Some("oyzu-cbom:unread-paths" | "oyzu-cbom:unread-path")
                )
            });
        if let Some(places) = component
            .get_mut("evidence")
            .and_then(|evidence| evidence["occurrences"].as_array_mut())
        {
            for place in places {
                place.as_object_mut().unwrap().remove("bom-ref");
            }
        }
    }
    let old = write("release-shape", legacy.to_string().as_bytes());
    let new = fixture("compare-2.0.zip");
    let output = json_of(&run(&[
        "scan",
        "--baseline",
        &old,
        &new,
        "--format",
        "json",
    ]));
    assert!(states(&output).contains(&("SHA-256", "stayed")), "{output}");
    assert!(
        output["warnings"].to_string().contains("older bill"),
        "{output}"
    );

    let mut limited = json_of(&run(&["scan", &new]));
    let properties = limited["components"][0]["properties"]
        .as_array_mut()
        .unwrap();
    let status = properties
        .iter_mut()
        .find(|property| property["name"] == "oyzu-cbom:unread-paths")
        .unwrap();
    status["value"] = json!("limited");
    let new = write("limited", limited.to_string().as_bytes());
    let output = json_of(&run(&["diff", &old, &new, "--format", "json"]));
    assert!(
        states(&output).contains(&("SHA-512", "uncertain")),
        "{output}"
    );
    assert!(
        !states(&output).iter().any(|(_, state)| *state == "gone"),
        "{output}"
    );
    assert!(
        output["warnings"].to_string().contains("reached its limit"),
        "{output}"
    );
}

#[test]
fn unread_path_inventory_reports_when_it_fills() {
    use oyzu_cbom::{crypto::Cryptography, Detector};

    let mut detector = Cryptography::new([]).tracking_paths();
    detector.unread("tree!/first", "could not be read");
    assert_eq!(detector.unread_paths(), json!(["tree!/first"]));

    let name = "a".repeat(900);
    for index in 0..4_096 {
        detector.unread(&format!("tree!/{index}/{name}"), "could not be read");
    }
    let outcome = detector.finish();
    assert_eq!(outcome.parts.len(), 1);
    assert!(detector.unread_paths().is_null());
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

#[test]
fn a_disk_that_can_no_longer_be_read_has_lost_nothing() {
    let code = b"import hashlib\nhashlib.md5(b'')\n";
    let inner = [entry("x.py", "", code), vec![0; 1024]].concat();
    let mut locked = vec![0; 1 << 17];
    locked[..6].copy_from_slice(b"LUKS\xba\xbe");
    let scan = |name: &str, disk: &[u8]| {
        let folder = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("locked-{name}-{}", std::process::id()));
        fs::create_dir_all(&folder).unwrap();
        let path = folder.join("app.tar");
        let files = [entry("d/in.img", "", disk), entry("y.py", "", code)];
        fs::write(&path, [files.concat(), vec![0; 1024]].concat()).unwrap();
        write(name, &run(&["scan", path.to_str().unwrap()]))
    };
    let (old, new) = (scan("disk-open", &inner), scan("disk-locked", &locked));
    let report = json_of(&run(&["diff", &old, &new, "--format", "json"]));
    assert_eq!(states(&report), [("MD5", "not-read"), ("MD5", "stayed")]);
}

#[test]
fn names_of_a_bill_are_shown_and_mention_nobody() {
    let name = "a\u{9b}\u{202e}@someone #1";
    let asset = json!({"type": "cryptographic-asset", "name": format!("MD5{name}"),
        "bom-ref": "one", "cryptoProperties": {"assetType": "algorithm"},
        "evidence": {"occurrences": [{"bom-ref": format!("occurrence:1:0:{}:{name}:one", name.len()),
            "location": format!("app/{name}"), "symbol": name}]}});
    let bill = |parts: &[&Value]| {
        let root = json!({"type": "file", "name": "app", "bom-ref": "artifact:1:app",
            "properties": [{"name": "oyzu-cbom:coverage", "value": "covered"},
                {"name": "oyzu-cbom:unread-paths", "value": "complete"}]});
        let parts = [&[&root], parts].concat();
        json!({"bomFormat": "CycloneDX", "specVersion": "1.7",
            "metadata": {"tools": {"components": [{"name": "oyzu-cbom", "version": "1"}]}},
            "components": parts})
        .to_string()
    };
    let old = write("names-old", bill(&[]).as_bytes());
    let new = write("names-new", bill(&[&asset]).as_bytes());
    for format in ["text", "json", "markdown", "sarif"] {
        let output = run(&["diff", &old, &new, "--format", format]);
        let output = String::from_utf8(output).unwrap();
        assert!(
            !output.contains(['\u{9b}', '\u{202e}']),
            "{format}: {output}"
        );
        if format == "markdown" {
            let mut outside = output.as_str();
            while let Some((before, rest)) = outside.split_once("<code>") {
                assert!(!before.contains("&#64;"), "{output}");
                outside = rest.split_once("</code>").unwrap().1;
            }
            assert!(!outside.contains("&#64;") && output.contains("&#64;someone"));
        }
    }
}

#[test]
fn what_is_behind_a_gap_or_in_an_unread_attribute_is_not_gone() {
    let place = |at: &str| {
        json!({"type": "cryptographic-asset", "name": "MD5", "bom-ref": "one",
            "cryptoProperties": {"assetType": "algorithm"},
            "evidence": {"occurrences": [{"bom-ref": "occurrence:1:0:0::one", "location": at}]}})
    };
    let bill = |gap: Option<&str>, places: &[Value]| {
        let mut properties = vec![
            json!({"name": "oyzu-cbom:coverage", "value": "covered"}),
            json!({"name": "oyzu-cbom:unread-paths", "value": "complete"}),
        ];
        properties.extend(gap.map(|gap| json!({"name": "oyzu-cbom:unread-path", "value": gap})));
        let root = json!({"type": "file", "name": "x", "bom-ref": "artifact:1:x",
            "properties": properties});
        let parts = [&[root], places].concat();
        json!({"bomFormat": "CycloneDX", "specVersion": "1.7",
            "metadata": {"tools": {"components": [{"name": "oyzu-cbom", "version": "1"}]}},
            "components": parts})
        .to_string()
    };
    for (index, (at, gap, state)) in [
        ("x!/a (attribute n)", "x!/a", "not-read"),
        ("x!/a (attribute n)", "x!/a (attributes)", "not-read"),
        ("x!/a (attribute n)", "x!/a (attribute )", "not-read"),
        ("x!/d/(attribute n)", "x!/d/(attribute )", "not-read"),
        ("x!/d/(attribute n)", "x!/d/(attributes)", "not-read"),
        ("x!/a (attribute n)", "x!/a (attribute m)", "gone"),
        ("x!/a (attribute n)", "x!/b", "gone"),
        ("x!/d/b", "x!/d/(attribute )", "gone"),
    ]
    .into_iter()
    .enumerate()
    {
        let old = bill(None, &[place(at)]);
        let old = write(&format!("attribute-{index}-old"), old.as_bytes());
        let new = bill(Some(gap), &[]);
        let new = write(&format!("attribute-{index}-new"), new.as_bytes());
        let report = json_of(&run(&["diff", &old, &new, "--format", "json"]));
        assert_eq!(states(&report), [("MD5", state)], "{at} {gap}");
    }

    let code = b"import hashlib\nhashlib.md5(b'')\n";
    let scan = |name: &str, between: &[u8]| {
        let folder =
            Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}", std::process::id()));
        fs::create_dir_all(&folder).unwrap();
        let path = folder.join("app.tar");
        let files = [
            entry("a.py", "", code),
            between.to_vec(),
            entry("b.py", "", code),
        ];
        fs::write(&path, [files.concat(), vec![0; 1024]].concat()).unwrap();
        write(name, &run(&["scan", path.to_str().unwrap()]))
    };
    let (old, new) = (scan("tar-whole", b""), scan("tar-gap", &[b'x'; 512]));
    let report = json_of(&run(&["diff", &old, &new, "--format", "json"]));
    assert!(states(&report).contains(&("MD5", "not-read")), "{report}");
    assert!(!states(&report).contains(&("MD5", "gone")), "{report}");
}

#[test]
fn a_settings_gap_keeps_a_previous_finding_open() {
    let folder =
        Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("settings-{}", std::process::id()));
    fs::create_dir_all(&folder).unwrap();
    let path = folder.join("Caddyfile");
    let scan = |input: &str| {
        fs::write(&path, input).unwrap();
        run(&["scan", path.to_str().unwrap()])
    };
    let old = write(
        "settings-old",
        &scan("example.test {\n tls {\n  curves x25519\n }\n}\n"),
    );
    let current = scan("example.test {\n import extra\n}\n");
    assert!(
        json_of(&current)
            .to_string()
            .contains("Caddyfile:2 (import)"),
        "{}",
        String::from_utf8_lossy(&current)
    );
    let current = write("settings-new", &current);
    let report = json_of(&run(&["diff", &old, &current, "--format", "json"]));
    let changes = states(&report);
    assert!(changes.contains(&("X25519", "not-read")), "{report}");
    assert!(!changes.contains(&("X25519", "gone")), "{report}");
}
