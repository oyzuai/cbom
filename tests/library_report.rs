//! Library attribution through the scanner and the CycloneDX report.

#![allow(dead_code)]
mod made;

use oyzu_cbom::{
    crypto::Cryptography,
    cyclonedx::{bill, Artifact},
    walk::{self, Limits},
};
use serde_json::Value;
use std::{
    fs,
    path::Path,
    sync::atomic::{AtomicUsize, Ordering},
};

fn report(files: &[(&str, &[u8])], source: bool) -> Value {
    if source {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("target")
            .join(format!(
                "library-source-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
        for (name, bytes) in files {
            let path = root.join(name);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, bytes).unwrap();
        }
        let mut detector = Cryptography::of_source([]);
        let answer = walk::artifact(&root, "example", &mut [&mut detector], Limits::default());
        fs::remove_dir_all(root).unwrap();
        return bill(&[Artifact {
            name: "example",
            sha256: None,
            is_source: true,
            answer: &answer,
        }]);
    }
    let bytes = made::zip(files);
    scan(&bytes, "example.zip", source)
}

fn scan(bytes: &[u8], name: &str, source: bool) -> Value {
    let mut detector = if source {
        Cryptography::of_source([])
    } else {
        Cryptography::new([])
    };
    let answer = walk::bytes(bytes, name, &mut [&mut detector], Limits::default());
    bill(&[Artifact {
        name,
        sha256: None,
        is_source: source,
        answer: &answer,
    }])
}

fn libraries(report: &Value) -> impl Iterator<Item = &Value> {
    report["components"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|part| part["type"] == "library")
}

fn dependency<'a>(report: &'a Value, reference: &Value) -> &'a Value {
    report["dependencies"]
        .as_array()
        .unwrap()
        .iter()
        .find(|one| &one["ref"] == reference)
        .unwrap()
}

#[test]
fn installed_copies_keep_their_versions_and_provide_their_own_findings() {
    let files: &[(&str, &[u8])] = &[
        (
            "one/node_modules/crypto-js/package.json",
            br#"{"name":"crypto-js","version":"4.1.1"}"#,
        ),
        (
            "one/node_modules/crypto-js/index.js",
            b"require('node:crypto').createHash('sha256')",
        ),
        (
            "two/node_modules/crypto-js/package.json",
            br#"{"name":"crypto-js","version":"4.2.0"}"#,
        ),
        (
            "two/node_modules/crypto-js/index.js",
            b"require('node:crypto').createHash('sha512')",
        ),
        (
            "three/node_modules/tweetnacl/package.json",
            br#"{"name":"tweetnacl","version":"1.0.3"}"#,
        ),
    ];
    let output = report(files, false);
    assert_eq!(output.to_string(), report(files, false).to_string());
    let libraries: Vec<_> = libraries(&output).collect();
    assert_eq!(libraries.len(), 2, "{output}");
    let artifact = &output["dependencies"][0];
    for (version, algorithm) in [
        ("4.1.1", "crypto:algorithm:sha-256"),
        ("4.2.0", "crypto:algorithm:sha-512"),
    ] {
        let library = libraries
            .iter()
            .find(|one| one["version"] == version)
            .unwrap();
        assert_eq!(library["purl"], format!("pkg:npm/crypto-js@{version}"));
        assert!(artifact["dependsOn"]
            .as_array()
            .unwrap()
            .contains(&library["bom-ref"]));
        assert_eq!(
            dependency(&output, &library["bom-ref"])["provides"],
            serde_json::json!([algorithm])
        );
        assert!(artifact["dependsOn"]
            .as_array()
            .unwrap()
            .contains(&Value::from(algorithm)));
    }
}

#[test]
fn a_declaration_without_a_call_keeps_the_requirement_without_an_algorithm() {
    for (file, bytes, name, version) in [
        ("package.json", &br#"{"dependencies":{"crypto-js":"^4.2.0","react":"19.2.0"}}"#[..], "crypto-js", "^4.2.0"),
        ("requirements.txt", &b"cryptography>=44.0.0\nrequests==2.32.3\n"[..], "cryptography", ">=44.0.0"),
        ("pyproject.toml", &b"[project]\ndependencies = ['cryptography==44.0.0']\n"[..], "cryptography", "==44.0.0"),
        ("pom.xml", &b"<project><dependencies><dependency><groupId>org.bouncycastle</groupId><artifactId>bcprov-jdk18on</artifactId><version>1.78</version></dependency></dependencies></project>"[..], "bcprov-jdk18on", "1.78"),
        ("build.gradle.kts", &b"dependencies { implementation(\"org.bouncycastle:bcprov-jdk18on:1.78\") }\n"[..], "bcprov-jdk18on", "1.78"),
        ("go.mod", &b"module example.org/app\n\ngo 1.24.0\n\nrequire golang.org/x/crypto v0.31.0\n"[..], "golang.org/x/crypto", "v0.31.0"),
        ("Cargo.toml", &b"[package]\nname = 'app'\nversion = '0.1.0'\n[dependencies]\naes = '0.8'\n"[..], "aes", "0.8"),
        ("App.csproj", &b"<Project><ItemGroup><PackageReference Include=\"BouncyCastle.Cryptography\" Version=\"2.5.1\" /></ItemGroup></Project>"[..], "BouncyCastle.Cryptography", "2.5.1"),
        ("packages.config", &b"<packages><package id=\"BouncyCastle.Cryptography\" version=\"2.5.1\" /></packages>"[..], "BouncyCastle.Cryptography", "2.5.1"),
        ("composer.json", &br#"{"require":{"phpseclib/phpseclib":"^3.0"}}"#[..], "phpseclib/phpseclib", "^3.0"),
        ("Gemfile", &b"source 'https://rubygems.org'\ngem 'rbnacl', '~> 7.1'\n"[..], "rbnacl", "~> 7.1"),
        ("pubspec.yaml", &b"name: example\ndependencies:\n  pointycastle: ^3.9.1\n"[..], "pointycastle", "^3.9.1"),
    ] {
        let output = report(&[(file, bytes)], true);
        let found: Vec<_> = libraries(&output).collect();
        assert_eq!(found.len(), 1, "{file}: {output}");
        let library = found[0];
        assert_eq!(library["name"], name, "{file}");
        let property = library["properties"].as_array().unwrap().iter().find(|one| one["name"] == "oyzu-cbom:declared-as").unwrap();
        assert_eq!(property["value"], version, "{file}");
        assert!(usage(library).is_none(), "{file}");
        assert!(dependency(&output, &library["bom-ref"])["provides"].is_null(), "{file}");
        assert!(!output["components"].as_array().unwrap().iter().any(|one| one["type"] == "cryptographic-asset"), "{file}");
    }
}

#[test]
fn upstream_pq_needs_a_reviewed_project_version() {
    for version in [
        "1.79",
        "1.80",
        "1.87",
        "1.87-SNAPSHOT",
        "1.88",
        "1.79.9999",
        "1.78",
    ] {
        let manifest = format!("<project><dependencies><dependency><groupId>org.bouncycastle</groupId><artifactId>bcprov-jdk18on</artifactId><version>{version}</version></dependency></dependencies></project>");
        let output = report(&[("pom.xml", manifest.as_bytes())], true);
        let library = libraries(&output).next().unwrap();
        let property = library["properties"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["name"] == "oyzu-cbom:upstream-pq");
        if matches!(version, "1.79" | "1.80" | "1.87") {
            let detail: Value =
                serde_json::from_str(property.unwrap()["value"].as_str().unwrap()).unwrap();
            assert_eq!(detail["first"]["ML-KEM"], "1.79");
            if version != "1.79" {
                assert_eq!(detail["sources"].as_array().unwrap().len(), 2);
                assert!(detail["sources"][1]
                    .as_str()
                    .unwrap()
                    .ends_with("BouncyCastleProvider.java"));
            }
            assert!(detail["defaults"].as_object().unwrap().is_empty());
            assert!(detail["sources"][0].as_str().unwrap().contains("bcgit"));
        } else {
            assert!(property.is_none(), "{output}");
        }
        assert!(dependency(&output, &library["bom-ref"])["provides"].is_null());
    }
}

#[test]
fn a_range_in_a_declaration_is_not_a_package_url_version() {
    let output = report(
        &[(
            "package.json",
            br#"{"dependencies":{"crypto-js":"^4.2.0"}}"#,
        )],
        true,
    );
    let library = libraries(&output).next().unwrap();
    assert!(library["purl"].is_null());
}

#[test]
fn the_go_linkers_module_version_is_used() {
    let output = scan(
        include_bytes!("corpus/built/go-linux-amd64.zst"),
        "go-linux-amd64.zst",
        false,
    );
    let library = libraries(&output)
        .find(|component| component["name"] == "golang.org/x/crypto")
        .expect("Go module");
    assert_eq!(library["purl"], "pkg:golang/golang.org/x/crypto@v0.62.0");
    let edge = dependency(&output, &library["bom-ref"]);
    let provides = edge["provides"].as_array().unwrap();
    assert!(provides.contains(&Value::from("crypto:algorithm:bcrypt")));
    assert!(!provides.contains(&Value::from("crypto:algorithm:md5")));
}

#[test]
fn a_known_call_without_an_algorithm_is_still_a_use() {
    let manifest = (
        "package.json",
        &br#"{"dependencies":{"tweetnacl":"1.0.3","crypto-js":"4.2.0"}}"#[..],
    );
    let code = ("index.js", &b"require('tweetnacl').randomBytes(32)"[..]);
    let output = report(&[manifest, code], true);
    let names: Vec<_> = libraries(&output)
        .map(|one| one["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["crypto-js"]);
}

#[test]
fn a_known_call_can_name_a_library_without_guessing_a_version() {
    let output = report(
        &[("index.js", b"require('crypto-js').SHA256('message')")],
        false,
    );
    let library = libraries(&output)
        .find(|one| one["name"] == "crypto-js")
        .unwrap();
    assert!(library["version"].is_null());
    assert!(library["purl"].is_null());
    assert_eq!(
        dependency(&output, &library["bom-ref"])["provides"],
        serde_json::json!(["crypto:algorithm:sha-256"])
    );
}

fn usage(component: &Value) -> Option<&str> {
    component["properties"]
        .as_array()?
        .iter()
        .find(|property| property["name"] == "oyzu-cbom:usage")?["value"]
        .as_str()
}

#[test]
fn python_imports_count_with_and_without_algorithm_calls() {
    let requirements = &b"cryptography==44.0.0\nPyJWT==2.10.1\npynacl==1.5.0\n"[..];
    for dir in ["", "deploy/"] {
        let manifest = format!("{dir}requirements.txt");
        let output = report(
            &[
                (manifest.as_str(), requirements),
                (
                    "app/main.py",
                    b"import jwt\nimport nacl.utils\nfrom cryptography import x509\n",
                ),
            ],
            true,
        );
        assert!(
            libraries(&output).all(|library| usage(library).is_none()),
            "{output}"
        );
    }
}

#[test]
fn npm_imports_resolve_with_the_full_package_name() {
    let output = report(
        &[
            (
                "package.json",
                br#"{"dependencies":{"hash.js":"1.1.7","node-forge":"1.3.1"}}"#,
            ),
            (
                "node_modules/hash.js/package.json",
                br#"{"name":"hash.js","version":"1.1.7"}"#,
            ),
            (
                "node_modules/hash.js/lib/index.js",
                b"require('node:crypto').createHash('sha256')",
            ),
            (
                "main.js",
                b"import 'node-forge'; require('hash.js').sha256().update('abc').digest('hex');",
            ),
        ],
        true,
    );
    assert!(
        libraries(&output).all(|library| usage(library).is_none()),
        "{output}"
    );
    assert!(
        libraries(&output).any(|library| library["purl"] == "pkg:npm/hash.js@1.1.7"),
        "{output}"
    );
}

#[test]
fn java_calls_keep_their_qualified_library_types() {
    let output = report(&[
        ("pom.xml", b"<project><dependencies><dependency><groupId>org.bouncycastle</groupId><artifactId>bcprov-jdk18on</artifactId><version>1.78.1</version></dependency><dependency><groupId>io.jsonwebtoken</groupId><artifactId>jjwt-api</artifactId><version>0.12.6</version></dependency></dependencies></project>"),
        ("src/A.java", b"import org.bouncycastle.crypto.digests.MD5Digest; class A { void f(){ new MD5Digest(); io.jsonwebtoken.Jwts.SIG.HS256.key(); } }"),
    ], true);
    for name in ["bcprov-jdk18on", "jjwt-api"] {
        let component = libraries(&output).find(|one| one["name"] == name).unwrap();
        assert!(usage(component).is_none(), "{output}");
        assert!(
            dependency(&output, &component["bom-ref"])["provides"].is_array(),
            "{output}"
        );
    }
}

#[test]
fn rust_generic_arguments_are_uses_of_their_crates() {
    let output = report(&[
        ("Cargo.toml", b"[package]\nname = 'sample'\nversion = '0.1.0'\n[dependencies]\nsha2 = '0.10'\nhmac = '0.12'\n"),
        ("src/main.rs", b"fn main() { hmac::Hmac::<sha2::Sha256>::new_from_slice(b\"sample\"); }"),
    ], true);
    assert!(
        libraries(&output).all(|library| library["name"] != "sha2" || usage(library).is_none()),
        "{output}"
    );
}

#[test]
fn declaration_usage_requires_a_completed_source_reader() {
    let manifest = (
        "package.json",
        &br#"{"dependencies":{"crypto-js":"4.2.0"}}"#[..],
    );
    let output = report(&[manifest], true);
    assert!(
        libraries(&output).all(|library| usage(library).is_none()),
        "{output}"
    );
    let output = report(&[manifest, ("app.js", b"export const answer = 1;")], true);
    assert!(
        libraries(&output).any(|library| usage(library) == Some("declared-no-use-seen")),
        "{output}"
    );
}

#[test]
fn project_manifests_follow_workspace_membership() {
    let output = report(&[
        ("package.json", br#"{"workspaces":["packages/*"],"dependencies":{"crypto-js":"4.2.0"}}"#),
        ("packages/client/package.json", br#"{"dependencies":{"tweetnacl":"1.0.3"}}"#),
        ("unrelated/package.json", br#"{"dependencies":{"node-forge":"1.3.1"}}"#),
        ("node_modules/example/package.json", br#"{"name":"example","dependencies":{"bcryptjs":"3.0.3"}}"#),
        ("pom.xml", b"<project><dependencyManagement><dependencies><dependency><groupId>org.bouncycastle</groupId><artifactId>bcprov-jdk18on</artifactId><version>1.78.1</version></dependency></dependencies></dependencyManagement></project>"),
    ], true);
    let names: std::collections::BTreeSet<_> = libraries(&output)
        .filter_map(|item| item["name"].as_str())
        .collect();
    assert_eq!(
        names,
        ["crypto-js", "tweetnacl"].into_iter().collect(),
        "{output}"
    );
    let output = report(&[
        ("package.json", br#"{"dependencies":{"crypto-js":"4.2.0"}}"#),
        ("META-INF/maven/org.jasypt/jasypt/pom.xml", b"<project><dependencies><dependency><groupId>org.bouncycastle</groupId><artifactId>bcprov-jdk18on</artifactId><version>1.78.1</version></dependency></dependencies></project>"),
    ], false);
    assert_eq!(libraries(&output).count(), 0, "{output}");
}

#[test]
fn dependency_declarations_have_a_reported_limit() {
    let requirements: String = (0..1200)
        .map(|version| format!("cryptography=={version}\n"))
        .collect();
    let output = report(&[("requirements.txt", requirements.as_bytes())], true);
    assert_eq!(libraries(&output).count(), 1024);
    assert!(output["components"][0]["properties"]
        .as_array()
        .unwrap()
        .iter()
        .any(|one| {
            one["name"] == "oyzu-cbom:not-read"
                && one["value"]
                    .as_str()
                    .is_some_and(|reason| reason.contains("dependency declarations"))
        }));
}

#[test]
fn cargo_tables_and_the_lockfile_supply_dependency_coordinates() {
    let output = report(&[
        ("Cargo.toml", b"[package]\nname = 'app'\nversion = '0.1.0'\n[dependencies]\nring.workspace = true\nhmac = { version = \"0.12\", features = [\n \"std\",\n] }\n[dependencies.sha2]\nversion = \"0.10\"\n"),
        ("Cargo.lock", b"version = 4\n[[package]]\nname = \"sha2\"\nversion = \"0.10.9\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n"),
        ("src/main.rs", b"fn main() { sha2::Sha256::digest(b\"sample\"); }"),
    ], true);
    let names: std::collections::BTreeSet<_> = libraries(&output)
        .filter_map(|item| item["name"].as_str())
        .collect();
    assert_eq!(
        names,
        ["hmac", "ring", "sha2"].into_iter().collect(),
        "{output}"
    );
    let sha = libraries(&output)
        .find(|one| one["name"] == "sha2")
        .unwrap();
    assert_eq!(sha["purl"], "pkg:cargo/sha2@0.10.9", "{output}");
    let report = output["components"][0]["properties"].as_array().unwrap();
    assert!(
        !report.iter().any(|one| one["value"]
            .as_str()
            .is_some_and(|value| value.contains("package metadata that could not be read"))),
        "{output}"
    );
}

#[test]
fn poetry_constraints_can_have_multiline_alternatives() {
    let output = report(&[("pyproject.toml", b"[tool.poetry.dependencies]\ncryptography = [\n{ version = \"^43\", python = \"^3.10\" },\n{ version = \"^44\", python = \"^3.12\" },\n]\n")], true);
    let library = libraries(&output).next().expect("declared library");
    assert_eq!(library["name"], "cryptography");
    let properties = library["properties"].as_array().unwrap();
    assert!(properties
        .iter()
        .any(|p| p["name"] == "oyzu-cbom:declared-as"
            && p["value"]
                .as_str()
                .is_some_and(|text| text.contains("^43") && text.contains("^44"))));
}

#[test]
fn a_manifest_outside_the_project_keeps_its_uses_from_the_projects_version() {
    let pom = |artifact: &str, version: &str| {
        format!("<project><dependencies><dependency><groupId>org.bouncycastle</groupId><artifactId>{artifact}</artifactId><version>{version}</version></dependency></dependencies></project>")
    };
    let output = report(
        &[
            ("pom.xml", pom("bcprov-jdk15on", "1.50").as_bytes()),
            ("example/pom.xml", pom("bcprov-jdk18on", "1.78").as_bytes()),
            (
                "example/src/A.java",
                b"import org.bouncycastle.crypto.digests.MD5Digest; class A { void f(){ new MD5Digest(); } }",
            ),
        ],
        true,
    );
    assert!(
        libraries(&output).all(|one| dependency(&output, &one["bom-ref"])["provides"].is_null()),
        "{output}"
    );
}

#[test]
fn locked_library_locations_are_evidence_without_algorithm_use() {
    for (file, text, expected, line) in [
        ("package-lock.json", "{\"packages\":{\n\"node_modules/crypto-js\":{\"version\":\"4.2.0\"},\"node_modules/react\":{\"version\":\"1.0.0\"}}}", "npm/crypto-js@4.2.0",2),
        ("yarn.lock", "left-pad@1:\n  version \"1.1.1\"\ncrypto-js@^4:\n  version \"4.2.0\"\n", "npm/crypto-js@4.2.0",3),
        ("pnpm-lock.yaml", "packages:\n  crypto-js@4.2.0:\n    resolution: {}\n  react@19.2.0: {}", "npm/crypto-js@4.2.0",2),
        ("Cargo.lock", "version = 4\n[[package]]\nname = \"aes\"\nversion = \"0.8.4\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n[[package]]\nname = \"serde\"\nversion = \"1.0.0\"", "cargo/aes@0.8.4",3),
        ("poetry.lock", "[[package]]\nname = \"cryptography\"\nversion = \"44.0.0\"\n[[package]]\nname = \"requests\"\nversion = \"2.0\"", "pypi/cryptography@44.0.0",2),
        ("uv.lock", "[[package]]\nname = \"cryptography\"\nversion = \"44.0.0\"\n[[package]]\nname = \"requests\"\nversion = \"2.0\"", "pypi/cryptography@44.0.0",2),
        ("Pipfile.lock", "{\"default\":{\"cryptography\":{\"version\":\"==44.0.0\"},\"requests\":{\"version\":\"==2.0\"}}}", "pypi/cryptography@44.0.0",1),
        ("requirements.txt", "requests==2.0\ncryptography==44.0.0\n","pypi/cryptography@44.0.0",2),
        ("Gemfile.lock", "GEM\n  specs:\n    rake (2.0)\n    rbnacl (7.1.1)\n","gem/rbnacl@7.1.1",4),
        ("composer.lock", "{\"packages\":[{\"name\":\"phpseclib/phpseclib\",\"version\":\"3.0.1\"},{\"name\":\"vendor/pkg\",\"version\":\"1.0\"}]}","composer/phpseclib/phpseclib@3.0.1",1),
        ("packages.lock.json", "{\"dependencies\":{\"net8.0\":{\"BouncyCastle.Cryptography\":{\"resolved\":\"2.5.1\"},\"Other\":{\"resolved\":\"1.0\"}}}}","nuget/BouncyCastle.Cryptography@2.5.1",1),
        ("gradle.lockfile", "example:tool:1.0=compileClasspath\norg.bouncycastle:bcprov-jdk18on:1.78=runtimeClasspath\n","maven/org.bouncycastle/bcprov-jdk18on@1.78",2),
        ("pom.xml", "<project><dependencies><dependency><groupId>org.other</groupId><artifactId>other</artifactId><version>2</version></dependency>\n<dependency><groupId>org.bouncycastle</groupId><artifactId>bcprov-jdk18on</artifactId><version>1.78</version></dependency></dependencies></project>", "maven/org.bouncycastle/bcprov-jdk18on@1.78",2),
        ("mix.lock", "%{\n  \"jose\": {:hex, :jose, \"1.11.10\", \"abcd\", [:mix], [], \"hexpm\", \"xyz\"},\n  \"plug\": {:hex, :plug, \"1.1.1\", \"abc\"}\n}", "hex/jose@1.11.10",2),
    ] {
        for answer in [report(&[(file,text.as_bytes())],true),scan(text.as_bytes(),file,true)] {
            let libs:Vec<_>=libraries(&answer).collect();
            assert_eq!(libs.len(),1,"{file} {answer}");
            let library=libs[0];
            assert_eq!(library["purl"],format!("pkg:{expected}"),"{file} {answer}");
            assert_eq!(library["evidence"]["occurrences"][0]["line"],line,"{answer}");
            assert!(library.to_string().contains("named-only"),"{answer}");
            assert!(!answer["components"].as_array().unwrap().iter().any(|c|c["type"]=="cryptographic-asset"),"{file} {answer}");
        }
    }
    let go=report(&[("go.mod",b"module example.com/app\nrequire golang.org/x/crypto v0.31.0\n"),("go.sum",b"other v1.2.3 h1:a\ngolang.org/x/crypto v0.31.0 h1:b\ngolang.org/x/crypto v0.1.0 h1:c\n")],true);
    let libs: Vec<_> = libraries(&go).collect();
    assert_eq!(libs.len(), 1, "{go}");
    assert_eq!(libs[0]["purl"], "pkg:golang/golang.org/x/crypto@v0.31.0");
    assert_eq!(libs[0]["evidence"]["occurrences"][0]["line"], 2);
}

#[test]
fn a_locked_version_changes_without_an_algorithm_and_a_call_has_both_locations() {
    let snapshot = |version: &str| {
        report(
            &[(
                "yarn.lock",
                format!("crypto-js@^4:\n  version \"{version}\"\n").as_bytes(),
            )],
            true,
        )
    };
    let changes = oyzu_cbom::compare::compare(&snapshot("4.1.1"), &snapshot("4.2.0"))
        .unwrap()
        .json();
    assert!(
        changes["changes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|c| c["kind"] == "library" && c["before"] == "4.1.1" && c["after"] == "4.2.0"),
        "{changes}"
    );
    let bill = report(
        &[
            ("yarn.lock", b"crypto-js@^4:\n  version \"4.2.0\"\n"),
            (
                "index.js",
                br#"const crypto = require('crypto-js'); crypto.SHA256("a");"#,
            ),
        ],
        true,
    );
    let libs: Vec<_> = libraries(&bill).collect();
    assert_eq!(libs.len(), 1, "{bill}");
    let evidence = libs[0]["evidence"].to_string();
    assert!(
        evidence.contains("yarn.lock") && evidence.contains("index.js"),
        "{bill}"
    );
}

#[test]
fn upstream_pq_reviewed_native_banner_does_not_assert_use() {
    for (filename, project, version, expected) in [
        ("libcrypto.so.3", "OpenSSL", "3.5.0", true),
        ("libcrypto.so.3", "OpenSSL", "3.5.1", true),
        ("libcrypto.so.3", "OpenSSL", "3.5.10", true),
        ("libcrypto.so.3", "OpenSSL", "3.6.0", true),
        ("libcrypto.so.3", "OpenSSL", "3.6.5", true),
        ("libcrypto.so.3", "OpenSSL", "3.5.11", false),
        ("libcrypto.so.3", "OpenSSL", "3.6.5-custom", false),
        ("libcrypto.so", "AWS-LC", "1.35.0", true),
        ("libcrypto.so.3", "OpenSSL", "3.5.0-custom", false),
        ("libcrypto.so", "AWS-LC", "1.35.1", false),
        ("other.so", "OpenSSL", "3.5.0", false),
    ] {
        let banner = format!("\0{project} {version}\0");
        let bytes = made::library(
            62,
            &[(1, 6, &[0xc3; 64], 0, 0), (1, 2, banner.as_bytes(), 0, 0)],
        );
        let mut detector = Cryptography::new([]);
        let answer = walk::bytes(&bytes, filename, &mut [&mut detector], Limits::default());
        let artifacts = [Artifact {
            name: filename,
            sha256: None,
            is_source: false,
            answer: &answer,
        }];
        let doc = bill(&artifacts);
        let text = oyzu_cbom::text::report(&artifacts, false);
        assert_eq!(
            text.contains(&format!("Upstream {project} {version}")),
            expected,
            "{text}"
        );
        let mut annotated = libraries(&doc).filter(|lib| {
            lib["properties"]
                .as_array()
                .unwrap()
                .iter()
                .any(|p| p["name"] == "oyzu-cbom:upstream-pq")
        });
        let library = annotated.next();
        assert_eq!(library.is_some(), expected, "{doc}");
        assert!(annotated.next().is_none());
        if let Some(lib) = library {
            assert_eq!(lib["name"], project);
            if project == "OpenSSL" && version != "3.5.0" {
                let property = lib["properties"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|p| p["name"] == "oyzu-cbom:upstream-pq")
                    .unwrap();
                let detail: Value =
                    serde_json::from_str(property["value"].as_str().unwrap()).unwrap();
                assert_eq!(detail["defaults"]["X25519MLKEM768"], "3.5.0");
                assert_eq!(detail["sources"].as_array().unwrap().len(), 4);
                for file in ["defltprov.c", "capabilities.c", "t1_lib.c"] {
                    assert!(detail["sources"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .any(|s| s.as_str().unwrap().ends_with(file)));
                }
            }
            assert_eq!(lib["version"], version);
            assert!(
                dependency(&doc, &lib["bom-ref"])["provides"].is_null(),
                "{doc}"
            );
        }
    }
}

#[test]
fn inventory_tables_stale_pins_do_not_replace_the_manifest_or_identify_a_call() {
    for (required, pin, valid) in [
        ("4.2.0", "3.1.9", false),
        ("^4.2.0", "4.1.1", false),
        ("4.2.0", "4.2.0", true),
        ("^4.1.0", "4.2.0", true),
    ] {
        let manifest = format!(r#"{{"dependencies":{{"crypto-js":"{required}"}}}}"#);
        let lock = format!(r#"{{"packages":{{"node_modules/crypto-js":{{"version":"{pin}"}}}}}}"#);
        let bill = report(
            &[
                ("package.json", manifest.as_bytes()),
                ("package-lock.json", lock.as_bytes()),
                (
                    "index.js",
                    br#"const crypto=require('crypto-js'); crypto.SHA256("a");"#,
                ),
            ],
            true,
        );
        let locked = libraries(&bill)
            .find(|lib| lib["purl"] == format!("pkg:npm/crypto-js@{pin}"))
            .unwrap();
        assert_eq!(
            locked["evidence"].to_string().contains("index.js"),
            valid,
            "{required} and {pin}: {locked}"
        );
        if valid {
            assert_eq!(libraries(&bill).count(), 1);
        } else {
            assert!(locked["properties"].to_string().contains("named-only"));
            assert!(
                libraries(&bill).any(|lib| lib["properties"].to_string().contains(required)),
                "{bill}"
            );
        }
    }
}

#[test]
fn direct_pip_pins_accept_spacing_and_hash_options() {
    for requirement in [
        "cryptography == 44.0.0",
        "cryptography[extra] == 44.0.0 ; python_version >= '3.11'",
        "cryptography==44.0.0 --hash=sha256:abc",
        "cryptography==44.0.0 \\\n    --hash=sha256:abc",
    ] {
        let input = format!("# example\n{requirement}\n");
        for answer in [
            scan(input.as_bytes(), "requirements.txt", true),
            report(&[("requirements.txt", input.as_bytes())], true),
        ] {
            let libs: Vec<_> = libraries(&answer).collect();
            assert_eq!(libs.len(), 1, "{answer}");
            assert_eq!(libs[0]["purl"], "pkg:pypi/cryptography@44.0.0", "{answer}");
            assert_eq!(libs[0]["evidence"]["occurrences"][0]["line"], 2);
            assert!(!libs[0].to_string().contains("sha256:abc"));
        }
    }
    for input in [
        "cryptography>=44",
        "cryptography==44.*",
        "cryptography==44.0.0 ,!=44.0.0",
        "cryptography==44.0.0 \\\n  ,!=44.0.0",
        "cryptography @ https://example.org/release",
    ] {
        let answer = scan(input.as_bytes(), "requirements.txt", true);
        assert!(libraries(&answer).next().is_none(), "{answer}");
    }
    for (file, code) in [
        (
            "package-lock.json",
            r#"{"packages":{"node_modules/crypto-js":{"version":"4.2.0"}}}"#,
        ),
        ("requirements.txt", "cryptography == 44.0.0"),
    ] {
        assert!(libraries(&scan(code.as_bytes(), file, false))
            .next()
            .is_none());
    }
}

#[test]
fn upstream_pq_rustls_uses_the_lock_and_scopes_provider_defaults() {
    let manifest =
        b"[package]\nname = 'app'\nversion = '0.1.0'\n[dependencies]\nrustls = '0.23.22'\n";
    let bare = report(&[("Cargo.toml", manifest)], true);
    assert!(!bare.to_string().contains("oyzu-cbom:upstream-pq"));
    for version in ["0.23.26", "0.23.27", "0.23.49", "0.23.50", "0.23.49-custom"] {
        let lock = format!("version = 4\n[[package]]\nname = \"rustls\"\nversion = \"{version}\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\n");
        let output = report(
            &[("Cargo.toml", manifest), ("Cargo.lock", lock.as_bytes())],
            true,
        );
        let library = libraries(&output)
            .find(|item| item["name"] == "rustls" && item["version"] == version)
            .unwrap();
        let property = library["properties"]
            .as_array()
            .unwrap()
            .iter()
            .find(|item| item["name"] == "oyzu-cbom:upstream-pq");
        if matches!(version, "0.23.50" | "0.23.49-custom") {
            assert!(property.is_none());
            continue;
        }
        let detail: Value =
            serde_json::from_str(property.unwrap()["value"].as_str().unwrap()).unwrap();
        assert_eq!(detail["defaults"]["X25519MLKEM768"], "0.23.22");
        let scope = detail["scope"].as_str().unwrap();
        assert!(scope.contains("aws-lc-rs provider with upstream Cargo defaults only"));
        assert!(scope.contains("last in 0.23.22–0.23.26 and first in 0.23.27–0.23.49"));
        let sources = detail["sources"].as_array().unwrap();
        assert_eq!(sources.len(), 3);
        assert!(sources[1].as_str().unwrap().ends_with("/aws_lc_rs/mod.rs"));
        assert!(sources[2].as_str().unwrap().ends_with("/Cargo.toml"));
    }
}

#[test]
fn lock_evidence_tracks_resolved_constructors_and_beam_calls() {
    for (file, lock, source, code, asset) in [
        ("composer.lock", r#"{"packages":[{"name":"phpseclib/phpseclib","version":"3.0.1"}]}"#,
        "app.php", "<?php\nuse phpseclib3\\Crypt\\AES;\n$c = new AES('cbc');", "AES-CBC"),
        ("packages.lock.json", r#"{"dependencies":{"net8.0":{"BouncyCastle.Cryptography":{"resolved":"2.5.1"}}}}"#,
        "App.cs", "using Org.BouncyCastle.Crypto.Digests;\nclass App { object F(){ return new Sha256Digest(); } }", "SHA-256"),
        ("mix.lock", r#"%{
  "bcrypt_elixir": {:hex, :bcrypt_elixir, "3.2.1", "abcd", [:mix], [], "hexpm", "xyz"},
}"#,
        "app.ex", "defmodule App do\n def f(input) do\n Bcrypt.hash_pwd_salt(input)\n end\nend", "bcrypt"),
        ("mix.lock", r#"%{
  "bcrypt": {:hex, :bcrypt, "1.2.0", "abcd", [:rebar3], [], "hexpm", "xyz"},
}"#,
        "app.erl", "-module(app).\nf() -> bcrypt:gen_salt().\n", "bcrypt"),
        ("packages.lock.json", r#"{"dependencies":{"net8.0":{"BouncyCastle.Cryptography":{"resolved":"2.5.1"}}}}"#,
        "App.vb", "Imports Org.BouncyCastle.Crypto.Digests\nModule App\nFunction F() As Object\nReturn New Sha256Digest()\nEnd Function\nEnd Module", "SHA-256"),
    ] {
        let only = report(&[(file, lock.as_bytes())], true);
        let named = libraries(&only).next().unwrap();
        assert!(named.to_string().contains("named-only"), "{only}");
        assert!(dependency(&only, &named["bom-ref"])["provides"].is_null());

        let bill = report(&[(file, lock.as_bytes()), (source, code.as_bytes())], true);
        let libs: Vec<_> = libraries(&bill).collect();
        assert_eq!(libs.len(), 1, "{bill}");
        let lib = libs[0];
        let algorithm = bill["components"].as_array().unwrap().iter()
            .find(|item| item["type"]=="cryptographic-asset" && item["name"]==asset).unwrap();
        assert_eq!(lib["purl"],named["purl"]);
        assert!(lib.to_string().contains("named-and-used"), "{bill}");
        assert_eq!(dependency(&bill,&lib["bom-ref"])["provides"],serde_json::json!([algorithm["bom-ref"]]));
        let places=lib["evidence"]["occurrences"].as_array().unwrap();
        assert_eq!(places.len(),2);
        assert_eq!(places[0],named["evidence"]["occurrences"][0]);
        assert_eq!(places[1]["location"],format!("example/{source}"));
        assert!(places[1]["line"].is_number());
    }
}

#[test]
fn lock_evidence_keeps_unrelated_packages_separate() {
    let bill=report(&[
        ("mix.lock", br#"%{
 "bcrypt": {:hex, :bcrypt, "1.2.0", "abcd", [:rebar3], [], "hexpm", "xyz"},
}"#),
        ("app.ex", b"defmodule App do\n def f(input) do\n Bcrypt.hash_pwd_salt(input)\n end\nend"),
        ("packages.lock.json", br#"{"dependencies":{"net8.0":{"BouncyCastle.Cryptography":{"resolved":"2.5.1"}}}}"#),
        ("App.cs",b"using System.Security.Cryptography; class App { object F(){ return SHA256.Create(); } }"),
    ],true);
    assert_eq!(libraries(&bill).count(), 2);
    for library in libraries(&bill) {
        assert!(library.to_string().contains("named-only"), "{bill}");
        assert!(dependency(&bill, &library["bom-ref"])["provides"].is_null());
    }
}

#[test]
fn multiple_locked_versions_cannot_choose_a_call_owner() {
    let lock = br#"{"dependencies":{"net8.0":{"BouncyCastle.Cryptography":{"resolved":"2.5.1"}},"net9.0":{"BouncyCastle.Cryptography":{"resolved":"2.6.0"}}}}"#;
    let code = b"using Org.BouncyCastle.Crypto.Digests; class App { object F(){ return new Sha256Digest(); } }";
    let bill = report(&[("packages.lock.json", lock), ("App.cs", code)], true);
    assert_eq!(libraries(&bill).count(), 2, "{bill}");
    for library in libraries(&bill) {
        assert!(library.to_string().contains("named-only"), "{bill}");
        assert!(dependency(&bill, &library["bom-ref"])["provides"].is_null());
    }
}
