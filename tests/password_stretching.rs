use oyzu_cbom::{
    crypto::Cryptography,
    cyclonedx::{self, Artifact},
    sarif,
    walk::{self, Limits},
};
use serde_json::{json, Value};

fn scan(bytes: &[u8], name: &str) -> Value {
    let mut reader = Cryptography::new([]);
    walk::bytes(bytes, name, &mut [&mut reader], Limits::default())
}

fn occurrences<'a>(answer: &'a Value, name: &str) -> &'a [Value] {
    answer["findings"]["cryptography"]
        .as_array()
        .unwrap()
        .iter()
        .find(|finding| finding["name"] == name)
        .and_then(|finding| finding["occurrences"].as_array())
        .expect("algorithm occurrences")
}

#[test]
fn python_keeps_iterations_on_each_call() {
    let bytes = include_bytes!("corpus/built/stretch-python.zip");
    let answer = scan(bytes, "stretch-python.zip");
    assert_eq!(answer["detectors"][0]["state"], "covered");
    assert_eq!(scan(bytes, "stretch-python.zip"), answer);
    let parameters: Vec<_> = occurrences(&answer, "PBKDF2")
        .iter()
        .map(|place| place["password_stretching"]["iterations"].clone())
        .collect();
    assert_eq!(
        parameters,
        [
            json!(10000),
            json!(20000),
            json!(30000),
            json!("chosen when it runs"),
        ]
    );
    assert_eq!(
        occurrences(&answer, "scrypt")[0]["password_stretching"],
        json!({"n": 65536, "r": 8, "p": 2})
    );
}

#[test]
fn reports_keep_work_parameters_with_the_call() {
    let name = "stretch-python.zip";
    let answer = scan(include_bytes!("corpus/built/stretch-python.zip"), name);
    let artifact = Artifact {
        name,
        sha256: None,
        is_source: false,
        answer: &answer,
    };
    let bill = cyclonedx::bill(std::slice::from_ref(&artifact));
    let components = bill["components"].as_array().unwrap();
    let pbkdf2 = components.iter().find(|c| c["name"] == "PBKDF2").unwrap();
    let owned: Vec<Value> = pbkdf2["properties"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|p| p["name"] == "oyzu-cbom:password-stretching")
        .map(|p| serde_json::from_str(p["value"].as_str().unwrap()).unwrap())
        .collect();
    assert_eq!(owned.len(), 4);
    assert_eq!(owned[1]["parameters"]["iterations"], 20000);
    assert_eq!(owned[2]["parameters"]["iterations"], 30000);
    assert_eq!(owned[1]["occurrence"], 1);
    assert_eq!(owned[2]["occurrence"], 2);
    assert!(pbkdf2["cryptoProperties"]["algorithmProperties"]["parameterSetIdentifier"].is_null());
    let scrypt = components.iter().find(|c| c["name"] == "scrypt").unwrap();
    assert_eq!(
        scrypt["cryptoProperties"]["algorithmProperties"]["parameterSetIdentifier"],
        "n=65536,p=2,r=8"
    );

    let sarif = sarif::log(&[artifact]);
    let results = sarif["runs"][0]["results"].as_array().unwrap();
    let iterations: Vec<_> = results
        .iter()
        .filter(|result| result["ruleId"] == "algorithm/PBKDF2")
        .map(|result| result["properties"]["password_stretching"]["iterations"].clone())
        .collect();
    assert_eq!(
        iterations,
        [
            json!(10000),
            json!(20000),
            json!(30000),
            json!("chosen when it runs")
        ]
    );
}

#[test]
fn clean_python_calls_with_numbers_are_complete() {
    let answer = scan(
        include_bytes!("corpus/built/stretch-python-clean.zip"),
        "stretch-python-clean.zip",
    );
    assert_eq!(answer["detectors"][0]["state"], "covered");
    assert_eq!(answer["findings"]["cryptography"], json!([]));
}

#[test]
fn node_reads_options_and_keeps_runtime_values_open() {
    let answer = scan(
        include_bytes!("corpus/built/stretch-node.zip"),
        "stretch-node.zip",
    );
    assert_eq!(answer["detectors"][0]["state"], "covered");
    let work =
        |name, index: usize| occurrences(&answer, name)[index]["password_stretching"].clone();
    assert_eq!(work("PBKDF2", 0), json!({"iterations": 10000}));
    assert_eq!(work("PBKDF2", 1), json!({"iterations": 20000}));
    assert_eq!(
        work("PBKDF2", 2),
        json!({"iterations": "chosen when it runs"})
    );
    assert_eq!(work("scrypt", 0), json!({"n": 65536, "r": 8, "p": 2}));
    assert_eq!(
        work("scrypt", 1),
        json!({"n": "default applies", "r": "default applies", "p": "default applies"})
    );
    assert_eq!(
        work("Argon2", 0),
        json!({"memory-kib": 65536, "passes": 3, "lanes": 4})
    );
    let clean = scan(
        include_bytes!("corpus/built/stretch-node-clean.zip"),
        "stretch-node-clean.zip",
    );
    assert_eq!(clean["detectors"][0]["state"], "covered");
    assert_eq!(clean["findings"]["cryptography"], json!([]));
}

#[test]
fn java_reads_iterations_at_the_secret_factory_use() {
    let name = "stretch-java-source.zip";
    let answer = walk::bytes(
        include_bytes!("corpus/built/stretch-java-source.zip"),
        name,
        &mut [&mut Cryptography::of_source([])],
        Limits::default(),
    );
    let settings: Vec<_> = occurrences(&answer, "PBKDF2")
        .iter()
        .filter_map(|place| place.get("password_stretching"))
        .cloned()
        .collect();
    assert_eq!(
        settings,
        [
            json!({"iterations": 10000}),
            json!({"iterations": 65536}),
            json!({"iterations": "chosen when it runs"}),
        ]
    );
    let clean = walk::bytes(
        include_bytes!("corpus/built/stretch-java-clean-source.zip"),
        "stretch-java-clean-source.zip",
        &mut [&mut Cryptography::of_source([])],
        Limits::default(),
    );
    assert_eq!(clean["detectors"][0]["state"], "covered");
    assert_eq!(clean["findings"]["cryptography"], json!([]));
}

#[test]
fn spring_presets_and_factory_fields_keep_separate_work_parameters() {
    let name = "framework-password-java.zip";
    let answer = walk::bytes(
        include_bytes!("corpus/built/framework-password-java.zip"),
        name,
        &mut [&mut Cryptography::of_source([])],
        Limits::default(),
    );
    check_framework_java(&answer);
}

fn check_framework_java(answer: &Value) {
    let work = |name: &str, key: &str| -> Vec<Value> {
        occurrences(answer, name)
            .iter()
            .filter_map(|place| place["password_stretching"].get(key).cloned())
            .map(|value| value.get("default").cloned().unwrap_or(value))
            .collect()
    };
    for (name, key, expected) in [
        (
            "bcrypt",
            "cost",
            vec![json!(12), json!(10), json!("chosen when it runs")],
        ),
        (
            "scrypt",
            "n",
            vec![json!(32768), json!(16384), json!(65536)],
        ),
        ("Argon2", "passes", vec![json!(4), json!(3), json!(2)]),
        (
            "PBKDF2",
            "iterations",
            vec![json!(27000), json!("chosen when it runs")],
        ),
        ("PBKDF2-SHA-1", "iterations", vec![json!(185000)]),
        ("PBKDF2-SHA-256", "iterations", vec![json!(310000)]),
        ("PBKDF2-SHA-512", "iterations", vec![json!(220000)]),
    ] {
        let seen = work(name, key);
        for one in expected {
            assert!(seen.contains(&one), "{name} {key} {one}: {answer}");
        }
    }
    let presets = occurrences(answer, "PBKDF2-SHA-1");
    assert!(presets.iter().any(|place| {
        place["password_stretching"]["iterations"]["source"]
            .as_str()
            .is_some_and(|url| url.starts_with("https://docs.spring.io/"))
    }));
}

#[test]
fn kotlin_resolves_aliased_spring_encoders() {
    let answer = walk::bytes(
        include_bytes!("corpus/built/framework-password-kotlin.zip"),
        "framework-password-kotlin.zip",
        &mut [&mut Cryptography::of_source([])],
        Limits::default(),
    );
    let work: Vec<_> = occurrences(&answer, "bcrypt")
        .iter()
        .filter_map(|place| place["password_stretching"].get("cost"))
        .cloned()
        .collect();
    assert_eq!(work, [json!(13), json!("chosen when it runs")], "{answer}");
    assert!(occurrences(&answer, "Argon2")
        .iter()
        .any(|place| { place["password_stretching"]["memory-kib"]["default"] == 16384 }));
}

#[test]
fn local_encoder_and_key_spec_are_ordinary_source() {
    let answer = walk::bytes(
        include_bytes!("corpus/built/framework-password-java-clean.zip"),
        "framework-password-java-clean.zip",
        &mut [&mut Cryptography::of_source([])],
        Limits::default(),
    );
    assert_eq!(answer["detectors"][0]["state"], "covered", "{answer}");
    assert_eq!(answer["findings"]["cryptography"], json!([]), "{answer}");
}

#[test]
fn published_spring_class_preserves_the_named_presets() {
    let answer = scan(
        include_bytes!("corpus/built/framework-password-spring-class.zip"),
        "framework-password-spring-class.zip",
    );
    for (name, key, defaults) in [
        ("bcrypt", "cost", &[10][..]),
        ("PBKDF2-SHA-1", "iterations", &[185000][..]),
        ("PBKDF2-SHA-256", "iterations", &[310000][..]),
        ("scrypt", "n", &[16384, 65536][..]),
        ("Argon2", "memory-kib", &[4096, 16384][..]),
    ] {
        let found = occurrences(&answer, name);
        for count in defaults {
            assert!(
                found
                    .iter()
                    .any(|place| { place["password_stretching"][key]["default"] == *count }),
                "{name} {key} {count}: {answer}"
            );
        }
    }
}

#[test]
fn bouncy_castle_work_is_kept_where_the_builder_is_configured() {
    let answer = walk::bytes(
        include_bytes!("corpus/built/framework-password-bouncy.zip"),
        "framework-password-bouncy.zip",
        &mut [&mut Cryptography::of_source([])],
        Limits::default(),
    );
    for (name, work) in [
        ("PBKDF2", json!({"iterations": 41000})),
        ("scrypt", json!({"n": 32768, "r": 8, "p": 2})),
        ("Argon2", json!({"passes": "chosen when it runs"})),
        ("Argon2", json!({"memory-kib": 32768})),
        ("Argon2", json!({"lanes": 3})),
    ] {
        assert!(
            occurrences(&answer, name)
                .iter()
                .any(|place| place["password_stretching"] == work),
            "{name} {work}: {answer}"
        );
    }
}

#[test]
fn identity_options_and_bcrypt_net_work_have_typed_source_evidence() {
    let answer = walk::bytes(
        include_bytes!("corpus/built/framework-password-dotnet.zip"),
        "framework-password-dotnet.zip",
        &mut [&mut Cryptography::of_source([])],
        Limits::default(),
    );
    for (name, key, expected) in [
        (
            "PBKDF2",
            "iterations",
            vec![
                json!(140000),
                json!(170000),
                json!(210000),
                json!("default applies"),
                json!("chosen when it runs"),
            ],
        ),
        (
            "bcrypt",
            "cost",
            vec![json!(12), json!("chosen when it runs")],
        ),
    ] {
        let seen: Vec<_> = occurrences(&answer, name)
            .iter()
            .filter_map(|place| place["password_stretching"].get(key))
            .cloned()
            .collect();
        for one in expected {
            assert!(seen.contains(&one), "{name} {key} {one}: {answer}");
        }
    }
}

#[test]
fn tomcat_reports_literal_and_runtime_iterations_with_the_algorithm() {
    let answer = scan(
        include_bytes!("corpus/built/framework-password-tomcat.zip"),
        "framework-password-tomcat.zip",
    );
    assert_eq!(
        occurrences(&answer, "PBKDF2-SHA-256")[0]["password_stretching"],
        json!({"iterations": 145000})
    );
    for (attribute, expected) in [
        ("", json!("default applies")),
        (
            r#"iterations="${iterations}""#,
            json!("chosen when it runs"),
        ),
    ] {
        let xml = format!(
            r#"<Server><CredentialHandler className="org.apache.catalina.realm.SecretKeyCredentialHandler" {attribute}/></Server>"#
        );
        let answer = scan(xml.as_bytes(), "server.xml");
        assert_eq!(
            occurrences(&answer, "PBKDF2-SHA-1")[0]["password_stretching"]["iterations"],
            expected,
            "{answer}"
        );
    }
}

#[test]
fn noble_hashes_reads_options_on_the_resolved_call() {
    let answer = scan(
        include_bytes!("corpus/built/framework-password-noble.zip"),
        "framework-password-noble.zip",
    );
    for (name, expected) in [
        ("PBKDF2-SHA-256", json!({"iterations": 220000})),
        ("scrypt", json!({"n": 65536, "r": 8, "p": 1})),
        (
            "Argon2",
            json!({"passes": "chosen when it runs", "memory-kib": 32768, "lanes": 2}),
        ),
    ] {
        assert!(
            occurrences(&answer, name)
                .iter()
                .any(|place| place["password_stretching"] == expected),
            "{answer}"
        );
    }
}

#[test]
fn ruby_password_gems_report_factors_without_repeating_the_cost_string() {
    let answer = scan(
        include_bytes!("corpus/built/framework-password-ruby.zip"),
        "framework-password-ruby.zip",
    );
    for (name, expected) in [
        (
            "Argon2",
            json!({"passes": 4, "memory-kib": 32768, "lanes": "chosen when it runs"}),
        ),
        ("scrypt", json!({"n": 32768, "r": 8, "p": 2})),
        ("scrypt", json!({"n": 65536, "r": 8, "p": 3})),
        (
            "scrypt",
            json!({"n": "chosen when it runs", "r": "chosen when it runs", "p": "chosen when it runs"}),
        ),
    ] {
        assert!(
            occurrences(&answer, name)
                .iter()
                .any(|place| place["password_stretching"] == expected),
            "{answer}"
        );
    }
    assert!(!answer.to_string().contains("8000$8$2$"));
}

#[test]
fn compiled_java_and_dotnet_keep_the_same_iterations() {
    for (bytes, file, name, wanted) in [
        (
            &include_bytes!("corpus/built/stretch-java-classes.zip")[..],
            "stretch-java-classes.zip",
            "PBKDF2",
            [json!(10000), json!(65536), json!("chosen when it runs")],
        ),
        (
            &include_bytes!("corpus/built/stretch-dotnet-assembly.zip")[..],
            "stretch-dotnet-assembly.zip",
            "PBKDF2-SHA-1",
            [
                json!(10000),
                json!("chosen when it runs"),
                json!({"default": 1000, "source": "https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.rfc2898derivebytes.-ctor?view=net-10.0"}),
            ],
        ),
    ] {
        let answer = scan(bytes, file);
        let work: Vec<_> = occurrences(&answer, name)
            .iter()
            .filter_map(|place| place.get("password_stretching"))
            .map(|work| work["iterations"].clone())
            .collect();
        for one in wanted {
            assert!(work.contains(&one), "{file}: {one}: {answer}");
        }
        assert_eq!(answer["detectors"][0]["state"], "covered", "{answer}");
    }
}

#[test]
fn visual_basic_reads_named_iterations_in_any_spelling() {
    let source = br#"Imports System.Security.Cryptography
Public Class K
  Public Sub Go(p As String, s As Byte(), Iterations As Integer)
    Dim a = New Rfc2898DeriveBytes(p, s, iterations:=10000)
    Dim b = New Rfc2898DeriveBytes(p, s, ITERATIONS:=Iterations)
    Dim c = New Rfc2898DeriveBytes(p, s)
  End Sub
End Class"#;
    let answer = walk::bytes(
        source,
        "K.vb",
        &mut [&mut Cryptography::of_source([])],
        Limits::default(),
    );
    let found = occurrences(&answer, "PBKDF2-SHA-1");
    assert_eq!(
        found
            .iter()
            .map(|place| place["password_stretching"].clone())
            .collect::<Vec<_>>(),
        [
            json!({"iterations": 10000}),
            json!({"iterations": "chosen when it runs"}),
            json!({"iterations": "default applies"}),
        ],
        "{answer}"
    );
}

#[test]
fn csharp_distinguishes_explicit_runtime_and_default_iterations() {
    let answer = walk::bytes(
        include_bytes!("corpus/built/stretch-csharp-source.zip"),
        "stretch-csharp-source.zip",
        &mut [&mut Cryptography::of_source([])],
        Limits::default(),
    );
    let work: Vec<_> = occurrences(&answer, "PBKDF2-SHA-1")
        .iter()
        .filter_map(|place| place.get("password_stretching"))
        .cloned()
        .collect();
    assert_eq!(
        work,
        [
            json!({"iterations": 10000}),
            json!({"iterations": "chosen when it runs"}),
            json!({"iterations": "default applies"}),
        ]
    );
    let clean = walk::bytes(
        include_bytes!("corpus/built/stretch-csharp-clean-source.zip"),
        "stretch-csharp-clean-source.zip",
        &mut [&mut Cryptography::of_source([])],
        Limits::default(),
    );
    assert_eq!(clean["detectors"][0]["state"], "covered");
    assert_eq!(clean["findings"]["cryptography"], json!([]));
}

#[test]
fn go_reads_work_from_resolved_package_calls() {
    let answer = walk::bytes(
        include_bytes!("corpus/built/stretch-go-source.zip"),
        "stretch-go-source.zip",
        &mut [&mut Cryptography::of_source([])],
        Limits::default(),
    );
    let work =
        |name, index: usize| occurrences(&answer, name)[index]["password_stretching"].clone();
    assert_eq!(work("PBKDF2-SHA-256", 0), json!({"iterations": 10000}));
    assert_eq!(
        work("PBKDF2-SHA-256", 1),
        json!({"iterations": "chosen when it runs"})
    );
    assert_eq!(work("scrypt", 0), json!({"n": 65536, "r": 8, "p": 2}));
    assert_eq!(
        work("Argon2", 0),
        json!({"passes": 3, "memory-kib": 65536, "lanes": 4})
    );
    assert_eq!(work("bcrypt", 0), json!({"cost": 10}));
}

#[test]
fn openssl_reads_the_iteration_argument() {
    let answer = scan(
        include_bytes!("corpus/built/stretch-c-source.zip"),
        "stretch-c-source.zip",
    );
    let values: Vec<_> = occurrences(&answer, "PBKDF2")
        .iter()
        .filter_map(|place| place.get("password_stretching"))
        .cloned()
        .collect();
    assert_eq!(
        values,
        [
            json!({"iterations": 10000}),
            json!({"iterations": 65536}),
            json!({"iterations": "chosen when it runs"}),
        ]
    );
}

#[test]
fn stored_settings_report_only_the_scheme_and_work() {
    let bytes = include_bytes!("corpus/built/stretch-settings.zip");
    let name = "stretch-settings.zip";
    let answer = scan(bytes, name);
    let work =
        |name, index: usize| occurrences(&answer, name)[index]["password_stretching"].clone();
    assert!(work("bcrypt", 0) == json!({"cost": 10, "scheme": "bcrypt-2y"}));
    assert!(
        work("Argon2", 0)
            == json!({
                "version": 19, "memory-kib": 65536, "passes": 3, "lanes": 4, "scheme": "argon2id"
            })
    );
    assert!(work("SHA-512", 0) == json!({"iterations": 5000, "scheme": "sha512crypt"}));
    assert!(
        work("SHA-512", 1) == json!({"iterations": "default applies", "scheme": "sha512crypt"})
    );

    let artifact = Artifact {
        name,
        sha256: None,
        is_source: false,
        answer: &answer,
    };
    let bill = cyclonedx::bill(std::slice::from_ref(&artifact));
    let sarif = sarif::log(&[artifact]);
    // Read the planted opaque fields as data. Assertions never print them.
    let mut zip = zip::ZipArchive::new(std::io::Cursor::new(bytes)).unwrap();
    let mut records = String::new();
    std::io::Read::read_to_string(&mut zip.by_name("shadow").unwrap(), &mut records).unwrap();
    let reports = [answer.to_string(), bill.to_string(), sarif.to_string()];
    for row in records.lines() {
        let field = row.split(':').nth(1).unwrap();
        let secrets: Vec<&str> = if field.starts_with("$2y$") {
            let both = field.rsplit('$').next().unwrap();
            let (first, last) = both.split_at(22);
            vec![first, last]
        } else {
            field.rsplit('$').take(2).collect()
        };
        for secret in secrets {
            assert!(
                reports.iter().all(|report| !report.contains(secret)),
                "opaque field leaked"
            );
        }
    }
}

#[test]
fn php_reports_password_options_by_algorithm() {
    let answer = scan(
        include_bytes!("corpus/built/stretch-php.zip"),
        "stretch-php.zip",
    );
    let work =
        |name, index: usize| occurrences(&answer, name)[index]["password_stretching"].clone();
    assert_eq!(work("bcrypt", 0), json!({"cost": 10}));
    assert_eq!(work("bcrypt", 1), json!({"cost": "default applies"}));
    assert_eq!(work("bcrypt", 2), json!({"cost": "chosen when it runs"}));
    assert_eq!(
        work("Argon2", 0),
        json!({"memory-kib": 65536, "passes": 3, "lanes": 4})
    );
}

#[test]
fn ruby_reads_positional_and_keyword_work_parameters() {
    let answer = scan(
        include_bytes!("corpus/built/stretch-ruby.zip"),
        "stretch-ruby.zip",
    );
    let work =
        |name, index: usize| occurrences(&answer, name)[index]["password_stretching"].clone();
    assert_eq!(work("PBKDF2-SHA-256", 0), json!({"iterations": 10000}));
    assert_eq!(
        work("PBKDF2", 0),
        json!({"iterations": "chosen when it runs"})
    );
    assert_eq!(work("scrypt", 0), json!({"n": 65536, "r": 8, "p": 2}));
    assert_eq!(work("bcrypt", 0), json!({"cost": 10}));
}

#[test]
fn rust_reads_resolved_password_calls_and_parameter_constructors() {
    let answer = walk::bytes(
        include_bytes!("corpus/built/stretch-rust-source.zip"),
        "stretch-rust-source.zip",
        &mut [&mut Cryptography::of_source([])],
        Limits::default(),
    );
    let all = |name| -> Vec<Value> {
        occurrences(&answer, name)
            .iter()
            .filter_map(|place| place.get("password_stretching"))
            .cloned()
            .collect()
    };
    assert_eq!(all("bcrypt"), [json!({"cost": 10})]);
    assert_eq!(
        all("PBKDF2"),
        [
            json!({"iterations": 10000}),
            json!({"iterations": "chosen when it runs"})
        ]
    );
    assert_eq!(all("scrypt"), [json!({"n": 65536, "r": 8, "p": 2})]);
    assert_eq!(
        all("Argon2"),
        [json!({"memory-kib": 65536, "passes": 3, "lanes": 4})]
    );
}

#[test]
fn compiled_dotnet_uses_the_iteration_slot() {
    let answer = scan(include_bytes!("corpus/built/Planted.dll"), "Planted.dll");
    // The C# source passes 600,000 iterations and asks for 32 output bytes.
    assert!(occurrences(&answer, "PBKDF2-SHA-256")
        .iter()
        .any(|place| { place["password_stretching"]["iterations"] == 600000 }));
}

#[test]
fn a_number_for_when_nothing_else_is_set_is_not_told_as_fixed() {
    let ruby = "require 'bcrypt'\nclass A\n  def self.cost; @cost ||= 10; end\n  \
                def self.a(t); BCrypt::Password.create(t, cost: cost); end\n  \
                def self.b(t); BCrypt::Password.create(t, cost: 12); end\nend\n";
    let answer = scan(ruby.as_bytes(), "a.rb");
    let work: Vec<_> = occurrences(&answer, "bcrypt")
        .iter()
        .map(|place| place["password_stretching"]["cost"].clone())
        .collect();
    assert_eq!(work, [json!("chosen when it runs"), json!(12)]);
    let php = b"<?php\nfunction a($p, $s, $o = null) {\n  $o ??= 5000;\n  \
                return hash_pbkdf2('sha256', $p, $s, $o);\n}\n";
    let answer = scan(php, "a.php");
    let place = &occurrences(&answer, "PBKDF2-SHA-256")[0];
    assert_eq!(
        place["password_stretching"]["iterations"],
        "chosen when it runs"
    );
}

#[test]
fn django_takes_the_iterations_before_the_length() {
    let python = "from django.utils.crypto import pbkdf2\n\
                  def a(p, s): return pbkdf2(p, s, 720000, 32)\n\
                  def b(p, s): return pbkdf2(p, s, iterations=1000)\n";
    let answer = scan(python.as_bytes(), "a.py");
    let work: Vec<_> = occurrences(&answer, "PBKDF2")
        .iter()
        .map(|place| place["password_stretching"]["iterations"].clone())
        .collect();
    assert_eq!(work, [720000, 1000]);
}

#[test]
fn a_dotnet_program_keeps_its_names_when_its_numbers_are_too_much() {
    let bytes = include_bytes!("corpus/built/Planted.dll");
    let scan = |work| {
        let limits = Limits {
            work,
            ..Limits::default()
        };
        let mut reader = Cryptography::new([]);
        walk::bytes(bytes, "Planted.dll", &mut [&mut reader], limits)
    };
    let work = |answer: &Value| {
        let all = answer["findings"]["cryptography"].as_array().unwrap();
        let mut places = all
            .iter()
            .filter(|finding| finding["name"] == "PBKDF2-SHA-256")
            .flat_map(|finding| finding["occurrences"].as_array().unwrap());
        places
            .next()
            .map(|place| place["password_stretching"].is_object())
    };
    // From too little for anything to enough for all of it.
    let steps: Vec<_> = (1..200).map(|step| work(&scan(step * 5000))).collect();
    let first = |wanted| steps.iter().position(|step| *step == wanted).unwrap();
    assert!(first(None) < first(Some(false)), "{steps:?}");
    assert!(first(Some(false)) < first(Some(true)), "{steps:?}");
}
