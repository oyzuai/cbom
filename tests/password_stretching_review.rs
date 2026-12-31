#[allow(dead_code)]
mod made;

use oyzu_cbom::{
    crypto::Cryptography,
    walk::{self, Limits},
};
use serde_json::{json, Value};

fn scan(path: &str, bytes: &[u8], source: bool) -> Value {
    let mut detector = if source {
        Cryptography::of_source([])
    } else {
        Cryptography::new([])
    };
    walk::bytes(bytes, path, &mut [&mut detector], Limits::default())
}

fn work(answer: &Value, family: &str, key: &str) -> Vec<(String, Value)> {
    answer["findings"]["cryptography"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|algorithm| {
            let name = algorithm["name"].as_str()?;
            name.starts_with(family).then_some((name, algorithm))
        })
        .flat_map(|(name, algorithm)| {
            algorithm["occurrences"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(move |at| {
                    Some((name.to_owned(), at["password_stretching"].get(key)?.clone()))
                })
        })
        .collect()
}

fn reasons(answer: &Value) -> String {
    answer["detectors"][0]["parts"].to_string()
}

#[test]
fn overflowing_spring_work_is_left_open_in_java_and_kotlin() {
    let import = "import org.springframework.security.crypto.password.Pbkdf2PasswordEncoder";
    for (expression, expected) in [
        ("0x7fffffff + 1", json!("chosen when it runs")),
        ("1_000_000_000 * 3", json!("chosen when it runs")),
        ("100_000 + 2", json!(100002)),
        ("50_001 * 2", json!(100002)),
    ] {
        let java = format!(
            "{import}; class Encoders {{ Object make() {{ return new Pbkdf2PasswordEncoder(\"x\", 16, {expression}, 256); }} }}"
        );
        let kotlin =
            format!("{import}\nfun make() = Pbkdf2PasswordEncoder(\"x\", 16, {expression}, 256)\n");
        for (file, source) in [("Encoders.java", java), ("Encoders.kt", kotlin)] {
            let answer = scan(file, source.as_bytes(), true);
            let iterations: Vec<_> = work(&answer, "PBKDF2", "iterations")
                .into_iter()
                .map(|(_, value)| value)
                .collect();
            assert_eq!(
                iterations.as_slice(),
                std::slice::from_ref(&expected),
                "{file}: {expression}: {answer}"
            );
        }
    }
}

#[test]
fn spring_legacy_overloads_and_mutable_prfs_are_read_in_source_and_classes() {
    let java = br"
import org.springframework.security.crypto.password.Pbkdf2PasswordEncoder;
import org.springframework.security.crypto.password.Pbkdf2PasswordEncoder.SecretKeyFactoryAlgorithm;
class Legacy {
    Object three(String word) { return new Pbkdf2PasswordEncoder(word, 100001, 256); }
    Object four(String word) { return new Pbkdf2PasswordEncoder(word, 16, 100002, 256); }
    Object two(String word) { return new Pbkdf2PasswordEncoder(word, 17); }
    Object changed(String word) {
        Pbkdf2PasswordEncoder p = new Pbkdf2PasswordEncoder(word, 16, 100004, 256);
        p.setAlgorithm(SecretKeyFactoryAlgorithm.PBKDF2WithHmacSHA256);
        p.setEncodeHashAsBase64(true);
        return p;
    }
}
class LegacySubclass extends Pbkdf2PasswordEncoder {
    LegacySubclass(String word) { super(word, 100005, 256); }
}
class LegacyShared {
    private final Pbkdf2PasswordEncoder encoder;
    LegacyShared(String word) {
        encoder = new Pbkdf2PasswordEncoder(word, 16, 100006,
            SecretKeyFactoryAlgorithm.PBKDF2WithHmacSHA512);
    }
    void configure(SecretKeyFactoryAlgorithm algorithm) {
        encoder.setAlgorithm(algorithm);
    }
}";
    let class = include_bytes!("corpus/src/java/framework-review/legacy.jar");
    for (file, contents, source) in [
        ("Legacy.java", &java[..], true),
        ("legacy.jar", &class[..], false),
    ] {
        let answer = scan(file, contents, source);
        let settings = work(&answer, "PBKDF2", "iterations");
        for expected in [
            json!(100001),
            json!(100002),
            json!(100004),
            json!(100005),
            json!("default applies"),
        ] {
            assert!(
                settings.iter().any(|(_, one)| *one == expected),
                "{file}: {expected}: {answer}"
            );
        }
        assert!(
            !settings.iter().any(|(_, one)| *one == json!(256)),
            "{answer}"
        );
        assert!(
            !settings.contains(&("PBKDF2-SHA-1".into(), json!(100004))),
            "{answer}"
        );
        assert!(
            !reasons(&answer).contains("setEncodeHashAsBase64"),
            "{answer}"
        );
        if source {
            assert!(
                settings.contains(&("PBKDF2".into(), json!(100006))),
                "{answer}"
            );
            assert!(
                !settings.contains(&("PBKDF2-SHA-512".into(), json!(100006))),
                "{answer}"
            );
        }
    }
    let kotlin = br"
import org.springframework.security.crypto.password.Pbkdf2PasswordEncoder
fun encoder(word: String) = Pbkdf2PasswordEncoder(word, 90004, 256)
";
    let answer = scan("Legacy.kt", kotlin, true);
    assert!(
        work(&answer, "PBKDF2", "iterations")
            .iter()
            .any(|(_, one)| *one == json!(90004)),
        "{answer}"
    );
}

#[test]
fn spring_constructor_references_and_inheritance_name_the_encoder() {
    let java = br"
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
class Factory {
    java.util.function.Supplier<Object> factory = BCryptPasswordEncoder::new;
    Object noRandom() { return new BCryptPasswordEncoder(BCryptPasswordEncoder.BCryptVersion.$2B, null); }
}
class Inherited extends BCryptPasswordEncoder {
    Inherited() { super(6); }
}";
    let source = scan("Factory.java", java, true);
    assert!(
        work(&source, "bcrypt", "cost")
            .iter()
            .any(|(_, one)| one["default"] == 10),
        "{source}"
    );
    let class = include_bytes!("corpus/src/java/framework-review/legacy.jar");
    for answer in [source, scan("legacy.jar", class, false)] {
        assert!(
            answer["findings"]["cryptography"]
                .to_string()
                .contains("bcrypt"),
            "{answer}"
        );
        assert!(
            !reasons(&answer).contains("BCryptPasswordEncoder"),
            "{answer}"
        );
    }
}

#[test]
fn noble_scrypt_reads_bounded_literal_powers() {
    let source = br"
import { scrypt } from '@noble/hashes/scrypt.js';
export function derive(word, salt, n) {
  scrypt(word, salt, { N: 2 ** 16, r: 8, p: 1 });
  scrypt(word, salt, { N: (1 << 15), r: 8, p: 1 });
  scrypt(word, salt, { N: 2 ** n, r: 8, p: 1 });
  scrypt(word, salt, { N: 2 ** 100, r: 8, p: 1 });
  scrypt(word, salt, { N: 1 << 48, r: 8, p: 1 });
}";
    let answer = scan("derive.mjs", source, false);
    let settings = work(&answer, "scrypt", "n")
        .into_iter()
        .map(|(_, value)| value)
        .collect::<Vec<_>>();
    assert_eq!(
        settings,
        [
            json!(65536),
            json!(32768),
            json!("chosen when it runs"),
            json!("chosen when it runs"),
            json!(65536)
        ],
        "{answer}"
    );
}

#[test]
fn ruby_password_creation_distinguishes_defaults_from_options() {
    let source = br"
require 'argon2'
require 'scrypt'
def derive(word, options)
  Argon2::Password.create(word)
  Argon2::Password.new
  Argon2::Password.create(word, options)
  SCrypt::Password.create(word)
  SCrypt::Password.create(word, max_time: 1)
end";
    let answer = scan("derive.rb", source, false);
    let defaults = work(&answer, "Argon2", "passes")
        .into_iter()
        .filter(|(_, value)| *value == json!("default applies"))
        .count();
    assert_eq!(defaults, 2, "{answer}");
    assert_eq!(
        work(&answer, "scrypt", "n"),
        [
            ("scrypt".into(), json!("chosen when it runs")),
            ("scrypt".into(), json!("chosen when it runs"))
        ],
        "{answer}"
    );
}

#[test]
fn csharp_web_implicit_usings_require_the_project() {
    let source = br"
using Microsoft.AspNetCore.Identity;
var builder = WebApplication.CreateBuilder(args);
builder.Services.Configure<PasswordHasherOptions>(o => o.IterationCount = 120001);
";
    let project = br#"<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup>
        <TargetFramework>net10.0</TargetFramework>
        <ImplicitUsings>enable</ImplicitUsings>
        </PropertyGroup></Project>"#;
    let with_project = made::zip(&[
        ("app/app.csproj", project),
        ("app/Program.cs", source),
        ("other/Program.cs", source),
    ]);
    let answer = scan("app.zip", &with_project, true);
    assert_eq!(
        work(&answer, "PBKDF2", "iterations"),
        [("PBKDF2".into(), json!(120001))],
        "{answer}"
    );
    assert!(reasons(&answer).contains("other/Program.cs"), "{answer}");

    let answer = scan("Program.cs", source, true);
    assert!(work(&answer, "PBKDF2", "iterations").is_empty(), "{answer}");
    assert_eq!(answer["detectors"][0]["state"], "partial", "{answer}");
}

#[test]
fn tomcat_keeps_iterations_when_values_or_algorithms_are_open() {
    let xml = br#"<Server><Realm>
        <CredentialHandler className="org.apache.catalina.realm.SecretKeyCredentialHandler" iterations="${rounds:-5000}"/>
        <CredentialHandler className="org.apache.catalina.realm.SecretKeyCredentialHandler" iterations="${rounds:-5000}" algorithm="${algo}"/>
        <CredentialHandler className="org.apache.catalina.realm.SecretKeyCredentialHandler" iterations="4000" algorithm="PBEWithMD5AndDES"/>
        <CredentialHandler className="org.apache.catalina.realm.SecretKeyCredentialHandler" iterations="5000" algorithm="NotAKnownAlgorithm"/>
    </Realm></Server>"#;
    let answer = scan("server.xml", xml, false);
    assert_eq!(
        work(&answer, "PBKDF2", "iterations"),
        [("PBKDF2-SHA-1".into(), json!("chosen when it runs"))],
        "{answer}"
    );
    assert!(work(&answer, "PBES1", "iterations").is_empty(), "{answer}");
    assert!(
        answer["findings"]["cryptography"]
            .as_array()
            .unwrap()
            .iter()
            .any(|finding| finding["name"] == "PBES1"),
        "{answer}"
    );
    let notes = reasons(&answer);
    assert!(
        notes.contains("sets iterations for a handler without a supported work parameter"),
        "{answer}"
    );
    assert!(
        !notes.contains("names cryptography in a way that is not known"),
        "{answer}"
    );
}

#[test]
fn an_identity_password_hasher_is_read_where_nothing_else_of_it_is_named() {
    let source = br"using Microsoft.AspNetCore.Identity;
class Users {
    string Keep(string word) {
        var hasher = new PasswordHasher<string>();
        return hasher.HashPassword(word, word);
    }
}";
    let answer = scan("Users.cs", source, true);
    let lines: Vec<_> = answer["findings"]["cryptography"][0]["occurrences"]
        .as_array()
        .unwrap()
        .iter()
        .map(|at| at["line"].clone())
        .collect();
    assert_eq!(answer["findings"]["cryptography"][0]["name"], "PBKDF2");
    assert_eq!(lines, [json!(4), json!(5)]);
}
