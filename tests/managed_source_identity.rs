//! The CLI reports managed library choices at their source call sites.

use serde_json::Value;
use std::{fs, path::Path, process::Command};

fn scan(case: &str, files: &[(&str, &str)]) -> Value {
    let folder = Path::new(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("source-identity-{case}-{}", std::process::id()));
    let project = folder.join("src");
    fs::create_dir_all(&project).unwrap();
    for (name, code) in files {
        fs::write(project.join(name), code).unwrap();
    }
    let result = Command::new(env!("CARGO_BIN_EXE_oyzu-cbom"))
        .current_dir(&folder)
        .args(["scan", "--format", "json", "--source", "src"])
        .output()
        .unwrap();
    fs::remove_dir_all(folder).unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    serde_json::from_slice(&result.stdout).unwrap()
}

fn uses(report: &Value) -> Vec<(&str, u64, Option<&str>)> {
    let mut uses = Vec::new();
    for site in report["records"].as_array().unwrap() {
        let Some(name) = site["name"].as_str() else {
            continue;
        };
        if site["evidence"] == "library-name" {
            continue;
        }
        assert_eq!(site["evidence"], "source", "{report}");
        assert!(
            site["location"].as_str().unwrap().starts_with("src"),
            "{report}"
        );
        uses.push((
            name,
            site["line"].as_u64().unwrap(),
            site["caller"].as_str().filter(|caller| !caller.is_empty()),
        ));
    }
    uses.sort_unstable();
    uses
}

fn coverage(report: &Value, state: &str, reason: Option<&str>) {
    let records = report["records"].as_array().unwrap();
    assert_eq!(records[0]["coverage"], state, "{report}");
    if let Some(reason) = reason {
        assert!(
            records.iter().any(|record| record["unread"]
                .as_str()
                .is_some_and(|text| text.contains(reason))),
            "{report}"
        );
    }
}

const NAMESAKE: &str = r#"package local;
public class Namesake {
    public static final String KEY_ALGORITHM_ML_DSA_65 = "RSA";
    public static final String KEY_ALGORITHM_EC = "RSA";
}"#;

#[test]
fn java_explicit_android_field_wins_in_both_orders() {
    let imports = [
        "import static local.Namesake.*;",
        "import static android.security.keystore.KeyProperties.KEY_ALGORITHM_ML_DSA_65;",
    ];
    let mut answers = Vec::new();
    for (index, [a, b]) in [imports, [imports[1], imports[0]]].into_iter().enumerate() {
        let code = format!(
            r#"{a}
{b}
import java.security.KeyPairGenerator;

class Selection {{
    static KeyPairGenerator generator() throws Exception {{
        return KeyPairGenerator.getInstance(KEY_ALGORITHM_ML_DSA_65, "AndroidKeyStore");
    }}
}}"#
        );
        answers.push(scan(
            &format!("java-order-{index}"),
            &[("Namesake.java", NAMESAKE), ("Selection.java", &code)],
        ));
    }
    for answer in &answers {
        assert_eq!(
            uses(answer),
            [("ML-DSA-65", 7, Some("Selection.generator"))],
            "{answer}"
        );
        coverage(answer, "covered", None);
    }
}

#[test]
fn java_explicit_field_identity_and_local_hiding() {
    let code = r#"import static local.Namesake.*;
import static android.security.keystore.KeyProperties.KEY_ALGORITHM_EC;
import static android.security.keystore.KeyProperties.KEY_ALGORITHM_EC;
import java.security.KeyPairGenerator;
class Selection {
    static void duplicate() throws Exception {
        KeyPairGenerator.getInstance(KEY_ALGORITHM_EC, "AndroidKeyStore");
    }
    static void local() throws Exception {
        String KEY_ALGORITHM_EC = "DSA";
        KeyPairGenerator.getInstance(KEY_ALGORITHM_EC, "AndroidKeyStore");
    }
    static void runtime(String KEY_ALGORITHM_EC) throws Exception {
        KeyPairGenerator.getInstance(KEY_ALGORITHM_EC, "AndroidKeyStore");
    }
}
"#;
    let answer = scan(
        "java-hiding",
        &[("Namesake.java", NAMESAKE), ("Selection.java", code)],
    );
    assert_eq!(
        uses(&answer),
        [
            ("DSA", 11, Some("Selection.local")),
            ("EC", 7, Some("Selection.duplicate"))
        ],
        "{answer}"
    );
    coverage(
        &answer,
        "partial",
        Some("an algorithm is chosen when it runs"),
    );
}

#[test]
fn java_conflicting_explicit_fields_leave_the_choice_open() {
    let code = r#"import static local.Namesake.KEY_ALGORITHM_EC;
import static android.security.keystore.KeyProperties.KEY_ALGORITHM_EC;
import java.security.KeyPairGenerator;
class Selection {
    static void conflict() throws Exception {
        KeyPairGenerator.getInstance(KEY_ALGORITHM_EC, "AndroidKeyStore");
    }
}
"#;
    let answer = scan(
        "java-conflict",
        &[("Namesake.java", NAMESAKE), ("Selection.java", code)],
    );
    assert!(uses(&answer).is_empty(), "{answer}");
    coverage(
        &answer,
        "partial",
        Some("an algorithm is chosen when it runs"),
    );
}

#[test]
fn kotlin_android_aliases_resolve_the_exact_owner_and_member() {
    let code = r#"import android.security.keystore.KeyProperties as AndroidKeys
import java.security.KeyPairGenerator as Generator
class Selection {
    fun generate() = Generator.getInstance(AndroidKeys.KEY_ALGORITHM_ML_DSA_65, "AndroidKeyStore")
    fun unknown() = Generator.getInstance(AndroidKeys.KEY_ALGORITHM_INVENTED, "AndroidKeyStore")
}
"#;
    let answer = scan("kotlin-alias", &[("Selection.kt", code)]);
    assert_eq!(
        uses(&answer),
        [("ML-DSA-65", 4, Some("Selection.generate"))],
        "{answer}"
    );
    coverage(
        &answer,
        "partial",
        Some("an algorithm is chosen when it runs"),
    );
}

#[test]
fn kotlin_user_key_properties_has_its_own_value() {
    let code = r#"import java.security.KeyPairGenerator as Generator
object KeyProperties {
    const val KEY_ALGORITHM_ML_DSA_65 = "RSA"
}
class Selection {
    fun generate() = Generator.getInstance(KeyProperties.KEY_ALGORITHM_ML_DSA_65, "AndroidKeyStore")
}
"#;
    let answer = scan("kotlin-namesake", &[("Selection.kt", code)]);
    assert_eq!(
        uses(&answer),
        [("RSA", 6, Some("Selection.generate"))],
        "{answer}"
    );
    coverage(&answer, "covered", None);
}

#[test]
fn zig_hmac_alias_resolves_at_init() {
    let code = r#"const std = @import("std");
const Mac = std.crypto.auth.hmac.sha2.HmacSha256;
pub fn start(key: []const u8) void {
    _ = Mac.init(key);
    _ = std.crypto.hash.sha2.Sha256.init(.{});
}
"#;
    let answer = scan("zig-alias", &[("choices.zig", code)]);
    assert_eq!(
        uses(&answer),
        [("HMAC-SHA-256", 4, Some("start")), ("SHA-256", 5, None)],
        "{answer}"
    );
    coverage(&answer, "covered", None);
}

#[test]
fn zig_hmac_alias_is_hidden_through_the_signature_and_body() {
    let code = r#"const std = @import("std");
const Mac = std.crypto.auth.hmac.sha2.HmacSha256;
const Container = struct {
    fn earlier(
        comptime Mac: type,
        later: @TypeOf(Mac.init("later")),
    ) error{NoKey}!@TypeOf(Mac.init("return")) {
        return Mac.init("body");
    }
    field: @TypeOf(Mac.init("field")),
    fn following() void { _ = Mac.init("following"); }
};
"#;
    let answer = scan("zig-scope", &[("choices.zig", code)]);
    assert_eq!(
        uses(&answer),
        [
            ("HMAC-SHA-256", 10, None),
            ("HMAC-SHA-256", 11, Some("following"))
        ],
        "{answer}"
    );
    coverage(
        &answer,
        "partial",
        Some("selects cryptography in Zig that could not be followed"),
    );
}

#[test]
fn zig_hmac_alias_restores_after_a_capture() {
    let code = r#"const std = @import("std");
const Mac = std.crypto.auth.hmac.sha2.HmacSha256;
const Mock = struct {
    fn init(_: []const u8) void {}
};
fn testCapture(optional: ?Mock) void {
    if (optional) |Mac| {
        Mac.init("unrelated");
    }
    _ = Mac.init("standard");
}
"#;
    let answer = scan("zig-capture", &[("choices.zig", code)]);
    assert_eq!(
        uses(&answer),
        [("HMAC-SHA-256", 10, Some("testCapture"))],
        "{answer}"
    );
    coverage(
        &answer,
        "partial",
        Some("selects cryptography in Zig that could not be followed"),
    );
}
