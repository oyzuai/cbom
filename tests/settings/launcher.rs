use super::{names, scan, state, unread};
use serde_json::json;

#[test]
fn go_curve_names_in_settings() {
    for (file, text) in [
        ("settings.ini", "curves = CurveP256,CurveP384\n"),
        ("unknown.conf", "selection = CurveP256,CurveP384\n"),
        ("settings.toml", "selection = ['CurveP256', 'CurveP384']\n"),
        ("settings.yaml", "selection: [CurveP256, CurveP384]\n"),
        (
            "settings.json",
            "{\"selection\": [\"CurveP256\", \"CurveP384\"]}",
        ),
        (".env", "CURVES=CurveP256,CurveP384\n"),
        ("openssl.cnf", "Groups = CurveP256:CurveP384\n"),
        ("stunnel.conf", "selection = CurveP256:CurveP384\n"),
        ("main.cf", "selection = CurveP256:CurveP384\n"),
        (
            "nginx.conf",
            "http {\n ssl_ecdh_curve CurveP256:CurveP384;\n}\n",
        ),
        (
            "httpd.conf",
            "SSLOpenSSLConfCmd Groups CurveP256:CurveP384\n",
        ),
        (
            "haproxy.cfg",
            "global\n ssl-default-bind-curves CurveP256:CurveP384\n",
        ),
        (
            "Caddyfile",
            "example.test {\n tls {\n  curves CurveP256 CurveP384\n }\n}\n",
        ),
        (
            "app.vmoptions",
            "-Djdk.tls.namedGroups=CurveP256,CurveP384\n",
        ),
    ] {
        let answer = scan(file, text);
        let tls = answer["findings"]["cryptography"]
            .as_array()
            .unwrap()
            .iter()
            .find(|finding| finding["name"] == "TLS")
            .unwrap_or_else(|| panic!("{file}: {answer}"));
        assert_eq!(tls["groups"], json!(["P-256", "P-384"]), "{file}: {answer}");
    }
    let answer = scan(
        "settings.ini",
        "some_list = CurveP521,X25519,X25519MLKEM768,SecP256r1MLKEM768,SecP384r1MLKEM1024,MLKEM1024\n",
    );
    assert_eq!(state(&answer), "covered", "{answer}");
    assert_eq!(
        answer["findings"]["cryptography"]
            .as_array()
            .unwrap()
            .iter()
            .find(|finding| finding["name"] == "TLS")
            .unwrap()["groups"],
        json!([
            "MLKEM1024",
            "P-521",
            "SecP256r1MLKEM768",
            "SecP384r1MLKEM1024",
            "X25519",
            "X25519MLKEM768"
        ]),
        "{answer}"
    );
}

#[test]
fn go_curve_names_are_tokens_in_settings() {
    for (file, text) in [
        (
            "settings.ini",
            "# groups = CurveP256\nnotes = use CurveP256 here\nother = CurveP256Extra",
        ),
        (
            "settings.toml",
            "description = 'CurveP256'\nother = 'prefer CurveP256'\n",
        ),
        ("notes.txt", "These servers usually use CurveP256.\n"),
    ] {
        let answer = scan(file, text);
        assert!(names(&answer).is_empty(), "{file}: {answer}");
    }
}

#[test]
fn java_launcher_argument_files() {
    let text = "# Java launcher options\n-classpath \"some folder/classes\" \n\
                \"-Djdk.tls.namedGroups=CurveP256,\\\n\
                \x20 CurveP384\" -Djdk.tls.client.protocols=TLSv1.3\n\
                MainClass -Djdk.tls.namedGroups=CurveP521\n";
    for file in [
        "startup.args",
        "launcher.argfile",
        "startup.txt",
        "app.vmoptions",
        "jvm.options",
        "jvm.options.d/local.options",
    ] {
        let answer = scan(file, text);
        assert!(names(&answer).contains(&"ECDH-P-256"), "{file}: {answer}");
        assert!(names(&answer).contains(&"ECDH-P-384"), "{file}: {answer}");
        assert!(!names(&answer).contains(&"ECDH-P-521"), "{file}: {answer}");
    }
    let answer = scan("start.sh", "java @startup.args -jar app.jar\n");
    assert!(unread(&answer).contains("argument file"), "{answer}");
    for text in [
        "java --disable-@files @startup.args\n",
        "java Main @startup.args\n",
        "java @@startup.args\n",
        "echo @startup.args\n",
    ] {
        assert!(
            !unread(&scan("start.sh", text)).contains("argument file"),
            "{text}"
        );
    }
}
