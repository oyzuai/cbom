//! Settings and scripts that are made to fool this tool, to break it, or to get
//! a password out of it.

#[path = "settings/caddy.rs"]
mod caddy;
#[path = "settings/launcher.rs"]
mod launcher;
mod limit;
#[path = "settings/postfix.rs"]
mod postfix;
#[path = "settings/sbom.rs"]
mod sbom;
#[path = "settings/stunnel.rs"]
mod stunnel;

use oyzu_cbom::{
    crypto::Cryptography,
    cyclonedx::{self, Artifact},
    sarif,
    walk::{self, Limits},
};
use serde_json::Value;
use std::{fs, path::Path, time::Instant};

fn scan(name: &str, text: &str) -> Value {
    let mut detector = Cryptography::new([]);
    let bytes = text.as_bytes();
    walk::bytes(bytes, name, &mut [&mut detector], Limits::default())
}

fn state(answer: &Value) -> &str {
    answer["detectors"][0]["state"].as_str().unwrap()
}

fn unread(answer: &Value) -> String {
    answer["detectors"][0]["parts"].to_string()
}

fn names(answer: &Value) -> Vec<&str> {
    let findings = answer["findings"]["cryptography"].as_array();
    let findings = findings.into_iter().flatten();
    findings.map(|of| of["name"].as_str().unwrap()).collect()
}

#[test]
fn openssl_groups_name_the_tls_groups() {
    let answer = scan("openssl.cnf", "[server]\nGroups = X25519:P-256\n");
    let tls = answer["findings"]["cryptography"]
        .as_array()
        .unwrap()
        .iter()
        .find(|item| item["name"] == "TLS")
        .unwrap();
    assert_eq!(tls["groups"], serde_json::json!(["P-256", "X25519"]));
}

#[test]
fn nested_property_groups_qualify_signature_choices() {
    for group in ["examples", "example"] {
        let example = scan(
            "application.properties",
            &format!("{group}.signing.signature.algorithm=Falcon-512\n"),
        );
        assert!(names(&example).is_empty(), "{example}");
        assert!(unread(&example).contains("not known"), "{example}");
    }

    for group in ["settings", "com.example", "example.com"] {
        let configured = scan(
            "application.properties",
            &format!("{group}.signing.signature.algorithm=Falcon-512\n"),
        );
        assert_eq!(names(&configured), ["Falcon-512"]);
        assert_eq!(state(&configured), "covered", "{configured}");
    }
}

#[test]
fn compact_falcon_matches_canonical_signature_settings() {
    for (file, input, field, line) in [
        (
            "tinyattest.conf",
            "# archive\narchive_signature = VALUE\n",
            "archive_signature",
            2,
        ),
        ("signer.conf", "key_type = VALUE\n", "key_type", 1),
        (
            "signer.yaml",
            "signature:\n  algorithm: VALUE\n",
            "signature.algorithm",
            2,
        ),
        (
            "signer.json",
            "{\n  \"key\": {\"type\": \"VALUE\"}\n}",
            "key.type",
            2,
        ),
        (
            "signer.properties",
            "# signer\ncom.example.signing.signature.algorithm=VALUE\n",
            "com.example.signing.signature.algorithm",
            2,
        ),
    ] {
        for (compact, canonical, parameter) in [
            ("fAlCoN512", "Falcon-512", "512"),
            ("FALCON1024", "Falcon-1024", "1024"),
        ] {
            let answer = scan(file, &input.replace("VALUE", compact));
            let baseline = scan(file, &input.replace("VALUE", canonical));
            assert_eq!(names(&answer), [canonical], "{file}: {answer}");
            let finding = &answer["findings"]["cryptography"][0];
            assert_eq!(finding, &baseline["findings"]["cryptography"][0]);
            assert_eq!(finding["family"], "Falcon");
            assert_eq!(finding["parameter"], parameter);
            assert_eq!(finding["occurrences"][0]["evidence"], "config");
            assert_eq!(places(&answer, canonical), [(field.into(), line)]);
        }
    }
}

#[test]
fn compact_falcon_requires_an_explicit_signature_or_key_type() {
    for (file, text) in [
        ("signer.yaml", "product: Falcon512\nmodel: Falcon1024\n"),
        (
            "signer.yaml",
            "crypto:\n  algorithm: Falcon512\n  suite: Falcon1024\n",
        ),
        (
            "signer.yaml",
            "reportsigalgs: Falcon512\nimpliedsignaturealgorithms: Falcon1024\n",
        ),
        ("signer.yaml", "signatureTitle: Falcon512\n"),
        ("signer.yaml", "signatureAlgorithm: Falcon512.zip\n"),
        ("signer.yaml", "signatureAlgorithm: Falcon10240\n"),
        ("signer.yaml", "signatureAlgorithm: preFalcon512\n"),
        ("signer.yaml", "examples:\n  signature: Falcon512\n"),
        ("signer.yaml", "disabled_signatures: [Falcon512]\n"),
        (
            "signer.yaml",
            "tls:\n  enabled: false\n  signatureAlgorithm: Falcon512\n",
        ),
        (
            "signer.properties",
            "examples.signing.signature.algorithm=Falcon512\n",
        ),
        ("signer.conf", "# archive_signature = Falcon512\n"),
    ] {
        let answer = scan(file, text);
        assert!(names(&answer).is_empty(), "{text}: {answer}");
    }
    let reports = written(
        "signer.yaml",
        "signatureAlgorithm: Falcon512UnexpectedValue\n",
    );
    assert!(!reports.contains("Falcon512UnexpectedValue"));
}

#[test]
fn compact_falcon_keeps_signature_lists_and_bare_names() {
    for field in ["signatureAlgorithms", "sig_algs"] {
        let list = |first| {
            scan(
                "signer.yaml",
                &format!("{field}: [Ed25519, {first}, Falcon-1024]\n"),
            )
        };
        let compact = list("Falcon512");
        let canonical = list("Falcon-512");
        assert!(names(&compact).contains(&"Falcon-512"), "{compact}");
        assert_eq!(compact["findings"], canonical["findings"]);
    }
    let bare = scan("signer.yaml", "signatureAlgorithm: Falcon\n");
    assert_eq!(names(&bare), ["Falcon"], "{bare}");
}

#[test]
fn compact_falcon_only_reads_whole_scalar_values() {
    for text in [
        "signatureAlgorithm: \"use Falcon512 as the example name\"\n",
        "key_type: \"Falcon512 is a placeholder\"\n",
        "signatureAlgorithm: \"Falcon512 -Dexample.mode=manual\"\n",
    ] {
        let answer = scan("signer.yaml", text);
        assert!(names(&answer).is_empty(), "{text}: {answer}");
    }
    let list = scan(
        "signer.yaml",
        "signatureAlgorithms: [\"vendor Falcon512 documentation\", Ed25519]\n",
    );
    assert_eq!(names(&list), ["Ed25519"], "{list}");
}

#[test]
fn vault_header_selects_the_reader() {
    for file in ["network_security_config.xml", "settings.rs", "Cargo.toml"] {
        let answer = scan(file, "$ANSIBLE_VAULT;1.1;AES256\n3132\n");
        assert_eq!(
            names(&answer),
            ["AES-CTR-256", "HMAC-SHA-256", "PBKDF2"],
            "{file}"
        );
        assert!(unread(&answer).contains("is encrypted"), "{file}");
    }
}

#[test]
fn ipsec_reports_configured_public_keys() {
    // Public test keys from Libreswan 5.3's basic raw RSA fixture.
    let config = concat!(
        "config setup\n",
        "conn configured\n",
        "    leftauth=rsa\n",
        "    leftrsasigkey=0s",
        "AQOm9dY/449sAWr8e3xtV4tJOQ1396zihfGYHkttpT6zlprRmVq8EPKX3vIo+V+SCfDI1BLkYG6cYJgQAX0m",
        "t4+VYi2H3c3e9tOPNbBQ0Bj1mfgE8f9hW7x/H8AE2OSMrDStesHaPC2MMK7WPFmxOpTT1Spzkb1ZXz5yv0ob",
        "ncWyK03nDSQ+d/l/LdadKe9wfXptorhhDEsJSgZxhHCFmo9SoYAG/cb8Pif6Fvoyg6nKgNsPSr/36VWOvSlN",
        "I6bcKrNdYqkhHr6D2Gk8AwpIjtM6EfKGWtEwZb3I9IOH/wSHMwVP4NiM/rMZTN2FQPNNbuhJFAYsH1lZBY8g",
        "sMpGP8kgfgQwfZqAbD8KiffTr9gVBDf5\n",
        "    rightrsasigkey=0s",
        "AQO9bJbr33iJs+13DaF/e+UWwsnkfZIKkJ1VQ7RiEwOFeuAme1QfygmTz/8lyQJMeMqU5T6s0fmo5bt/zCCE",
        "4CHJ8A3FRLrzSGRhWPYPYw3SZx5Zi+zzUDlx+znaEWS2Ys1f040uwVDtnG4iDDmnzmK1r4qADy5MBVyCx40p",
        "Ai67I1/b8p61feIgcBpj845drEfwXCZOsdBCYFJKsHclzuCYK0P0x1kaZAGD6k7jGiqSuFWrY91LcEcp3Om0",
        "YL9DTViPZHOVcKw1ibLCnNRiwF9WX60b5d1Jk2r1I4Lt1OfV8VXyLaImpjZTL5T7mSJcR8xtgDCIljgM9fLt",
        "N9AJ1QePae+pmc5NGneeOcQ488VRUUjv\n",
    );
    for file in ["ipsec.conf", "home.conf"] {
        let answer = scan(file, config);
        let findings = answer["findings"]["cryptography"].as_array().unwrap();
        let mut lines: Vec<u64> = findings
            .iter()
            .filter(|finding| finding["type"] == "public-key" && finding["algorithm"] == "RSA-2192")
            .map(|finding| finding["occurrences"][0]["line"].as_u64().unwrap())
            .collect();
        lines.sort_unstable();
        assert_eq!(lines, [4, 5]);
        assert!(findings
            .iter()
            .any(|finding| finding["name"] == "RSA" && finding["primitive"] == "signature"));
        assert_eq!(state(&answer), "covered", "{answer}");
        assert!(answer["detectors"][0]["parts"].is_null(), "{answer}");
    }
}

/// Everything that this tool can write about a file.
fn written(name: &str, text: &str) -> String {
    let answer = scan(name, text);
    let artifact = [Artifact {
        name,
        sha256: None,
        is_source: false,
        answer: &answer,
    }];
    let (bill, log) = (cyclonedx::bill(&artifact), sarif::log(&artifact));
    format!("{answer}\n{bill}\n{log}")
}

/// Every language, by a name that it goes by.
const FILES: &[(&str, &str)] = &[
    (
        "values.yaml",
        include_str!("corpus/src/settings/chart/values.yaml"),
    ),
    (
        "deployment.yaml",
        include_str!("corpus/src/settings/chart/templates/deployment.yaml"),
    ),
    (
        "all.yaml",
        include_str!("corpus/src/settings/kubernetes/all.yaml"),
    ),
    (
        "main.tf",
        include_str!("corpus/src/settings/terraform/main.tf"),
    ),
    (
        "plan.json",
        include_str!("corpus/built/terraform-plan.json"),
    ),
    (
        "Dockerfile",
        include_str!("corpus/src/settings/docker/Dockerfile"),
    ),
    (
        "nginx.conf",
        include_str!("corpus/src/settings/nginx/nginx.conf"),
    ),
    (
        "httpd.conf",
        include_str!("corpus/src/settings/apache/httpd.conf"),
    ),
    (
        "haproxy.cfg",
        include_str!("corpus/src/settings/haproxy/haproxy.cfg"),
    ),
    (
        "openssl.cnf",
        include_str!("corpus/src/settings/openssl/openssl.cnf"),
    ),
    (
        "sshd_config",
        include_str!("corpus/src/settings/ssh/sshd_config"),
    ),
    ("keys.sh", include_str!("corpus/src/settings/shell/keys.sh")),
    (
        "server.ps1",
        include_str!("corpus/src/settings/windows/server.ps1"),
    ),
    (
        "install.cmd",
        include_str!("corpus/src/settings/windows/install.cmd"),
    ),
    (
        "schannel.reg",
        include_str!("corpus/src/settings/windows/schannel.reg"),
    ),
    (
        "init.pp",
        include_str!("corpus/src/settings/machines/shop/manifests/init.pp"),
    ),
    (
        "default.rb",
        include_str!("corpus/src/settings/machines/cookbook/attributes/default.rb"),
    ),
    (
        "recipe.rb",
        include_str!("corpus/src/settings/machines/cookbook/recipes/default.rb"),
    ),
    (
        "main.bicep",
        include_str!("corpus/src/settings/azure/main.bicep"),
    ),
    (
        "site.json",
        include_str!("corpus/src/settings/azure/site.json"),
    ),
    (
        "Pulumi.yaml",
        include_str!("corpus/src/settings/pulumi/Pulumi.yaml"),
    ),
    (
        "Pulumi.prod.yaml",
        include_str!("corpus/src/settings/pulumi/Pulumi.prod.yaml"),
    ),
    (
        "application.properties",
        include_str!("corpus/src/settings/java/application.properties"),
    ),
    (
        "messages_en.properties",
        include_str!("corpus/src/settings/java/messages_en.properties"),
    ),
    (
        "java.security",
        include_str!("corpus/src/settings/java/java.security"),
    ),
    (
        "server.xml",
        include_str!("corpus/src/settings/java/server.xml"),
    ),
    ("web.xml", include_str!("corpus/src/settings/java/web.xml")),
    (
        "jetty-ssl-context.xml",
        include_str!("corpus/src/settings/java-servers/jetty/etc/jetty-ssl-context.xml"),
    ),
    (
        "start.ini",
        include_str!("corpus/src/settings/java-servers/jetty/start.d/https.ini"),
    ),
    (
        "realm.properties",
        include_str!("corpus/src/settings/java-servers/jetty/etc/realm.properties"),
    ),
    (
        "standalone.xml",
        include_str!("corpus/src/settings/java-servers/wildfly/configuration/standalone.xml"),
    ),
    (
        "setup.cli",
        include_str!("corpus/src/settings/java-servers/wildfly/bin/setup.cli"),
    ),
    (
        "defaultServer.xml",
        include_str!("corpus/src/settings/java-servers/liberty/defaultServer/server.xml"),
    ),
    (
        "schema.sql",
        include_str!("corpus/src/settings/sql/schema.sql"),
    ),
    (
        "web.config",
        include_str!("corpus/src/settings/dotnet/web.config"),
    ),
    (
        "app.config",
        include_str!("corpus/src/settings/dotnet/app.config"),
    ),
    (
        "applicationHost.config",
        include_str!("corpus/src/settings/iis/applicationHost.config"),
    ),
    (
        "machine.config",
        include_str!("corpus/src/settings/dotnet/machine.config"),
    ),
];

/// It has the names of algorithms in it, so that nothing leaves it out only
/// because it doesn't look like cryptography.
const SECRET: &str = "Tls-md5-7Hx9QzSecret";

#[test]
fn a_secret_is_never_repeated() {
    for (name, text) in [
        ("a.yaml", "tls:\n  password: SECRET\n  key: SECRET\n  cipher: SECRET\n"),
        ("a.yaml", "encryption_key: SECRET\nalgorithm: SECRET\njwt_alg: [SECRET, HS256]\n"),
        ("a.yaml", "ssl_ciphers: SECRET:AES128-SHA\nminTLSVersion: SECRET\ntls_groups: SECRET\n"),
        ("a.yaml", "tls: |\n  SECRET\n  sha256 SECRET\n"),
        ("a.yaml", "args: [--tls-password=SECRET, --cipher, SECRET, -pSECRET]\n"),
        ("a.yaml", "env:\n- name: TLS_KEY\n  value: SECRET\n- {name: CIPHER, value: SECRET}\n"),
        ("a.yaml", "tls: \"SECRET\n"),
        ("a.yaml", "tls: {password: SECRET\n"),
        ("a.yaml", "{{ if }}\nSECRET\n{{ end }}\ntls: {{ .Values.x }}SECRET\n"),
        ("a.yaml", "{{ include \"SECRET\" . }}\n{{ genCA \"SECRET\" 365 }}\n"),
        ("a.yaml", "apiVersion: v1\nkind: Secret\nstringData:\n  tls: SECRET\n  a.conf: |\n    ssl_ciphers SECRET;\n"),
        ("a.json", "{\"cipher\": \"SECRET\", \"tls\": {\"secret\": \"SECRET\"}"),
        ("a.tf", "variable \"tls\" {\n default = \"SECRET\"\n}\nlocals { cipher = \"SECRET\" }\n"),
        ("a.tf", "resource \"x\" \"tls\" {\n password = \"SECRET\"\n algorithm = \"SECRET\"\n"),
        ("a.tf", "x = <<EOF\ncipher SECRET\nEOF\ny = md5(\"SECRET\")\n"),
        ("Dockerfile", "FROM a\nENV TLS_PASSWORD SECRET\nENV CIPHER=SECRET\nRUN x --md5 SECRET\n"),
        ("Dockerfile", "FROM a\nRUN echo SECRET | sha256sum && SECRET\nSECRET tls\n"),
        ("nginx.conf", "server {\n ssl_password SECRET;\n ssl_ciphers SECRET;\n ssl_protocols SECRET;\n}\n"),
        ("nginx.conf", "server {\n ssl_ecdh_curve SECRET;\n set $tls \"SECRET\";\n ssl_x SECRET"),
        ("httpd.conf", "SSLEngine on\nSSLCipherSuite SECRET\nSSLProtocol SECRET\nSSLX SECRET\nSSLOpenSSLConfCmd Ciphers SECRET\n"),
        ("httpd.conf", "SSLEngine on\nSessionCryptoPassphrase SECRET\nSessionCryptoCipher SECRET\nOIDCCryptoPassphrase SECRET\nOIDCClientSecret SECRET\n"),
        ("httpd.conf", "SSLEngine on\nSSLSRPUnknownUserSeed SECRET\nSetEnv TLS_KEY SECRET\nDefine cipher SECRET\nMDPrivateKeys SECRET\nAuthLDAPURL ldap://a SECRET\n"),
        ("haproxy.cfg", "userlist a\n user b password SECRET\n user c insecure-password SECRET\n user d password $6$SECRET\n"),
        ("haproxy.cfg", "global\n ssl-default-bind-ciphers SECRET\n setenv TLS_KEY SECRET\n tune.ssl.default-dh-param SECRET\n ssl-x SECRET\n"),
        ("haproxy.cfg", "frontend a\n bind :1 ssl ca-sign-pass SECRET ciphers SECRET\n http-request deny if { x,hmac(sha256,SECRET) }\n http-request deny if { x,hmac(SECRET,SECRET),sha2(SECRET) \"SECRET\n"),
        ("haproxy.cfg", "acme a\n account-key SECRET\n keytype SECRET\nacme b\n bits SECRET\n curves SECRET\ncrt-store\n load crt SECRET bits SECRET keytype rsa\n"),
        ("httpd.conf", "<If \"md5('SECRET') == 'SECRET'\">\nRequestHeader set A \"%{sha1:SECRET}\"\nMDomain SECRET\n"),
        ("htpasswd", "SECRET:SECRET\nSECRET:{SHA}SECRET\nSECRET:$2y$05$SECRET\nSECRET:{SECRET}SECRETSECRETSECRET\n"),
        ("shadow", "SECRET:$6$SECRET$SECRET:1::\nSECRET:$SECRET$SECRET:1::\n"),
        ("a.yaml", "users:\n  inline_string: \"SECRET:{SHA}SECRETSECRETSECRET\"\n\"@type\": SECRET.DownstreamTlsContext\n"),
        ("a.yaml", "cipher_suites: [\"[SECRET|AES128-SHA]\"]\npath_config_source: {path: /SECRET/}\n"),
        ("a.yaml", "Resources:\n  A:\n    Type: AWS::RDS::DBInstance\n    Properties:\n      MasterUserPassword: SECRET\n      TlsKey: !Sub \"${A}SECRET\"\n      KeySpec: !Join [SECRET, [SECRET, !Ref SECRET]]\n"),
        ("a.yaml", "Resources:\n  A:\n    Type: AWS::EC2::Instance\n    UserData: !Base64 |\n      #!/bin/sh\n      openssl enc -aes-256-cbc -k SECRET\n      export TLS=SECRET\n"),
        ("a.json", "{\"Resources\": {\"A\": {\"Type\": \"A::B\", \"Cipher\": {\"Fn::Sub\": [\"SECRET${B}\", {\"B\": \"SECRET\"}]}, \"Tls\": {\"Fn::Tls\": \"SECRET\"}}}}"),
        ("a.yml", "- hosts: a\n  tasks:\n  - community.crypto.openssl_privatekey: {path: a, passphrase: SECRET, type: SECRET, size: SECRET}\n  - openssl_dhparam: size=SECRET\n  - luks_device: {cipher: SECRET, hash: SECRET, passphrase: SECRET, SECRET: SECRET}\n"),
        ("a.yml", "- hosts: a\n  tasks:\n  - user: {password: \"{{ 'SECRET' | password_hash('SECRET', 'SECRET') }}\"}\n  - htpasswd: {password: SECRET, hash_scheme: SECRET}\n  - shell: openssl enc -aes-256-cbc -k SECRET\n  - debug: \"{{ lookup('password', 'SECRET encrypt=SECRET') }}\"\n"),
        ("a.yml", "- hosts: a\n  tasks:\n  - lineinfile: {path: /etc/ssh/sshd_config, line: Ciphers SECRET, regexp: tls SECRET}\n  - copy: {dest: a.env, content: \"TLS_KEY=SECRET\"}\n  - uri: {url: \"https://a:SECRET@b\", password: SECRET}\n  - get_url: {url: \"https://SECRET\", checksum: \"SECRET:SECRET\"}\n"),
        ("vault.yml", "$ANSIBLE_VAULT;1.2;SECRET;SECRET\nSECRET\n"),
        ("nginx.conf.j2", "{# tls SECRET #}\nssl_ciphers {{ \"SECRET\" | hash(\"SECRET\") }};\nssl_password SECRET;\n"),
        ("sshd_config.erb", "Ciphers <%= \"SECRET\" %>\n<% tls = \"SECRET\" %>\nMACs SECRET\n"),
        ("a.cnf", "default_md = SECRET\ninput_password = SECRET\nCipherString = SECRET\nSECRET\nSECRET md5 aes\n"),
        (".env", "TLS_KEY=SECRET\nTLS_TEXT=\"one\nSECRET\"\nCIPHER=SECRET\n"),
        ("sshd_config", "Ciphers SECRET\nMACs SECRET\nKexAlgorithms SECRET,SECRET\nFingerprintHash SECRET\n"),
        ("a.sh", "openssl enc -aes-256-cbc -k SECRET -pass pass:SECRET -K SECRET\nopenssl passwd -6 SECRET\n"),
        ("a.sh", "openssl dgst -sha256 -hmac SECRET\nopenssl dgst -SECRET x\nopenssl SECRET SECRET\n"),
        ("a.sh", "mysqldump -pSECRET x\nmysql -pSECRET -e \"SELECT md5('SECRET')\"\n"),
        ("a.sh", "tool --tls-password SECRET --cipher=SECRET -k SECRET SECRET\nsshpass -p SECRET ssh a\n"),
        ("a.sh", "TLS_KEY=SECRET CIPHER='SECRET' tool\nexport MD5=SECRET\necho 'SECRET' > tls.conf\n"),
        ("a.sh", "gpg --passphrase SECRET -c x\ngpg --cipher-algo SECRET -c x\nhtpasswd -bB a b SECRET\n"),
        ("a.sh", "keytool -genkeypair -keyalg SECRET -storepass SECRET\ncurl -u a:SECRET --ciphers SECRET https://a\n"),
        ("a.sh", "cat <<EOF > a.conf\ntls SECRET\nEOF\nx <<< SECRET\n$(echo SECRET) tls\n'a SECRET b' x\n"),
        ("a.sh", "openssl enc -aes-256-cbc -k 'SECRET"),
        ("a.ps1", "$key = 'SECRET'\nConvertTo-SecureString 'SECRET' -AsPlainText -Force\nConvertTo-SecureString SECRET -Key SECRET\n"),
        ("a.ps1", "$aes = [Security.Cryptography.Aes]::Create()\n$aes.Key = 'SECRET'\n$aes.KeySize = SECRET\n$aes.Mode = 'SECRET'\n"),
        ("a.ps1", "$TlsPassword = 'SECRET'\n$h = @{ Cipher = 'SECRET'; TlsKey = \"SECRET\"; 'SECRET' = 'SECRET' }\n"),
        ("a.ps1", "New-Thing -Cipher SECRET -Algorithm 'SECRET' -TlsKey SECRET SECRET\n& 'C:\\SECRET x\\SECRET y' SECRET\n"),
        ("a.ps1", "[SECRET]::Create('SECRET')\n[Security.Cryptography.SECRET]::Create()\nNew-Object Security.Cryptography.SECRET 'SECRET'\n"),
        ("a.ps1", "[Net.ServicePointManager]::SecurityProtocol = 'SECRET'\nGet-FileHash a -Algorithm SECRET\n\"SECRET $(md5 SECRET)\"\n"),
        ("a.ps1", "$t = @'\nssl_password SECRET\n'@\niex 'openssl enc -k SECRET'\nStart-Process openssl -ArgumentList 'passwd','SECRET'\n"),
        ("a.ps1", "$x = 'SECRET\n"),
        ("a.cmd", "set TLS_KEY=SECRET\nset \"CIPHER=SECRET\"\nsetx MD5 SECRET\ncertutil -p SECRET -hashfile a SECRET\n"),
        ("a.cmd", "signtool sign /p SECRET /fd SECRET a\nmakecert -a SECRET -len SECRET a\nif \"%x%\"==\"SECRET\" tool SECRET\n"),
        ("a.cmd", "echo SECRET > tls.conf\nfor %%a in (SECRET) do tool --tls-password SECRET SECRET\n\"a SECRET\\tool.exe\" SECRET\n"),
        ("a.cmd", "reg add HKLM\\SCHANNEL\\SECRET /v Enabled /d SECRET\nreg add HKLM\\a /v TlsKey /d SECRET\nfor /f %%a in ('SECRET\n"),
        ("a.reg", "[HKLM\\SCHANNEL\\Ciphers\\SECRET]\n\"Enabled\"=dword:00000001\n[HKLM\\a]\n\"TlsKey\"=\"SECRET\"\n\"Cipher\"=\"SECRET\"\n"),
        ("a.pp", "$tls_password = 'SECRET'\n$cipher = 'SECRET'\n$x = ['SECRET', 'md5']\nSECRET { 'SECRET': tls_password => 'SECRET', cipher => 'SECRET', digest => SECRET }\n"),
        ("a.pp", "exec { 'openssl enc -k SECRET': unless => 'tool md5 SECRET', command => [['tool', 'SECRET', 'md5'], 'mysql -pSECRET'] }\nexec { 'tool SECRET openssl': }\n"),
        ("a.pp", "$a = pw_hash('SECRET', 'SECRET', 'SECRET')\n$b = md5('SECRET')\n$c = generate('/bin/openssl', 'SECRET')\n$d = Deferred('pw_hash', ['SECRET', 'SECRET'])\n$e = 'SECRET'.sha256\n"),
        ("a.pp", "ssl_pkey { 'SECRET': authentication => 'SECRET', size => 'SECRET', password => 'SECRET' }\nfile { '/a': content => @(\"SECRET\")\nssl_password SECRET;\nSECRET\n}\n"),
        ("a.pp", "include SECRET::ssl\nclass { 'SECRET': ssl_key => \"SECRET ${SECRET}\" }\n$tls = 'SECRET"),
        ("a.rb", "default['SECRET']['tls_password'] = 'SECRET'\ndefault['cipher'] = 'SECRET'\noverride['a']['ssl'] = %w(SECRET md5)\ndefault['a']['tls_key'] = \"SECRET#{SECRET}\"\n"),
        ("a.rb", "include_recipe 'SECRET'\nSECRET 'SECRET' do\n cipher 'SECRET'\n tls_password lazy { 'SECRET' }\n digest SECRET\nend\nexecute 'openssl enc -k SECRET'\nshell_out('openssl', 'SECRET')\n"),
        ("a.rb", "include_recipe 'a'\nopenssl_rsa_private_key 'SECRET' do\n key_pass 'SECRET'\n key_cipher 'SECRET'\n key_length SECRET\nend\nbash 'SECRET' do\n code <<~SECRET\n  openssl enc -k SECRET\n  SECRET\n user 'SECRET'\n"),
        ("a.bicep", "param tls string = 'SECRET'\nvar cipher = 'SECRET'\nresource a 'SECRET' = {\n tlsPassword: 'SECRET'\n algorithm: 'SECRET'\n SECRET: 1\n}\n"),
        ("a.bicep", "resource a 'A/b@1' = {\n ipsecEncryption: 'SECRET'\n dhGroup: 'SECRET'\n kty: 'SECRET'\n keys: ['SECRET', 'encrypt']\n commandToExecute: 'SECRET md5 SECRET'\n}\n"),
        ("a.bicep", "module a 'br:SECRET' = {}\nmodule b 'ts/SECRET' = {}\nvar x = '''\nssl_password SECRET;\n'''\nvar y = base64('SECRET', md5('SECRET'))\n"),
        ("a.bicep", "var tls = '${SECRET}SECRET"),
        ("a.json", "{\"$schema\": \"https://a/deploymentTemplate.json#\", \"resources\": [{\"type\": \"A/b\", \"apiVersion\": \"1\", \"properties\": {\"tlsKey\": \"[concat('SECRET', SECRET('SECRET'))]\", \"cipher\": \"[SECRET\"}}]}"),
        ("a.json", "{\"$schema\": \"https://a/deploymentParameters.json#\", \"parameters\": {\"tlsPassword\": {\"value\": \"SECRET\"}, \"algorithm\": {\"value\": [\"SECRET\"]}}}"),
        ("Pulumi.yaml", "runtime: yaml\nresources:\n  a:\n    type: tls:SECRET\n    properties:\n      tls: {fn::secret: SECRET}\n      cipher: ${SECRET}SECRET\n      algorithm: SECRET\n"),
        ("Pulumi.a.yaml", "encryptionsalt: v1:SECRET\nsecretsprovider: awskms://SECRET\nencryptedkey: SECRET\nconfig:\n  a:tls: {secure: SECRET}\n  a:cipher: SECRET\n"),
        ("a.properties", "server.ssl.key-store-password=SECRET\nserver.ssl.ciphers=SECRET\nserver.ssl.protocol=SECRET\na.cipher=ENC(SECRET)\na.tls={cipher}SECRET\n"),
        ("a.properties", "a.url=jdbc:mysql://a:SECRET@b/c?useSSL=true&password=SECRET&sslMode=SECRET\na.redis=rediss://:SECRET@b\nsasl.mechanism=SECRET\nsasl.jaas.config=a password=\"SECRET\";\n"),
        ("a.properties", "spring.security.user.password={bcrypt}SECRET\na.password={SECRET}SECRET\ntls.text=the word is SECRET\njdk.tls.namedGroups=SECRET\njdk.tls.ephemeralDHKeySize=SECRET\n"),
        ("a.properties", "securerandom.drbg.config=SECRET\nssl.secure.random.implementation=SECRET\nlistener.security.protocol.map=SECRET:SECRET\ntls.a=\\\nSECRET\n"),
        ("a.sh", "java -Djavax.net.ssl.keyStorePassword=SECRET -Dhttps.protocols=SECRET -Da.tls=SECRET -jar a.jar\nexport JAVA_OPTS='-Da.cipher=SECRET -Dtls.key=SECRET'\n"),
        ("server.xml", "<Server><Connector SSLEnabled='true' keystorePass='SECRET' ciphers='SECRET' sslProtocol='SECRET'><SSLHostConfig protocols='SECRET'><Certificate type='SECRET' certificateKeyPassword='SECRET'/></SSLHostConfig></Connector></Server>"),
        ("server.xml", "<Server><Interceptor className='a.EncryptInterceptor' encryptionAlgorithm='SECRET' encryptionKey='SECRET'/><CredentialHandler className='a.MessageDigestCredentialHandler' algorithm='SECRET'/><Realm digest='SECRET'/><Resource tlsPassword='SECRET' url='jdbc:a://b?sslmode=SECRET'/></Server>"),
        ("context.xml", "<Context><Environment name='tls.key' value='SECRET'/><Parameter name='SECRET' value='SECRET'/><Resource className='SECRET'/></Context>"),
        ("web.xml", "<web-app><auth-method>SECRET</auth-method><context-param><param-name>tls.key</param-name><param-value>SECRET</param-value></context-param><transport-guarantee>SECRET</transport-guarantee>SECRET"),
        ("jetty.xml", "<Configure class='a.SslContextFactory$Server'><Set name='KeyStorePassword'>SECRET</Set><Set name='IncludeProtocols'>SECRET</Set><Set name='IncludeCipherSuites'><Item>SECRET</Item></Set><Set name='SECRET'>SECRET</Set><Set name='secureRandomAlgorithm'>SECRET</Set></Configure>"),
        ("jetty.xml", "<Configure class='a.Server'><New class='SECRET'/><Set name='tlsKey'>SECRET</Set><Call name='setProperty'><Arg>tls.a</Arg><Arg>SECRET</Arg></Call><Call name='SECRET'><Arg>SECRET</Arg></Call></Configure>"),
        ("start.ini", "--module=SECRET\njetty.sslContext.keyStorePassword=SECRET\njetty.sslContext.includeProtocols=SECRET\na.tls=SECRET\n-Dtls.key=SECRET\nSECRET\n"),
        ("realm.properties", "SECRET: MD5:SECRET,a\nb: CRYPT:SECRET,a\nc: SECRET\n"),
        ("a.xml", "<server xmlns='urn:jboss:domain:1'><https-listener enabled-protocols='SECRET' enabled-cipher-suites='SECRET'/><credential-reference clear-text='SECRET'/><mechanism mechanism-name='DIGEST-SECRET'/><mechanism mechanism-name='#SECRET'/><property name='tls.key' value='SECRET'/><a-mapper algorithm='SECRET'/><password algorithm='SECRET'>SECRET</password></server>"),
        ("a.xml", "<server xmlns='urn:jboss:domain:1'><secret-key-credential-store key-size='SECRET'/><protocol type='SYM_ENCRYPT'><property name='sym_algorithm'>SECRET</property><property name='key_password'>SECRET</property></protocol><key-store-masked-password masked-password='SECRET'/><module-option name='hashAlgorithm' value='SECRET'/></server>"),
        ("a.cli", "embed-server\n/subsystem=elytron/a-ssl=SECRET:add(credential-reference={clear-text=SECRET},algorithm=SECRET,cipher-suite-filter=SECRET)\n/a=b/key-store=c:generate-key-pair(algorithm=SECRET,key-size=SECRET)\n/system-property=tls.key:add(value=SECRET)\n/a=b:write-attribute(name=tls,value=\"SECRET)\nopenssl SECRET\n"),
        ("server.xml", "<server><keyStore id='SECRET' password='{aes}SECRET'/><ssl sslProtocol='SECRET' enabledCiphers='SECRET' password='SECRET'/><ltpa keysPassword='SECRET'/><jwtBuilder signatureAlgorithm='SECRET' sharedKey='SECRET'/><variable name='tls.key' value='SECRET'/><user password='{hash}SECRET'/><feature>SECRET</feature><include location='SECRET'/><a jwkSigningKeySize='SECRET'>SECRET</a></server>"),
        ("applicationHost.config", "<a><providers><add name='SECRET' type='a.AesProtectedConfigurationProvider' useOAEP='SECRET' sessionKey='SECRET'/><add type='a.CngProtectedConfigurationProvider' sessionKey='SECRET'/></providers></a>"),
        ("applicationHost.config", "<a><processModel password='[enc:SECRET:SECRET:enc]'/><b tlsPassword='[enc:AesProvider:SECRET'/><oneToOneMappings><add password='SECRET' certificate='SECRET'/></oneToOneMappings></a>"),
        ("applicationHost.config", "<a><access sslFlags='SECRET'/><ftpServer><ssl serverCertHash='SECRET' controlChannelPolicy='SECRET'/></ftpServer><hsts enabled='true' redirectHttpToHttps='SECRET'/><digestAuthentication enabled='true' realm='SECRET'/></a>"),
        ("a.cmd", "appcmd set config /section:SECRET /tls:SECRET /sslFlags:SECRET\nappcmd set apppool /processModel.password:SECRET \"/+[protocol='https',a='SECRET']\"\nnetsh http add sslcert certhash=SECRET\nnetsh wlan set a key=SECRET sha1\n"),
        ("a.ps1", "Set-WebConfigurationProperty -Name tls.SECRET -Value SECRET\nSet-WebConfigurationProperty -Filter SECRET -Name sslFlags -Value SECRET\nNew-Item IIS:\\SslBindings\\SECRET -Value SECRET\n$a.AddSslCertificate('SECRET')\n"),
        ("a.sql", "CREATE USER a IDENTIFIED WITH SECRET BY 'SECRET';\nCREATE USER b PASSWORD 'SECRET';\n"),
        ("a.sql", "SELECT encrypt(x, 'SECRET', 'aes'), digest(x, 'SECRET'), hmac(x, 'SECRET', 'SECRET');\n"),
        ("a.sql", "SELECT pgp_sym_encrypt(x, 'SECRET', 'cipher-algo=SECRET');\nSET ssl_ciphers = 'SECRET';\n"),
        ("a.sql", "CREATE CERTIFICATE c ENCRYPTION BY PASSWORD = 'SECRET';\nSELECT md5('SECRET"),
        ("web.config", "<a><machineKey validation='SECRET' validationKey='SECRET' decryption='SECRET' decryptionKey='SECRET'/></a>"),
        ("web.config", "<a><machineKey validation='SHA1' validationKey='SECRET' decryption='Auto' decryptionKey='SECRET,IsolateApps'/></a>"),
        ("web.config", "<a><machineKey validationKey='SECRET' compatibilityMode='SECRET'/><httpRuntime targetFramework='SECRET'/></a>"),
        ("web.config", "<a><machineKey validation=\"SHA1\" validationKey=\"SECRET decryption=\"AES\"/></a>"),
        ("web.config", "<a><machineKey validationKey='x'SECRET/></a>"),
        ("web.config", "<a><machineKey SECRET/></a>"),
        ("web.config", "<a><add key='TlsKey' value='SECRET'/><add key='Cipher' value='SECRET'/><SECRET"),
        ("web.config", "<a><add name='a' connectionString='Server=a;Password=SECRET;Encrypt=SECRET;SslMode=SECRET;TlsVersion=SECRET'/></a>"),
        ("web.config", "<a><add name='a' connectionString='Password=\"a;Encrypt=True;SECRET=SECRET\";SECRET'/></a>"),
        ("web.config", "<a><setting name='TlsPassword'><value>SECRET</value></setting><tls>SECRET</tls></a>"),
        ("web.config", "<a><EncryptionMethod Algorithm='http://www.w3.org/2001/04/xmlenc#SECRET'/><CipherValue>SECRET</CipherValue></a>"),
        ("web.config", "<a><security mode='SECRET'><transport sslProtocols='SECRET'/><message algorithmSuite='SECRET'/></security></a>"),
        ("web.config", "<a><cryptoClass a='SECRET'/><membership hashAlgorithmType='SECRET'><add passwordFormat='SECRET'/></membership></a>"),
        ("web.config", "<a><AppContextSwitchOverrides value='Switch.SECRET=true;SECRET'/><access sslFlags='SECRET'/></a>"),
        ("web.config", "<a><user name='a' password='SECRET'/><credentials passwordFormat='SHA1'><user password='SECRET'/></credentials></a>"),
    ] {
        let said = written(name, &text.replace("SECRET", SECRET));
        assert!(!said.contains("7Hx9QzSecret"), "{name}: {text}\n{said}");
    }
    for (name, text) in FILES {
        let said = written(name, text);
        for secret in [
            "hunter2",
            "01020304",
            "41424344",
            "cGxhbnRlZC1kYXRh",
            "cGxhbnRlZC1",
            "LS0tLS1CRUdJTiB",
            "MIGHAgEA",
        ] {
            assert!(!said.contains(secret), "{name}: {said}");
        }
    }
}

#[test]
fn what_a_variable_or_a_template_chooses_is_not_guessed() {
    for (name, text) in [
        ("a.yaml", "jwt:\n  algorithm: {{ .Values.alg | default \"HS256\" }}\n"),
        ("a.yaml", "{{ if .Values.a }}\nalgorithm: {{ .Values.alg }}\n{{ end }}\n"),
        ("a.yaml", "ssl_ciphers: {{ .Values.ciphers }}\n"),
        ("a.yml", "env:\n  JWT_ALGORITHM: ${{ inputs.alg }}\n"),
        ("a.tf", "resource \"tls_private_key\" \"a\" {\n  algorithm = var.algorithm\n}\n"),
        ("a.tf", "resource \"tls_private_key\" \"a\" {\n  algorithm = var.x ? \"RSA\" : \"ED25519\"\n}\n"),
        ("a.tf", "locals {\n  cipher = \"aes-${var.bits}-gcm\"\n}\n"),
        ("plan.json", "{\"planned_values\":{\"root_module\":{\"resources\":[]}},\"resource_changes\":[{\"change\":{\"after\":{},\"after_unknown\":{\"id\":true,\"algorithm\":true}}}]}"),
        ("Dockerfile", "FROM a\nRUN openssl dgst -$HASH a\n"),
        ("Dockerfile", "FROM a\nRUN ssh-keygen -t ${TYPE:-rsa} -f a\n"),
        ("nginx.conf", "server {\n  ssl_ciphers $ciphers;\n}\n"),
        ("a.cnf", "default_md = $ENV::DIGEST\n"),
        ("a.pp", "a { 'b': ssl_ciphers => $ciphers }\n"),
        ("a.pp", "a { 'b': ssl_key => $ssl_key }\n"),
        ("a.pp", "$cipher = $old ? { true => 'aes-128-cbc', default => 'aes-256-gcm' }\n"),
        ("a.pp", "$cipher = lookup('a', String, 'first', 'aes-128-cbc')\n"),
        ("a.pp", "exec { \"openssl dgst -${hash} a\": }\n"),
        ("a.pp", "ssl_pkey { 'a': size => $size }\n"),
        ("a.pp", "$a = pw_hash($b, $kind, 'x')\n"),
        ("a.rb", "default['a']['cipher'] = node['b'] ? 'aes-128-cbc' : 'aes-256-gcm'\n"),
        ("a.rb", "include_recipe 'a'\nopenssl_dhparam 'a' do\n key_length new_resource.size\nend\n"),
        ("a.rb", "include_recipe 'a'\na 'b' do\n ssl_ciphers node['b']['ciphers']\n ssl_certificate new_resource.cert\nend\n"),
        (".env", "CIPHER=${OTHER}\n"),
        ("a.sh", "openssl enc \"-$cipher\" -in a\n"),
        ("a.sh", "openssl genpkey -algorithm \"$(cat kind)\"\n"),
        ("a.sh", "\"$TOOL\" --cipher \"$CIPHER\"\n"),
        ("web.config", "<a><machineKey validation='#{Validation}'/></a>"),
        ("web.config", "<a><machineKey validation='$(Kind)' decryption='__Kind__'/></a>"),
        ("web.config", "<a><add key='JwtAlgorithm' value='%ALG%'/></a>"),
        ("web.config", "<a><add connectionString='Server=a;Encrypt={{Encrypt}}'/></a>"),
        ("web.config", "<a><message algorithmSuite='#{Suite}'/></a>"),
        ("web.config", "<a><access sslFlags='#{Flags}'/></a>"),
        ("web.config", "<a><ftpServer><ssl serverCertHash='#{Hash}'/></ftpServer></a>"),
        ("a.properties", "server.ssl.enabled-protocols=${PROTOCOLS:TLSv1.2}\n"),
        ("a.properties", "jwt.algorithm=@alg@\n"),
        ("a.properties", "jwt.algorithm=#{systemProperties['alg']}\n"),
        ("a.sh", "java -Djdk.tls.namedGroups=$GROUPS -jar a.jar\n"),
        ("server.xml", "<Server><Connector SSLEnabled='${tls}'/></Server>"),
        ("server.xml", "<Server><Realm digest='${digest}'/></Server>"),
        ("a.sql", "SELECT digest(x, kind) FROM a;\n"),
        ("a.sql", "SELECT hmac(x, 'k', :'kind');\n"),
        ("a.sql", "SELECT encrypt(x, 'k', 'aes-' || mode);\n"),
    ] {
        let answer = scan(name, text);
        let named = names(&answer);
        assert!(named.iter().all(|name| *name == "TLS"), "{text}: {named:?}");
        assert_ne!(state(&answer), "covered", "{text}");
        let said = unread(&answer);
        assert!(said.contains("a variable or template chooses"), "{text}: {said}");
    }
}

#[test]
fn what_is_turned_off_is_not_in_use() {
    for (name, text, gone) in [
        (
            "nginx.conf",
            "server { ssl_ciphers AES128-SHA:RC4-SHA:!RC4; }\n",
            "RC4",
        ),
        (
            "nginx.conf",
            "server { ssl_ciphers DES-CBC3-SHA:AES128-SHA:-3DES; }\n",
            "3DES",
        ),
        ("a.yaml", "tls:\n  enabled: false\n", "TLS"),
        ("a.yaml", "tls: false\n", "TLS"),
        (
            "a.tf",
            "resource \"aws_ebs_volume\" \"a\" {\n  encrypted = false\n}\n",
            "AES",
        ),
        ("sshd_config", "Port 22\nMACs -hmac-md5\n", "MD5"),
        (
            "web.config",
            "<a><!-- <machineKey validation='MD5'/> --></a>",
            "MD5",
        ),
        (
            "web.release.config",
            "<a><machineKey validation='MD5' xdt:Transform='Remove'/></a>",
            "MD5",
        ),
        (
            "web.config",
            "<a><add connectionString='Server=a;Encrypt=False;SslMode=None'/></a>",
            "TLS",
        ),
        (
            "web.config",
            "<a><access sslFlags='None'/><forms requireSSL='false'/></a>",
            "TLS",
        ),
        ("a.sh", "# md5sum a\necho md5\n", "MD5"),
        (
            "a.properties",
            "server.ssl.enabled=false\nserver.ssl.ciphers=TLS_AES_128_GCM_SHA256\n",
            "TLS",
        ),
        (
            "a.properties",
            "jdk.tls.disabledAlgorithms=RC4, MD5\n#a.digest=MD5\n! a.digest=MD5\n",
            "MD5",
        ),
        (
            "server.xml",
            "<Server><Connector SSLEnabled='false'><SSLHostConfig protocols='TLSv1.2'/></Connector></Server>",
            "TLS",
        ),
        (
            "server.xml",
            "<Server><!-- <Connector SSLEnabled='true'/> --><Connector scheme='https' secure='true'/></Server>",
            "TLS",
        ),
        (
            "a.yaml",
            "ssl:\n  enabled: false\n  a: {key-store: a.p12, protocol: TLSv1.2}\n",
            "TLS",
        ),
        (
            "a.sql",
            "-- md5('a')\n/* sha1('a') */ SELECT 'md5(1)';\n",
            "MD5",
        ),
    ] {
        let answer = scan(name, text);
        let named = names(&answer);
        assert!(
            !named.iter().any(|name| name.contains(gone)),
            "{text}: {named:?}"
        );
    }
    let answer = scan("a.yaml", "ssl_protocols: \"all -SSLv3 -TLSv1\"\n");
    let versions = answer["findings"].to_string();
    assert!(
        !versions.contains("SSLv3") && !versions.contains("\"1.0\""),
        "{versions}"
    );
    assert!(unread(&answer).contains("as a group"), "{answer}");
}

#[test]
fn what_is_not_written_correctly_is_reported() {
    for (name, text) in [
        ("a.yaml", "tls:\n  a: \"never ends\n  cipher: aes-128-gcm\n"),
        ("a.yaml", "a: {b: [c}\ncipher: aes-128-gcm\n"),
        ("a.yaml", "a: {{ .Values.a\ncipher: aes-128-gcm\n"),
        ("a.json", "{\"a\": [1, 2}\n"),
        (
            "a.tf",
            "resource \"a\" \"b\" {\n  cipher = \"aes-128-gcm\"\n",
        ),
        ("a.tf", "a = <<EOF\ncipher\n"),
        ("Dockerfile", "FROM a\nRUN <<EOF\nmd5sum a\n"),
        ("nginx.conf", "server {\n  ssl_protocols TLSv1.2;\n"),
        ("a.sh", "echo 'never ends\nmd5sum a\n"),
        ("a.sh", "cat <<EOF\nmd5sum a\n"),
        ("a.sql", "SELECT 'never ends;\nSELECT md5(a);\n"),
        ("web.config", "<a><machineKey validation='SHA1'></a>"),
        (
            "web.config",
            "<a b='never ends><machineKey validation='SHA1'/></a>",
        ),
        ("web.config", "<a><!-- never ends"),
    ] {
        let answer = scan(name, text);
        let said = unread(&answer);
        assert!(said.contains("not written correctly"), "{text}: {said}");
    }
}

/// Numbers that look random and are the same in each run.
struct Numbers(u64);

impl Numbers {
    fn below(&mut self, end: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 % end.max(1) as u64) as usize
    }
}

#[test]
fn damaged_settings() {
    const ODD: &[u8] = b"\"'`{}[]()$<>#\\|&;:=,-*/%!~@\n\t \0\x01\xff\xc3";
    let mut numbers = Numbers(0x9e37_79b9_7f4a_7c15);
    for (name, text) in FILES {
        for round in 0..150 {
            let mut bytes = text.as_bytes().to_vec();
            if round % 3 == 0 {
                bytes.truncate(numbers.below(bytes.len()));
            }
            for _ in 0..numbers.below(6) {
                let at = numbers.below(bytes.len());
                let odd = ODD[numbers.below(ODD.len())];
                match numbers.below(3) {
                    0 if at < bytes.len() => bytes[at] = odd,
                    1 if at < bytes.len() => drop(bytes.remove(at)),
                    _ => bytes.insert(at, odd),
                }
            }
            let mut detector = Cryptography::new([]);
            let answer = walk::bytes(&bytes, name, &mut [&mut detector], Limits::default());
            // A reader that breaks is caught, and it says so.
            assert!(!unread(&answer).contains("broke"), "{name}: {answer}");
        }
    }
}

#[test]
fn a_text_cannot_take_long() {
    let many = |part: &str| part.repeat(limit::size(2 << 20) / part.len());
    let long = |part: &str| part.repeat(limit::size(256 << 10) / part.len());
    let mut texts: Vec<(&str, String)> = Vec::new();
    for part in [
        "[",
        "{a: ",
        "- ",
        "\"",
        "'",
        "a: b\n",
        "- a\n",
        "a:\n- ",
        "? ",
        "&a ",
        "*a\n",
        "{{",
        "{{ if }}",
        "{{ sha256sum }}",
        "cipher: aes\n",
        "| \n",
        "---\n",
        "tls: RC4:!RC4:\n",
        " a\n",
        "- - a\n",
        "a: >\n",
    ] {
        texts.push(("a.yaml", many(part)));
    }
    for part in ["{\"a\":", "[1,", "{\"tls\":{\"cipher\":\"RC4\"}},"] {
        texts.push(("a.json", format!("[{}", many(part))));
    }
    for part in [
        "a {\n",
        "a = [",
        "\"${",
        "a = <<E\n",
        "a = md5(",
        "/*",
        "a = 1\n",
        "a = \"x\"\n",
        "(",
        "${md5(\"a\")}",
        "tls = \"RC4\"\n",
    ] {
        texts.push(("a.tf", many(part)));
    }
    for part in [
        "RUN <<A <<B\n",
        "RUN a \\\n",
        "ENV A=B\n",
        "RUN md5sum a\n",
        "ONBUILD ",
        "RUN [\"a\"]\n",
        "#\n",
    ] {
        texts.push(("Dockerfile", format!("FROM a\n{}", many(part))));
    }
    for part in [
        "a {",
        "a b;",
        "ssl_ciphers AES128-SHA;",
        "\"",
        "}",
        "ssl_ciphers !RC4:",
        "a ",
    ] {
        texts.push((
            "nginx.conf",
            format!("server {{ listen 443 ssl;\n{}", many(part)),
        ));
    }
    for part in [
        "[a]\n",
        "a = $b",
        "a = b\\\n",
        "Ciphers = RC4:!RC4\n",
        "a",
        "$ENV::",
    ] {
        texts.push(("a.cnf", many(part)));
    }
    for part in ["Ciphers aes128-ctr\n", "Ciphers !a,", "Match all\n"] {
        texts.push(("sshd_config", many(part)));
    }
    for part in [
        "$(",
        "`",
        "((",
        "${a:-",
        "<<A ",
        "<<A\n",
        "a|",
        "a;",
        "if ",
        "case a in ",
        "{ ",
        "\"$(",
        "a=(",
        "md5sum a\n",
        "sh -c '",
        "[[ ",
        "\\\n",
        "a () {\n",
        "$((",
        "openssl enc -",
        "a \"b\" ",
        "sudo ",
        "A=B ",
    ] {
        texts.push(("a.sh", format!("#!/bin/sh\n{}", many(part))));
    }
    for part in [
        "(",
        "md5(",
        "$$",
        "$a$",
        "/*",
        "'a",
        "md5(a),",
        "SELECT md5(a);\n",
        "digest(a, ",
        "\"",
        "SET a = 'b';\n",
        "CREATE FUNCTION a() AS '",
        "--\n",
    ] {
        texts.push(("a.sql", many(part)));
    }
    for part in [
        "<a>",
        "<a/>",
        "<a b='c'/>",
        "<!--",
        "<![CDATA[",
        "<machineKey validation='SHA1'/>",
        "<security mode='Transport'>",
        "<wsHttpBinding>",
        "<add key='tls' value='x;y=z;'/>",
        "&#60;",
        "& ",
        "<x>__a</x>",
        "\n<b\n c='1'\n",
    ] {
        texts.push(("web.config", format!("<a>{}", many(part))));
    }
    for part in [
        "__a",
        "%a",
        "#{a",
        "{{",
        "Encrypt=True;",
        "a=b,",
        "&lt;",
        "&",
    ] {
        let value = many(part);
        texts.push((
            "web.config",
            format!("<a><add key='a' value='{value}'/></a>"),
        ));
    }
    // A long text between many short ones would be far more than the file.
    let resource = "{\"Resources\": {\"A\": {\"Type\": \"A::B\", \"Tls\": {\"Fn::Join\": [";
    texts.push((
        "a.json",
        format!(
            "{resource}\"{}\", [{}\"a\"]]}}}}}}}}",
            many("md5 "),
            many("\"a\","),
        ),
    ));
    texts.push((
        "a.yaml",
        format!("Resources:\n A:\n  Type: A::B\n  Tls: {}a\n", many("!Sub ")),
    ));
    // Scripts of Windows.
    for part in [
        "(",
        "[",
        "@{a=",
        "\"$(",
        "\"",
        "'",
        "@'\n",
        "${",
        "$a.b",
        "$a::b",
        "[a]",
        "`",
        "a -b c ",
        "[Security.Cryptography.MD5]::Create(",
        "$a = [Security.Cryptography.Aes]::Create()\n",
        "$a.Mode = 'CBC'\n",
        "iex 'iex \"",
        "Get-FileHash a\n",
        "function a { md5 }\n",
        "SCHANNEL\\a ",
        "'SCHANNEL\\a'\n",
        "@{ Algorithm = 'SHA1' }\n",
        "-bor [Net.SecurityProtocolType]::Tls12 ",
        "a, ",
        "a | ",
        "\u{2019}",
    ] {
        texts.push(("a.ps1", many(part)));
    }
    for part in [
        "(",
        "%",
        "%a",
        "%a:",
        "!a",
        "^",
        "\"",
        "for /f %%a in ('",
        "for /f %%a in ('a') do ",
        "if a==b ",
        "if ",
        "for ",
        "(echo a) > b\n",
        "(echo a\n",
        ") > a\n",
        "echo md5 > a\n",
        "certutil -hashfile a MD5\n",
        "a & ",
        "${{ ",
        "cmd /c ",
        "call ",
        "start ",
        "set a=b\n",
    ] {
        texts.push((
            "a.cmd",
            format!("setlocal EnableDelayedExpansion\n{}", many(part)),
        ));
    }
    for part in ["[a]\n\"Tls\"=\"1.2\"\n", "[", "\"a\"=\n"] {
        texts.push(("a.reg", many(part)));
    }
    let far = "a\\".repeat(1 << 19);
    let values = many("\"Enabled\"=dword:1\n");
    texts.push(("a.reg", format!("[{far}SCHANNEL\\Ciphers\\RC4]\n{values}")));
    // Bicep, and the templates of Azure and Pulumi.
    for part in [
        "a { 'b': c => ",
        "a { 'b': c => 1 }\n",
        "a { 'b':\n",
        "a { 'b': tls_key => $c }\n",
        "'b': digest => 'md5';\n",
        "$a = ",
        "$a = $b ? { ",
        "$a = if $b { ",
        "$a.b |$c| { ",
        "A['b'] ",
        "@(A)\n",
        "@(A) ",
        "\"${",
        "\"${a}\" ",
        "md5(",
        "pw_hash(a, 'md5', ",
        "Deferred('pw_hash', [",
        "join([",
        "Sensitive(",
        "[[",
        "{ a => ",
        "exec { 'md5sum a': unless => [",
        "include md5::a, ",
        "/",
        "$tls = 'a'\n",
        "file { '/a.conf': content => 'tls {' }\n",
    ] {
        texts.push(("a.pp", many(part)));
        texts.push(("a.pp", format!("exec {{ 'a': command => {}", many(part))));
    }
    for part in [
        "a 'b' do\n",
        "a 'b' do\n tls_key c\nend\n",
        "a 'b' do\n c d\n",
        "if a\n",
        "end\n",
        "a b ",
        "tls_key b\n",
        "a { ",
        "a [",
        "a(",
        "default['a']",
        "default['a'] = [",
        "default['tls'] = 'a'\n",
        "<<A ",
        "<<A\n",
        "<<~A\nb\nA\n",
        "\"#{",
        "%w(a ",
        "%w(a b) ",
        "/a",
        "=begin\n",
        "execute 'md5sum a'\n",
        "shell_out(",
        "shell_out('a', ",
        "variables(tls: ",
    ] {
        texts.push(("a.rb", format!("include_recipe 'a'\n{}", many(part))));
        texts.push((
            "a.rb",
            format!("include_recipe 'a'\na 'b' do\n{}", many(part)),
        ));
    }
    // What is in a function is looked at for each one that it is in.
    for (name, begin, end) in [
        ("a.pp", "$a = generate('a', ", ")"),
        ("a.pp", "$a = pw_hash('a', ", ")"),
        ("a.pp", "a { 'b': c => {", "} }"),
        ("a.rb", "shell_out('a', ", ")"),
        ("a.rb", "a 'b' do\n", "end\n"),
    ] {
        let text = format!("{}1{}", begin.repeat(60_000), end.repeat(60_000));
        texts.push((name, format!("include_recipe 'a'\n{text}")));
    }
    for part in [
        "(",
        "[",
        "{a: ",
        "'",
        "'''",
        "'${",
        "'${a}",
        "'$",
        "a?b:",
        "a::b",
        "a.b",
        "a(",
        "param a string\n",
        "@a()\n",
        "@allowed(['md5'])\n",
        "var a = md5\n",
        "/*",
        "//\n",
        "module a './b' = {}\n",
        "for a in b: ",
        "if (a) ",
        "resource a 'b/c@1' = {\n",
        "resource a 'b/c@1' existing = {\n}\n",
        "a: 'TLS1_2'\n",
        "base64(",
        "base64('md5')\n",
    ] {
        texts.push(("a.bicep", many(part)));
        texts.push(("a.bicep", format!("var tls = {}", many(part))));
        texts.push((
            "a.bicep",
            format!("resource a 'b/c@1' = {{\n{}", many(part)),
        ));
    }
    let schema = "{\"$schema\": \"https://a/deploymentTemplate.json#\", \"resources\": [";
    for part in [
        "{\"type\": \"a/b\", \"apiVersion\": \"1\", \"tls\": true},",
        "{\"resources\": [",
        "{\"template\": {\"parameters\": ",
        "{\"tls\": \"[concat('a', 'b')]\"},",
        "\"[md5]\",",
    ] {
        texts.push(("a.json", format!("{schema}{}", many(part))));
    }
    for part in [
        "concat(",
        "'",
        "''",
        "a.",
        "a[",
        "concat('a'),",
        "format('{0}',",
        "(",
        "{0}",
    ] {
        let text = many(part);
        texts.push(("a.json", format!("{schema}{{\"tls\": \"[{text}]\"}}]}}")));
        let text = format!("{schema}{{\"tls\": \"[format('{text}', 'a')]\"}}]}}");
        texts.push(("a.json", text));
        let text = "[format('".to_owned() + &long("{0}") + "', '" + &long("tls ") + "')]";
        let text = format!("{schema}{{\"tls\": \"{text}\"}}]}}");
        texts.push(("a.json", text));
    }
    for part in [
        " a:\n  type: tls:PrivateKey\n",
        " - ${tls}\n",
        " - ${\n",
        " - $${\n",
        " - fn::secret: tls\n",
        " - {fn::toJSON: ",
        " tls: ${",
        "${a}",
    ] {
        let text = format!("runtime: yaml\nresources:\n{}", many(part));
        texts.push(("Pulumi.yaml", text));
    }
    // Tasks of Ansible, and what is filled in.
    let task = "- hosts: a\n  tasks:\n";
    for part in [
        "  - openssl_csr: {path: a}\n",
        "  - shell: md5sum a\n",
        "  - lineinfile: {path: sshd_config, line: MACs hmac-sha1}\n",
        "  - a: \"{{ b | hash('md5') }}\"\n",
        "  - a: {{ '\n",
        "  - a: {{ b' }}\n",
    ] {
        texts.push(("a.yml", format!("{task}{}", many(part))));
    }
    let path = "x/".repeat(1 << 19);
    let lines = many("  - lineinfile: {line: MACs hmac-sha1}\n");
    texts.push((
        "a.yml",
        format!("{task}  - copy: {{dest: {path}a.conf, content: a}}\n{lines}"),
    ));
    texts.push((
        "a.yml",
        format!("{task}  - openssl_csr: {}\n", many("a=b ")),
    ));
    texts.push(("a.yml", format!("a: \"{{{{ b {} }}}}\"\n", many("| md5 "))));
    for part in ["{# ", "{# #}", "{{ ", "{{ ' }}", "{% ' %}", "{"] {
        texts.push(("sshd_config.j2", many(part)));
        texts.push(("a.conf.j2", many(part)));
    }
    for part in ["<%", "<%=%>", "<% %>", "<"] {
        texts.push(("a.conf.erb", many(part)));
    }
    texts.push(("a.cfg", many("acme a\n keytype RSA\n bits 2048\n")));
    texts.push(("a.conf", format!("<If \"{}\">\n", many("md5( "))));
    let many_attributes = many("a='1' ");
    texts.push(("web.config", format!("<a {many_attributes}/>")));
    for part in [
        "\\\n",
        "a\\\n",
        "a.ssl.enabled=false\n",
        "a.cipher=RC4\n",
        "a=the {0} md5\n",
        "=",
        "\\u0041",
    ] {
        texts.push(("a.properties", many(part)));
    }
    texts.push((
        "a.properties",
        format!("a.ssl.enabled=false\n{}=1\n", many("a.")),
    ));
    for part in ["<ssl serverCertHash='1'>", "<add>", "<add a='1'/>"] {
        texts.push(("a.config", format!("<ftpServer>{}", many(part))));
    }
    for part in [
        "<Connector SSLEnabled='true'>",
        "<Connector SSLEnabled='true' ciphers='RC4-SHA'/>",
        "<OpenSSLConfCmd name='Groups' value='X25519'/>",
        "<param-name>md5</param-name>",
        "&a;",
    ] {
        texts.push(("server.xml", format!("<Server>{}", many(part))));
    }
    for (name, start, part) in [
        ("a.xml", "<Configure>", "<New class='a.SslContextFactory'>"),
        ("a.xml", "<Configure>", "<Set name='md5'>md5"),
        (
            "a.xml",
            "<server xmlns='urn:jboss:'>",
            "<protocol name='tls' type='SYM_ENCRYPT'>md5",
        ),
        (
            "a.xml",
            "<server xmlns='urn:jboss:'>",
            "<ssl protocols='TLSv1.2 a' cipher-suite-filter='RC4-SHA'/>",
        ),
        ("a.xml", "<server>", "<jwtBuilder><signatureAlgorithm>RS256"),
        ("a.cli", "batch\n/a=b:add(", "c=[{"),
        ("a.cli", "batch\n/a=b:add(", "tls={md5=md5,"),
        ("a.cli", "batch\n", "/a=b:add(md5=md5)\n"),
        ("a.cli", "batch\n", "\\\n"),
        ("start.ini", "", "--module=ssl\n"),
    ] {
        texts.push((name, format!("{start}{}", many(part))));
    }
    // One long name, for all that is in it.
    let word = long("a");
    let settings: String = (0..20_000).map(|at| format!(" tls{at}='md5'")).collect();
    let inner = many("<b>md5</b><Item>md5</Item>");
    texts.push((
        "a.xml",
        format!("<server xmlns='urn:jboss:'><{word}{settings}/>"),
    ));
    texts.push(("server.xml", format!("<server><{word}{settings}/>")));
    texts.push(("server.xml", format!("<server><{word}>{inner}</{word}>")));
    texts.push((
        "a.xml",
        format!("<Configure><Set name='{word}'>{inner}</Set>"),
    ));
    let settings = settings.replace(" tls", ",tls").replace('\'', "");
    texts.push(("a.cli", format!("batch\n/{word}=b:add({settings})\n")));
    // One value alone.
    for (name, start, part) in [
        ("a.yaml", "ssl_ciphers: ", "RC4-SHA:"),
        ("a.yaml", "ssl_ciphers: ", "!RC4:RC4-SHA:"),
        ("a.yaml", "algorithm: ", "HS256,"),
        ("a.yaml", "ssl_protocols: ", "TLSv1.2 "),
        ("a.yaml", "tls_groups: ", "X25519:"),
        ("sshd_config", "Ciphers ", "aes128-ctr,"),
        ("a.sh", "openssl ciphers ", "RC4-SHA:"),
        ("a.sh", "echo ", "md5 "),
        ("a.sh", "java ", "-Da.md5=md5 "),
        ("a.config", "<access sslFlags='", "Ssl,"),
        ("a.config", "<access sslFlags='", "#{a}"),
        ("a.cmd", "appcmd set config ", "/sslFlags:Ssl "),
        ("a.cmd", "appcmd set config ", "/bindings:https "),
        ("a.cmd", "netsh ", "sha1 "),
        ("a.sh", "export JAVA_OPTS='", "-Da.md5=md5 "),
        ("a.properties", "a=", "${"),
        ("a.properties", "a=", "${a}"),
        ("a.properties", "a=", "@a"),
        ("a.properties", "a=", "ssl://a,"),
        ("a.properties", "a=b://c?", "sslmode=require&"),
        ("a.properties", "server.ssl.enabled-protocols=", "TLSv1.2,"),
        ("a.properties", "jdk.tls.namedGroups=", "x25519,"),
        ("a.properties", "sasl.enabled.mechanisms=", "SCRAM-SHA-256,"),
        ("a.properties", "listener.security.protocol.map=", "A:SSL,"),
        ("a.properties", "securerandom.drbg.config=", "sha-512,"),
        (
            "server.xml",
            "<Server><Connector SSLEnabled='true' sslEnabledProtocols='",
            "all-TLSv1+",
        ),
        ("web.config", "<a sslProtocols='", "Tls12,"),
    ] {
        texts.push((name, format!("{start}{}\n", long(part))));
    }
    let threads: Vec<_> = (0..4)
        .map(|own| {
            let part: Vec<_> = texts.iter().skip(own).step_by(4).cloned().collect();
            std::thread::spawn(move || {
                for (name, text) in part {
                    let start = Instant::now();
                    if std::env::var_os("SHOW").is_some() {
                        eprintln!("begin {name} {}", &text[..text.floor_char_boundary(40)]);
                    }
                    let answer = scan(name, &text);
                    let took = start.elapsed();
                    let begins: String = text.chars().take(50).collect();
                    assert!(took < limit::seconds(20), "{name} {begins:?}: {took:?}");
                    let size = answer.to_string().len();
                    assert!(size < 4 << 20, "{name} {begins:?}: {size} bytes");
                    if std::env::var_os("SHOW").is_some() {
                        eprintln!("{took:?} {name} {begins:?}");
                    }
                }
            })
        })
        .collect();
    for thread in threads {
        thread.join().unwrap();
    }
}

#[test]
fn a_place_is_the_line_in_the_file() {
    let built = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/built");
    for (file, code, name) in [
        ("keys.sh", "sha1sum < a", "SHA-1"),
        ("keys.sh", "ssl_protocols TLSv1.2", "TLS"),
        ("schema.sql", "'sha224'", "HMAC-SHA-224"),
        ("Dockerfile", "dhparam", "DH-2048"),
        ("kubernetes.yaml", "-sha3-512", "SHA3-512"),
        ("nginx.conf", "Ciphersuites", "ChaCha20-Poly1305"),
        ("sshd_config", "umac", "UMAC"),
    ] {
        let text = fs::read_to_string(built.join(file)).unwrap();
        let line = 1 + text.lines().position(|line| line.contains(code)).unwrap();
        let answer = scan(file, &text);
        let findings = answer["findings"]["cryptography"].as_array().unwrap();
        let found = findings.iter().any(|finding| {
            finding["name"] == name && finding.to_string().contains(&format!("\"line\":{line},"))
        });
        assert!(found, "{file}: {name} in line {line}: {answer}");
    }
}

#[test]
fn tls_fields_take_complete_named_version_literals() {
    for (minor, version) in [(0, "1.0"), (1, "1.1"), (2, "1.2"), (3, "1.3")] {
        for value in [
            format!("TLSv{version}"),
            format!("TLS {version}"),
            format!("TLS{version}"),
            format!("VersionTLS1{minor}"),
            format!("TLS_1_{minor}"),
            format!("TLSV1_{minor}"),
        ] {
            let answer = scan("transfer.conf", &format!("retries=2\nupload_tls={value}\n"));
            assert_eq!(names(&answer), ["TLS"], "{value}: {answer}");
            assert_eq!(
                answer["findings"]["cryptography"][0]["versions"],
                serde_json::json!([version]),
                "{value}: {answer}"
            );
            assert_eq!(places(&answer, "TLS"), [("upload_tls".into(), 2)]);
        }
    }
    for field in ["tls", "uploadTLS", "upload-tls", "transfer.upload_tls"] {
        let answer = scan("transfer.yaml", &format!("{field}: tlsv1.3\n"));
        assert_eq!(names(&answer), ["TLS"], "{field}: {answer}");
        assert_eq!(
            answer["findings"]["cryptography"][0]["versions"],
            serde_json::json!(["1.3"])
        );
    }
    let legacy = scan("transfer.conf", "upload_tls=TLSv1\n");
    assert_eq!(names(&legacy), ["TLS"], "{legacy}");
    assert_eq!(
        legacy["findings"]["cryptography"][0]["versions"],
        serde_json::json!(["1.0"])
    );
    for (file, text) in [
        ("transfer.yaml", "upload_tls: [TLSv1.2, TLSv1.3]\n"),
        ("transfer.toml", "upload_tls = ['TLSv1.2', 'TLSv1.3']\n"),
    ] {
        let answer = scan(file, text);
        assert_eq!(names(&answer), ["TLS"], "{answer}");
        assert_eq!(
            answer["findings"]["cryptography"][0]["versions"],
            serde_json::json!(["1.2", "1.3"])
        );
    }
}

#[test]
fn tls_literals_leave_switches_and_policy_names_to_their_own_readers() {
    for (field, value) in [
        ("upload_tls", "TLSv1.2_20xx"),
        ("upload_tls", "TLSv1.2_2099"),
        ("upload_tls", "TLSv1.2_2021"),
        ("upload_tls", "TLSv1.3 trailing text"),
        ("upload_tls", "TLSv1.3 -Dexample.mode=manual"),
        ("upload_tls", "TLSv1.2,TLSv1.3"),
        ("upload_tls", "TLSv1.23"),
        ("upload_tls", "1.23"),
        ("upload_tls", "1.3"),
        ("upload_tls", "13"),
        ("upload_tls", "SSLv3"),
        ("upload_tls_alt", "TLSv1.3"),
        ("upload_tls1", "TLSv1.3"),
        ("projecttls", "TLSv1.3"),
        ("version_label", "TLSv1.3"),
    ] {
        let answer = scan("transfer.conf", &format!("{field}={value}\n"));
        assert!(names(&answer).is_empty(), "{field}={value}: {answer}");
    }
    for value in ["1", "true"] {
        let answer = scan("transfer.conf", &format!("upload_tls={value}\n"));
        assert_eq!(names(&answer), ["TLS"], "{answer}");
        assert!(answer["findings"]["cryptography"][0]["versions"].is_null());
    }
    let off = scan("transfer.conf", "upload_tls=0\n");
    assert!(names(&off).is_empty(), "{off}");
    let policy = scan("cloud.yaml", "MinimumProtocolVersion: TLSv1.2_2021\n");
    let tls = &policy["findings"]["cryptography"][0];
    assert_eq!(tls["name"], "TLS", "{policy}");
    assert!(tls["suites"].to_string().contains("TLS_AES_128_GCM_SHA256"));
}

#[test]
fn tls_literals_respect_negative_setting_names() {
    for (file, text) in [
        ("transfer.conf", "disable_tls=TLSv1.3\n"),
        ("transfer.conf", "disable_tls=true\n"),
        ("transfer.conf", "reject-tls=TLS_1_2\n"),
        ("transfer.conf", "disable.tls=TLSv1.3\n"),
        ("transfer.yaml", "disable_tls: TLSv1.3\n"),
        ("transfer.yaml", "skip_tls: TLS 1.3\n"),
        ("transfer.yaml", "withoutTLS: VersionTLS12\n"),
        ("transfer.yaml", "noTLS: TLSv1.2\n"),
        ("transfer.yaml", "not_tls: TLSv1.3\n"),
        ("transfer.yaml", "disallow_tls: TLSv1.3\n"),
        ("transfer.yaml", "banned_tls: TLSv1.3\n"),
        ("transfer.yaml", "disabled:\n  upload_tls: TLSv1.3\n"),
        (
            "transfer.yaml",
            "tls:\n  enabled: false\n  upload_tls: TLSv1.3\n",
        ),
        ("transfer.toml", "disable_tls = 'TLSv1.3'\n"),
        ("transfer.toml", "exclude_tls = 'TLSV1_1'\n"),
        ("transfer.toml", "[disabled]\nupload_tls = 'TLSv1.3'\n"),
    ] {
        let answer = scan(file, text);
        assert!(names(&answer).is_empty(), "{text}: {answer}");
    }
}

/// Each of these once made two functions call each other until the stack was full.
#[test]
fn a_version_that_is_written_apart_has_an_end() {
    for value in ["TLS1 2", "TLS- 1", "T LS1", "TLS1 2, T LS1 : TLS- 1"] {
        for name in ["Protocol", "MinProtocol", "ssl_protocols", "protocol"] {
            for (file, text) in [
                ("openssl.cnf", format!("{name} = {value}\n")),
                ("nginx.conf", format!("server {{ {name} {value}; }}\n")),
                ("a.yaml", format!("tls:\n  {name}: \"{value}\"\n")),
                (".env", format!("TLS_{name}=\"{value}\"\n")),
            ] {
                scan(file, &text);
            }
        }
    }
}

/// A long name is not copied for each of the many settings under it.
#[test]
fn a_long_name_is_not_used_again_and_again() {
    let long = "x".repeat(2 << 20);
    let settings = "  ssl_ciphers: zz\n".repeat(100_000);
    let head = format!("apiVersion: v1\nkind: ConfigMap\nmetadata:\n  name: {long}\n");
    let started = std::time::Instant::now();
    for (name, text) in [
        (
            "a.yaml",
            format!("ssl_{long}: [{}]\n", "zz,".repeat(200_000)),
        ),
        ("a.yaml", format!("{head}a:\n{settings}")),
        (
            "a.tf",
            format!(
                "resource \"tls_private_key\" \"{long}\" {{\n{}}}\n",
                "  algorithm = \"RSA\"\n".repeat(100_000)
            ),
        ),
    ] {
        assert!(written(name, &text).len() < 4 << 20, "{name}");
    }
    let took = started.elapsed();
    assert!(took < limit::seconds(30), "{took:?}");
}

#[test]
fn a_command_that_another_one_runs_is_read() {
    for (name, text) in [
        ("a.sh", "find . -type f -exec md5sum {} \\;\n"),
        ("a.sh", "find . -name a -o -exec md5sum {} +\n"),
        ("a.sh", "function g { md5sum x; }\ng\n"),
        ("a.sh", "trap \"openssl md5 x\" EXIT\n"),
        ("a.sh", "ssh -p 22 -i key host openssl md5 x\n"),
        ("a.sh", "f() { \"$@\"; }\nf openssl md5 x\n"),
        ("a.sh", "eval \"openssl md5 x\"\n"),
        ("a.sh", "$SUDO openssl md5 x\n"),
        ("a.sql", "EXECUTE 'select md5(1)';\n"),
        ("a.sql", "EXEC('select md5' || '(1)');\n"),
    ] {
        let answer = scan(name, text);
        let named = names(&answer);
        assert!(named.contains(&"MD5"), "{text}: {named:?}");
    }
}

/// Finding nothing in these must not look as if nothing was there.
#[test]
fn what_is_only_known_when_it_runs_is_said() {
    const RUNS: &str = "runs a command that is only known when it runs";
    const GONE: &str = "runs a script that is not there";
    const OTHER: &str = "is in the language that `SHELL` names";
    for (name, text, reason) in [
        ("a.sh", "eval \"$X\"\n", RUNS),
        ("a.sh", "eval \"$(ssh-agent -s)\"\n", RUNS),
        ("a.sh", "curl https://a/b | sh\n", RUNS),
        ("a.sh", "curl https://a/b |\n  sudo bash -s -- -y\n", RUNS),
        ("a.sh", "echo aaaa | base64 -d | bash\n", RUNS),
        ("a.sh", "sh -c \"$1\"\n", RUNS),
        ("a.sh", "\"$TOOL\" x\n", RUNS),
        ("a.sh", ". ./gone.sh\n", GONE),
        ("a.sh", "bash scripts/gone.sh\n", GONE),
        ("a.sql", "EXECUTE 'select ' || x;\n", RUNS),
        (
            "Dockerfile",
            "FROM a\nSHELL [\"python3\", \"-c\"]\nRUN import hashlib\n",
            OTHER,
        ),
    ] {
        let answer = scan(name, text);
        assert_ne!(state(&answer), "covered", "{text}");
        let said = unread(&answer);
        assert!(said.contains(reason), "{text}: {said}");
    }
    // The key, or this version of OpenSSL, decides.
    for text in [
        "openssl pkcs8 -topk8 -in a -out b\n",
        "openssl ocsp -index a -rsigner b -rkey c\n",
        "openssl ocsp -issuer a -cert b -signer c\n",
        "openssl crl -in a -gendelta b -key c\n",
    ] {
        let said = unread(&scan("a.sh", text));
        assert!(
            said.contains("its own default decides which"),
            "{text}: {said}"
        );
    }
    for text in [
        "openssl pkcs8 -topk8 -nocrypt -in a\n",
        "openssl pkcs8 -in a\n",
        "openssl ocsp -issuer a -cert b -url c\n",
        "openssl crl -in a -noout\n",
    ] {
        assert_eq!(state(&scan("a.sh", text)), "covered", "{text}");
    }
    // Everything that these run is there.
    for text in [
        "bash a.sh\n",
        ". /etc/os-release\n",
        "echo a | sh -c 'cat'\n",
    ] {
        assert_eq!(state(&scan("a.sh", text)), "covered", "{text}");
    }
}

/// The setting and line of each finding with this name.
fn places(answer: &Value, name: &str) -> Vec<(String, u64)> {
    let findings = answer["findings"]["cryptography"].as_array().unwrap();
    let places = findings
        .iter()
        .filter(|finding| finding["name"] == name)
        .flat_map(|finding| finding["occurrences"].as_array().unwrap());
    let place = |of: &Value| {
        let setting = of["symbol"].as_str().unwrap().to_owned();
        (setting, of["line"].as_u64().unwrap())
    };
    places.map(place).collect()
}

#[test]
fn repeated_fields_keep_each_value_line_and_parent() {
    let answer = scan(
        "values.yaml",
        "a:
  ssl_ciphers:
    - TLS_AES_128_GCM_SHA256
    - TLS_AES_256_GCM_SHA384
  ssl_ciphers: TLS_AES_128_GCM_SHA256
b:
  ssl_ciphers: TLS_AES_256_GCM_SHA384
env:
  - name: TLS_MIN_VERSION
    value: TLSv1.2
  - name: TLS_MAX_VERSION
    value: TLSv1.3
",
    );
    assert_eq!(
        places(&answer, "TLS"),
        [
            ("a.ssl_ciphers".to_owned(), 3),
            ("a.ssl_ciphers".to_owned(), 4),
            ("a.ssl_ciphers".to_owned(), 5),
            ("b.ssl_ciphers".to_owned(), 7),
            ("TLS_MIN_VERSION".to_owned(), 10),
            ("TLS_MAX_VERSION".to_owned(), 12),
        ]
    );
}

#[test]
fn the_keys_of_asp_net_are_told_by_their_place_alone() {
    let key = "0123456789abcdef".repeat(4);
    let text = format!(
        "<a>\n<machineKey validation='SHA1'\nvalidationKey='{key}'\ndecryption='AES'\ndecryptionKey='{key}'/></a>"
    );
    let answer = scan("web.config", &text);
    let one = |name: &str, line| vec![(name.to_owned(), line)];
    let key_of = |name: &str| places(&answer, name);
    assert_eq!(key_of("HMAC-SHA-1 secret key"), one("validationKey", 3));
    assert_eq!(key_of("AES-256 secret key"), one("decryptionKey", 5));
    for value in ["AutoGenerate,IsolateApps", "#{Key}", ""] {
        let text = format!("<a><machineKey validation='SHA1' validationKey='{value}'/></a>");
        let answer = scan("web.config", &text);
        assert_eq!(names(&answer), ["HMAC-SHA-1"], "{value}");
    }
}

#[test]
fn settings_of_the_classic_net_framework() {
    for (text, found, missed) in [
        ("<machineKey validation='AES' decryption='Auto'/>", "AES HMAC-SHA-1", ""),
        ("<machineKey validation='3DES' decryption='DES'/>", "3DES DES HMAC-SHA-1", ""),
        ("<machineKey validation='SHA1' decryption='Auto' decryptionKey='#{Key}'/>", "HMAC-SHA-1", "a variable or template"),
        ("<machineKey validation='SHA1' decryption='Auto' decryptionKey='0123456789abcdef'/>", "DES DES secret key HMAC-SHA-1", ""),
        ("<machineKey validation='alg:HMACSHA384'/>", "HMAC-SHA-384", ""),
        ("<machineKey validation='alg:Own.Hash'/>", "", "not known"),
        ("<machineKey/>", "", "its own default"),
        ("<machineKey validation='HMACSHA256' compatibilityMode='Framework20SP2'/>", "HMAC-SHA-256", "before version 4.5"),
        ("<machineKey validation='HMACSHA256' compatibilityMode='Framework45'/><httpRuntime targetFramework='4.0'/>", "HMAC-SHA-256", ""),
        ("<httpRuntime targetFramework='4.0'/>", "", "before version 4.5"),
        ("<httpRuntime targetFramework='4.5'/>", "", ""),
        ("<httpRuntime targetFramework='4.7.2'/>", "", ""),
        ("<membership><providers><add passwordFormat='Clear'/></providers></membership>", "", ""),
        ("<membership><providers><add passwordFormat='Hashed'/></providers></membership>", "", "its own default"),
        ("<membership hashAlgorithmType='SHA1'><providers><add passwordFormat='Hashed'/></providers></membership>", "SHA-1", ""),
        ("<forms><credentials passwordFormat='MD5'/></forms>", "MD5", ""),
        ("<basicHttpBinding><binding><security mode='Transport'/></binding></basicHttpBinding>", "TLS", ""),
        ("<basicHttpBinding><binding><security mode='None'/></binding></basicHttpBinding>", "", ""),
        ("<netTcpBinding><binding><security mode='Transport'/></binding></netTcpBinding>", "", "does not say with which"),
        ("<wsHttpBinding><binding><security mode='Message'/></binding></wsHttpBinding>", "", "its own default"),
        ("<wsHttpBinding><binding><security mode='Message'><message algorithmSuite='Basic128'/></security></binding></wsHttpBinding>", "AES-128 RSAES-OAEP SHA-1", ""),
        ("<transport sslProtocols='None'/>", "TLS", "as a group"),
        ("<AppContextSwitchOverrides value='Switch.System.Net.DontEnableSchUseStrongCrypto=true'/>", "", "as a group"),
        ("<AppContextSwitchOverrides value='Switch.System.Net.DontEnableSchUseStrongCrypto=false'/>", "", ""),
        ("<connectionStrings configProtectionProvider='DataProtectionConfigurationProvider'/>", "DPAPI", ""),
        ("<SignatureMethod Algorithm='http://www.w3.org/2001/04/xmldsig-more#rsa-sha256'/>", "RSASSA-PKCS1 SHA-256", ""),
        ("<DigestMethod Algorithm='http://www.w3.org/2000/09/xmldsig#sha1'/>", "SHA-1", ""),
        ("<Transform Algorithm='http://www.w3.org/2001/10/xml-exc-c14n#'/>", "", ""),
        ("<add key='StorageConnection' value='DefaultEndpointsProtocol=https;AccountName=a;AccountKey=b'/>", "TLS", ""),
        ("<runtime><assemblyBinding><dependentAssembly><assemblyIdentity name='System.Security.Cryptography.Algorithms' publicKeyToken='b03f5f7f11d50a3a'/></dependentAssembly></assemblyBinding></runtime>", "", ""),
        ("<compilation><assemblies><add assembly='BouncyCastle.Crypto, Version=1.8.0.0'/></assemblies></compilation>", "", ""),
    ] {
        let answer = scan("web.config", &format!("<configuration>{text}</configuration>"));
        let mut named = names(&answer);
        named.sort_unstable();
        assert_eq!(named.join(" "), found, "{text}: {answer}");
        let said = unread(&answer);
        match missed {
            "" => assert_eq!(state(&answer), "covered", "{text}: {said}"),
            missed => assert!(said.contains(missed), "{text}: {said}"),
        }
    }
    let answer = scan("a.config", "<a><transport sslProtocols='Tls|Tls11'/></a>");
    let versions = answer["findings"].to_string();
    assert!(
        versions.contains("\"1.0\"") && versions.contains("\"1.1\""),
        "{versions}"
    );
}

/// Settings that are in a file which isn't there could be anything.
#[test]
fn settings_that_are_not_there_are_said() {
    const GONE: &str = "includes settings that are not there";
    let nginx = |of: &str| format!("server {{\n  listen 443 ssl;\n  include {of};\n}}\n");
    let cases = [
        ("nginx.conf", nginx("/etc/nginx/ssl.conf"), "ssl.conf"),
        ("nginx.conf", nginx("conf.d/*.conf"), "conf.d/a.conf"),
        (
            "nginx.conf",
            "http { include conf.d/*.conf; }\n".to_owned(),
            "conf.d/b.conf",
        ),
        (
            "nginx.conf",
            "include conf.d/*.conf;\n".to_owned(),
            "conf.d/b.conf",
        ),
        ("nginx.conf", nginx("\"sites/$host.conf\""), ""),
        (
            "sshd_config",
            "Include /etc/ssh/sshd_config.d/*.conf\nPort 22\n".to_owned(),
            "sshd_config.d/50-a.conf",
        ),
        (
            "openssl.cnf",
            ".include /etc/ssl/other.cnf\n[req]\ndefault_md = sha256\n".to_owned(),
            "other.cnf",
        ),
        (
            "openssl.cnf",
            ".include = conf.d\n[req]\ndefault_md = sha256\n".to_owned(),
            "conf.d/a.cnf",
        ),
        (
            "web.config",
            "<configuration><system.web><machineKey configSource=\"Config\\Keys.config\"/></system.web></configuration>".to_owned(),
            "Config/Keys.config",
        ),
    ];
    for (index, (name, text, other)) in cases.into_iter().enumerate() {
        let alone = scan(name, &text);
        assert!(unread(&alone).contains(GONE), "{text}: {}", unread(&alone));
        assert_ne!(state(&alone), "covered", "{text}");
        if other.is_empty() {
            continue;
        }
        let folder = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("includes{index}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&folder);
        for (path, text) in [(name, &*text), (other, "# nothing\n")] {
            let path = folder.join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }
        let mut detector = Cryptography::new([]);
        let both = walk::artifact(&folder, "app", &mut [&mut detector], Limits::default());
        fs::remove_dir_all(folder).unwrap();
        assert!(!unread(&both).contains(GONE), "{text}: {}", unread(&both));
    }
    let said = unread(&scan("nginx.conf", &nginx("mime.types")));
    assert!(!said.contains(GONE), "{said}");
}

#[test]
fn what_protects_sections_of_net_settings_is_named() {
    let provider = |more: &str| {
        format!("<configuration><configProtectedData><providers><add name=\"p\" type=\"System.Configuration.{more}/></providers></configProtectedData></configuration>")
    };
    for (text, expected) in [
        (provider("RsaProtectedConfigurationProvider\""), vec!["3DES", "RSAES-PKCS1"]),
        (
            provider("RsaProtectedConfigurationProvider, System.Configuration\" useOAEP=\"true\" useFIPS=\"true\""),
            vec!["AES", "RSAES-OAEP"],
        ),
        (provider("DpapiProtectedConfigurationProvider\""), vec!["DPAPI"]),
        (
            "<a><connectionStrings configProtectionProvider=\"RsaProtectedConfigurationProvider\"/></a>".to_owned(),
            vec!["RSA"],
        ),
    ] {
        let answer = scan("web.config", &text);
        let mut named = names(&answer);
        named.sort_unstable();
        assert_eq!(named, expected, "{text}");
    }
    let open = provider("RsaProtectedConfigurationProvider\" useFIPS=\"#{Fips}\"");
    let said = unread(&scan("web.config", &open));
    assert!(said.contains("a variable or template chooses"), "{said}");
}

/// Each text in an element uses its name again.
#[test]
fn a_long_name_in_net_settings_is_not_used_again_and_again() {
    let long = "x".repeat(2 << 20);
    let started = Instant::now();
    for text in [
        format!(
            "<a><b name=\"{long}\">{}</b></a>",
            "<value>ssl</value>".repeat(100_000)
        ),
        format!("<{long}>{}</{long}>", "t<a/>".repeat(200_000)),
    ] {
        assert!(written("web.config", &text).len() < 4 << 20);
    }
    let took = started.elapsed();
    assert!(took < limit::seconds(30), "{took:?}");
}

#[test]
fn what_apache_and_haproxy_have_of_their_own() {
    const KEYED: &str = "its own default decides which";
    for (name, text, expected, reason) in [
        (
            "apache2/LICENSE",
            "You may\ninclude the text of TLS\n",
            vec![],
            "",
        ),
        (
            "httpd.conf",
            "SSLEngine off\nSSLProxyEngine off\n",
            vec![],
            "",
        ),
        (
            "httpd.conf",
            "<VirtualHost a>\nSSLRequireSSL\n",
            vec!["TLS"],
            "",
        ),
        (
            "httpd.conf",
            "SSLEngine on\nMDPrivateKeys secp256r1 rsa3072\n",
            vec!["EC-P-256", "RSA-3072", "TLS"],
            "",
        ),
        (
            "httpd.conf",
            "SSLEngine on\nMDPrivateKeys RSA 4096\n",
            vec!["RSA-4096", "TLS"],
            "",
        ),
        (
            "httpd.conf",
            "LoadModule a b\nMDomain a.example\n",
            vec![],
            KEYED,
        ),
        (
            "httpd.conf",
            "LoadModule a b\nSessionCryptoPassphrase a\n",
            vec![],
            KEYED,
        ),
        (
            "httpd.conf",
            "AuthType Basic\nAuthLDAPURL \"ldap://a/b?c\" STARTTLS\n",
            vec!["TLS"],
            "",
        ),
        (
            "httpd.conf",
            "AuthType Digest\nAuthDigestAlgorithm MD5-sess\n",
            vec!["MD5"],
            "",
        ),
        (
            "httpd.conf",
            "Define kind x\nSSLEngine on\nSSLCipherSuite ${kind}\n",
            vec!["TLS"],
            "a variable or template",
        ),
        (
            "httpd.conf",
            "SSLEngine on\nTLSCiphersSuppress TLS_AES_128_GCM_SHA256\n",
            vec!["TLS"],
            "only as a group",
        ),
        (
            "httpd.conf",
            "<IfModule a>\nSecRule ARGS \"@rx a\" \"id:1,t:sha1,deny\"\n",
            vec!["SHA-1"],
            "",
        ),
        (".htaccess", "AuthType Digest\n", vec!["MD5"], ""),
        (
            "haproxy.cfg",
            "listen a\n server ssl 10.0.0.1:80 # ssl\n server b c name ssl\n",
            vec![],
            "",
        ),
        (
            "haproxy.cfg",
            "listen a\n bind quic4@:443 crt ssl\n",
            vec!["TLS"],
            "",
        ),
        (
            "haproxy.cfg",
            "listen a\n http-request set-var(txn.a) str(sha1),sha2,digest(md5)\n",
            vec!["MD5", "SHA-256"],
            "",
        ),
        (
            "haproxy.cfg",
            "listen a\n http-request set-var(txn.a) b,aes_gcm_dec(256,txn.n,txn.k,txn.t)\n",
            vec!["AES-GCM-256"],
            "",
        ),
        (
            "haproxy.cfg",
            "listen a\n http-request deny if { b,jwt_verify(txn.alg,\"/a.pem\") }\n",
            vec![],
            "a variable or template",
        ),
        (
            "haproxy.cfg",
            "listen a\n bind :443 ssl ciphers \"${KINDS}\"\n",
            vec!["TLS"],
            "a variable or template",
        ),
        (
            "haproxy.cfg",
            "listen a\n bind :443 ssl 'crt\n",
            vec![],
            "not written correctly",
        ),
        (
            "haproxy.cfg",
            "userlist a\n user b password rl0Yp3SLVwNzE\n",
            vec![],
            "not known",
        ),
        ("setup.cfg", "[metadata]\nname = a\n", vec![], ""),
        (
            "httpd.conf",
            "<If \"md5(%{REQUEST_URI}) == 'x'\">\nRequestHeader set A \"%{sha1:x}\"\n</If>\n",
            vec!["MD5", "SHA-1"],
            "",
        ),
        (
            "httpd.conf",
            "RewriteCond %{REQUEST_URI} ^/md5(a|b)\n",
            vec![],
            "",
        ),
        (
            "ssl.conf",
            "NSSEngine on\n",
            vec!["TLS"],
            "",
        ),
        (
            "ssl.conf",
            "MDomain a.example\n",
            vec![],
            "its own default decides which",
        ),
        (
            "ssl.conf",
            "<MDomainSet a.example>\nMDPrivateKeys secp384r1\n",
            vec!["EC-P-384"],
            "",
        ),
        (
            "haproxy.cfg",
            "acme a\n keytype RSA\n bits 3072\n curves P-256\nacme b\n keytype ECDSA\n curves P-384\n",
            vec!["EC-P-384", "RSA-3072"],
            "",
        ),
        (
            "haproxy.cfg",
            "acme a\n directory https://a.example\nfrontend b\n bits 2048\n",
            vec![],
            "its own default decides which",
        ),
        (
            "haproxy.cfg",
            "acme a\n curves \"${A}\"\n",
            vec![],
            "a variable or template",
        ),
        (
            "haproxy.cfg",
            "crt-store\n load crt a.pem\n load crt b.pem keytype RSA bits 4096\n",
            vec!["RSA-4096"],
            "",
        ),
    ] {
        let answer = scan(name, text);
        let mut named = names(&answer);
        named.sort_unstable();
        assert_eq!(named, expected, "{text}");
        let said = unread(&answer);
        assert!(said.contains(reason), "{text}: {said}");
        assert_eq!(
            state(&answer) == "covered",
            reason.is_empty(),
            "{text}: {said}"
        );
    }
}

#[test]
fn cloud_tls_cloudfront_groups_are_service_capabilities() {
    for policy in ["TLSv1.2_2021", "TLSv1.3_2025"] {
        let answer = scan("a.yaml", &format!("MinimumProtocolVersion: {policy}\n"));
        let tls = &answer["findings"]["cryptography"][0];
        assert!(tls["versions"].to_string().contains("1.3"), "{answer}");
        assert!(!tls.to_string().contains("X25519"), "{answer}");
        let reason = unread(&answer);
        for text in [
            "service",
            "X25519MLKEM768",
            "SecP256r1MLKEM768",
            "TLS 1.3 only",
        ] {
            assert!(reason.contains(text), "{answer}");
        }
    }
}

#[test]
fn cloud_tls_gateway_policies_use_only_their_own_endpoint() {
    let domain = |types: &str, policy: &str| {
        format!("Resources:\n  Api:\n    Type: AWS::ApiGateway::DomainName\n    Properties:\n      SecurityPolicy: {policy}\n      EndpointConfiguration:\n        Types: [{types}]\n")
    };
    for (kind, policy, count) in [
        ("REGIONAL", "TLS_1_2", 15),
        ("REGIONAL", "TLS_1_0", 21),
        ("EDGE", "TLS_1_2", 16),
        ("EDGE", "TLS_1_0", 17),
    ] {
        let yaml = domain(kind, policy);
        let tf = format!("resource \"aws_api_gateway_domain_name\" \"a\" {{\n endpoint_configuration {{\n types = [\"{kind}\"]\n }}\n security_policy = \"{policy}\"\n}}");
        for (file, text) in [("a.yaml", yaml), ("a.tf", tf)] {
            let answer = scan(file, &text);
            let tls = &answer["findings"]["cryptography"][0];
            assert_eq!(
                tls["suites"].as_array().map(Vec::len),
                Some(count),
                "{answer}"
            );
            assert_eq!(
                tls["versions"].to_string().contains("1.0"),
                policy == "TLS_1_0"
            );
            assert!(unread(&answer).contains("key exchange groups"), "{answer}");
        }
    }
    let private = domain("PRIVATE", "TLS_1_2").replace("::DomainName", "::DomainNameV2");
    let answer = scan("a.yaml", &private);
    assert_eq!(
        answer["findings"]["cryptography"][0]["suites"]
            .as_array()
            .map(Vec::len),
        Some(15),
        "{answer}"
    );
    for text in [
        domain("EDGE, REGIONAL","TLS_1_2"),
        domain("EDGE","TLS_1_2").replace("::DomainName","::DomainNameV2"),
        domain("REGIONAL","TLS_1_2").replace("EndpointConfiguration:","OtherConfiguration:"),
        domain("!Ref Kind","TLS_1_2"),
        domain("EDGE","TLS_1_2").replace("::DomainName","::RestApi"),
        domain("EDGE","TLS_1_2").replace("::DomainName","::Other"),
        domain("EDGE","TLS_1_2").replace("      EndpointConfiguration:", "  Other:\n    Type: AWS::ApiGateway::DomainName\n    Properties:\n      EndpointConfiguration:"),
    ] {
        let answer=scan("a.yaml",&text);
        assert!(unread(&answer).contains("endpoint type"),"{answer}");
        assert!(answer["findings"]["cryptography"][0]["suites"].is_null(),"{answer}");
    }
}

#[test]
fn cloud_tls_front_door_bicep_uses_the_arm_selector() {
    let domain = |choice: &str| {
        format!(
        "resource a 'Microsoft.Cdn/profiles/customDomains@2025-04-15' = {{\n properties: {{\n  tlsSettings: {{\n   cipherSuiteSetType: {choice}\n  }}\n }}\n}}"
    )
    };
    for (selector, count) in [("TLS12_2023", 4), ("TLS12_2022", 6)] {
        let answer = scan("domain.bicep", &domain(&format!("'{selector}'")));
        let tls = &answer["findings"]["cryptography"][0];
        assert_eq!(
            tls["versions"],
            serde_json::json!(["1.2", "1.3"]),
            "{answer}"
        );
        assert_eq!(tls["suites"].as_array().unwrap().len(), count);
        assert!(tls["suites"].to_string().contains("TLS_AES_256_GCM_SHA384"));
        assert!(
            places(&answer, "TLS")
                .iter()
                .any(|(symbol, line)| *line == 4
                    && symbol.contains(selector)
                    && symbol.contains("2026-12-29")),
            "{answer}"
        );
        assert!(unread(&answer).contains("key exchange groups"), "{answer}");
    }
    for (choice, why) in [
        ("'TLS12_2099'", "not known"),
        ("'Customized'", "custom"),
        ("selected", "variable"),
    ] {
        let answer = scan("domain.bicep", &domain(choice));
        assert!(unread(&answer).contains(why), "{answer}");
        assert!(
            !answer["findings"].to_string().contains("TLS_AES"),
            "{answer}"
        );
    }
    let other = domain("'TLS12_2023'").replace(
        "Microsoft.Cdn/profiles/customDomains",
        "Other.Service/domains",
    );
    assert!(!scan("other.bicep", &other)["findings"]
        .to_string()
        .contains("TLS_AES"));
}

#[test]
fn cloud_tls_policy_names_must_fit_the_service() {
    for (file, text) in [
        ("a.tf", "resource \"aws_lb_listener\" \"a\" {\n ssl_policy = \"AppGwSslPolicy20220101S\"\n}"),
        ("a.yaml","Resources:\n  A:\n    Type: AWS::CloudFront::Distribution\n    Properties:\n      DistributionConfig:\n        ViewerCertificate:\n          MinimumProtocolVersion: ELBSecurityPolicy-2016-08\n"),
    ] {
        let answer = scan(file, text);
        assert!(unread(&answer).contains("not known"), "{answer}");
        assert!(!answer["findings"].to_string().contains("suites"), "{answer}");
    }
}

#[test]
fn cloud_tls_policy_names() {
    for (file,text,name,suite) in [
        ("a.tf", "resource \"aws_lb_listener\" \"a\" {\n ssl_policy = \"ELBSecurityPolicy-2016-08\"\n}", "ELBSecurityPolicy-2016-08","TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"),
        ("a.yaml","Resources:\n  A:\n    Type: AWS::CloudFront::Distribution\n    Properties:\n      ViewerCertificate:\n        MinimumProtocolVersion: TLSv1.2_2021\n","TLSv1.2_2021","TLS_AES_128_GCM_SHA256"),
        ("a.bicep","resource a 'Microsoft.Network/applicationGateways@2023-02-01' = {\n properties: {\n sslPolicy: {\n policyType: 'Predefined'\n policyName: 'AppGwSslPolicy20220101S'\n }\n }\n}", "AppGwSslPolicy20220101S","TLS_AES_128_GCM_SHA256"),
        ("a.tf","resource \"google_compute_ssl_policy\" \"a\" {\n profile = \"MODERN\"\n}", "MODERN","TLS_AES_128_GCM_SHA256"),
        ("a.yaml","SecurityPolicy: SecurityPolicy_TLS13_1_2_2021_06\n", "SecurityPolicy_TLS13_1_2_2021_06","TLS_AES_128_GCM_SHA256"),
        ("a.yaml","tlsPolicy: TLSv1.2_2023\n","TLSv1.2_2023","TLS_AES_128_GCM_SHA256"),
    ]{
        let answer=scan(file,text);
        let tls=&answer["findings"]["cryptography"][0];
        assert!(tls["versions"].to_string().contains("1.2"),"{name}: {answer}");
        assert!(tls["suites"].to_string().contains(suite),"{name}: {answer}");
        assert!(places(&answer,"TLS").iter().any(|(symbol,_)|symbol.contains(name)),"{name}: {answer}");
    }
    let bad = scan("a.yaml", "SslPolicy: ELBSecurityPolicy-TLS13-1-2-2099-99\n");
    assert!(unread(&bad).contains("not known"), "{bad}");
    assert!(!bad["findings"].to_string().contains("1.3"));
    assert!(names(&scan("a.yaml", "profile: MODERN")).is_empty());
}

/// A version that is taken away again is off, and the order counts.
#[test]
fn versions_that_apache_takes_away_are_off() {
    for (value, expected) in [
        ("-all +TLSv1.1 +TLSv1.2 -TLSv1.1", "[\"1.2\"]"),
        ("all -SSLv3 -TLSv1", "null"),
        ("-TLSv1.2 +TLSv1.2 TLSv1.3", "[\"1.2\",\"1.3\"]"),
    ] {
        let answer = scan(
            "httpd.conf",
            &format!("SSLEngine on\nSSLProtocol {value}\n"),
        );
        let versions = &answer["findings"]["cryptography"][0]["versions"];
        assert_eq!(versions.to_string(), expected, "{value}");
    }
}

#[test]
fn what_envoy_and_cloudformation_have_of_their_own() {
    for (name, text, expected, reason) in [
        (
            "a.yaml",
            "Resources:\n  A:\n    Type: AWS::ElasticLoadBalancingV2::Listener\n    Properties:\n      SslPolicy: !If [New, ELBSecurityPolicy-TLS13-1-2-2021-06, b]\n",
            vec![],
            "a variable or template",
        ),
        (
            "a.yaml",
            "Resources:\n  A:\n    Type: AWS::KMS::Key\n    Properties: {KeySpec: !FindInMap [Sizes, a, KeySpec]}\nMappings: {Sizes: {a: {KeySpec: RSA_4096}}}\n",
            vec![],
            "a variable or template",
        ),
        (
            "a.yaml",
            "Resources:\n  A:\n    Type: AWS::KMS::ReplicaKey\n",
            vec!["AES-GCM-256"],
            "",
        ),
        (
            "a.yaml",
            "Resources:\n  A:\n    Type: AWS::CertificateManager::Certificate\n",
            vec![],
            "its own default decides which",
        ),
        (
            "a.yaml",
            "Resources:\n  A:\n    Type: AWS::RDS::DBInstance\n    Properties:\n      StorageEncrypted: !Ref Yes\n",
            vec![],
            "a variable or template",
        ),
        (
            "a.yaml",
            "Resources:\n  A:\n    Type: AWS::RDS::DBInstance\n    Properties:\n      StorageEncrypted: false\n",
            vec![],
            "",
        ),
        (
            "a.yaml",
            "Resources:\n  A:\n    Type: A::B\n    Fn::Transform: {Name: AWS::Include, Parameters: {Location: b.yaml}}\n",
            vec![],
            "settings that are not there",
        ),
        (
            "a.yaml",
            "Resources:\n  A:\n    Type: A::B\n    C: !Transform {Name: AWS::Include, Parameters: {Location: b.yaml}}\n",
            vec![],
            "settings that are not there",
        ),
        (
            "a.yaml",
            "Transform:\n  Name: AWS::Include\n  Parameters:\n    Location: b.yaml\n",
            vec![],
            "settings that are not there",
        ),
        (
            "a.yaml",
            "Resources:\n  A:\n    Type: AWS::CloudFormation::Stack\n    Properties:\n      TemplateURL: ./b.yaml\n",
            vec![],
            "settings that are not there",
        ),
        (
            "a.json",
            "{\"Resources\": {\"A\": {\"Type\": \"AWS::EC2::Volume\", \"Properties\": {\"Encrypted\": \"true\"}}}}",
            vec!["AES-256"],
            "",
        ),
        (
            "a.json",
            "{\"Resources\": {\"A\": {\"Type\": \"AWS::EC2::Volume\", \"Properties\": {\"Encrypted\": {\"Ref\": \"B\"}}}}}",
            vec![],
            "a variable or template",
        ),
        (
            "a.json",
            "{\"Resources\": {\"A\": {\"Type\": \"AWS::EC2::Instance\", \"UserData\": {\"Fn::Base64\": {\"Fn::Join\": [\"\\n\", [\"#!/bin/sh\", \"openssl dgst -sha384 a\", {\"Fn::Sub\": \"openssl enc -aes-${Size}-cbc\"}]]}}}}}",
            vec!["SHA-384"],
            "a variable or template",
        ),
        (
            "a.yaml",
            "tls:\n  min_version: !secret version\n  ciphers: !!str TLS_AES_128_GCM_SHA256\n",
            vec!["AES-GCM-128", "SHA-256", "TLS"],
            "a variable or template",
        ),
        (
            "a.yaml",
            "a:\n  cipher_suites: [\"[ECDHE-RSA-CHACHA20-POLY1305|SECRET]\"]\n",
            vec!["ChaCha20-Poly1305", "ECDH", "RSA", "SHA-256", "TLS"],
            "not known",
        ),
        (
            "a.yaml",
            "a:\n  \"@type\": type.googleapis.com/envoy.extensions.transport_sockets.quic.v3.QuicUpstreamTransport\n",
            vec!["TLS"],
            "",
        ),
        (
            "a.yaml",
            "a:\n  \"@type\": type.googleapis.com/envoy.extensions.filters.http.oauth2.v3.OAuth2\n",
            vec![],
            "its own default decides which",
        ),
        (
            "a.yaml",
            "dynamic_resources:\n  ads_config: {api_type: GRPC}\n",
            vec![],
            "another program",
        ),
        (
            "a.yaml",
            "lds_config:\n  path_config_source: {path: /etc/envoy/lds.yaml}\n",
            vec![],
            "settings that are not there",
        ),
        (
            "a.tf",
            "resource \"aws_db_instance\" \"a\" {\n  storage_encrypted = var.a\n}\n",
            vec![],
            "a variable or template",
        ),
        (
            "a.tf",
            "resource \"a\" \"a\" {\n  encryption {\n    enabled = var.a\n  }\n}\n",
            vec![],
            "a variable or template",
        ),
        (
            ".htpasswd",
            "a:$2y$05$abcdefghijklmnopqrstuuabcdefghijklmnopqrstuuabcdefgh\nb:{SHA}aHVudGVyMmh1bnRlcjJodW50ZXIy\n",
            vec!["SHA-1", "bcrypt"],
            "",
        ),
        (
            ".htpasswd",
            "a:rl0Yp3SLVwNzE\n",
            vec![],
            "not known",
        ),
        (
            "shadow",
            "root:*:1::::::\na:!:1::::::\nb:!$6$abc$abcdefghijklmnopqrstuvabcdef:1::\n",
            vec!["SHA-512"],
            "",
        ),
    ] {
        let answer = scan(name, text);
        let mut named = names(&answer);
        named.sort_unstable();
        assert_eq!(named, expected, "{text}");
        let said = unread(&answer);
        assert!(said.contains(reason), "{text}: {said}");
        assert_eq!(
            state(&answer) == "covered",
            reason.is_empty(),
            "{text}: {said}"
        );
    }
}

#[test]
fn what_ansible_does_is_read_as_its_modules_have_it() {
    for (name, text, expected, reason) in [
        (
            "nginx.conf.epp",
            "server {\n  listen 443 ssl;\n  <%= $name %>_ssl_x a;\n}\n",
            vec!["TLS"],
            "(?_ssl_x)",
        ),
        ("a.yml", "- hosts: a\n  tasks:\n  - openssl_privatekey: {path: a}\n", vec!["RSA-4096"], ""),
        ("a.yml", "- hosts: a\n  tasks:\n  - community.crypto.openssl_privatekey: {path: a, type: Ed25519}\n", vec!["Ed25519"], ""),
        ("a.yml", "- hosts: a\n  tasks:\n  - openssl_privatekey: {path: a, size: \"{{ bits }}\"}\n", vec!["RSA"], "a variable or template"),
        ("a.yml", "- hosts: a\n  tasks:\n  - openssl_privatekey: path=/a size=2048\n", vec!["RSA-2048"], ""),
        ("a.yml", "- hosts: a\n  tasks:\n  - openssl_privatekey: {path: a, state: absent}\n", vec![], ""),
        ("a.yml", "- hosts: a\n  tasks:\n  - openssh_keypair: {path: a, type: ecdsa, size: 384}\n", vec!["EC-P-384"], ""),
        ("a.yml", "- hosts: a\n  tasks:\n  - openssl_csr: {path: a}\n", vec!["SHA-256"], ""),
        ("a.yml", "- hosts: a\n  tasks:\n  - openssl_dhparam: {path: a}\n", vec!["DH-4096"], ""),
        ("a.yml", "- hosts: a\n  tasks:\n  - x509_certificate: {path: a, provider: acme}\n", vec![], "its own default decides which"),
        ("a.yml", "- hosts: a\n  tasks:\n  - x509_certificate: {path: a, provider: ownca, ownca_digest: sha1}\n", vec!["SHA-1"], ""),
        ("a.yml", "- hosts: a\n  tasks:\n  - luks_device: {device: a, cipher: aes-xts-plain64, keysize: 512, pbkdf: {algorithm: argon2id}}\n", vec!["AES-XTS-256", "Argon2"], ""),
        ("a.yml", "- hosts: a\n  tasks:\n  - luks_device: {device: a}\n", vec![], "its own default decides which"),
        ("a.yml", "- hosts: a\n  tasks:\n  - community.general.htpasswd: {path: a, name: b}\n", vec!["MD5"], ""),
        ("a.yml", "- hosts: a\n  tasks:\n  - htpasswd: {path: a, hash_scheme: bcrypt}\n", vec!["bcrypt"], ""),
        ("a.yml", "- hosts: a\n  tasks:\n  - get_url: {url: \"https://a.example/b\", checksum: \"sha512:ab\"}\n", vec!["SHA-512", "TLS"], ""),
        ("a.yml", "- hosts: a\n  tasks:\n  - uri: {url: \"http://a.example/b\"}\n", vec![], ""),
        ("a.yml", "- hosts: a\n  tasks:\n  - command: openssl genrsa -out a 2048\n", vec!["RSA-2048"], ""),
        ("a.yml", "- hosts: a\n  tasks:\n  - ansible.builtin.command:\n      argv: [openssl, dgst, -md5, a]\n", vec!["MD5"], ""),
        ("a.yml", "- hosts: a\n  tasks:\n  - ansible.builtin.command:\n      cmd: ssh-keygen -t ed25519 -f a\n", vec!["Ed25519"], ""),
        ("a.yml", "- hosts: a\n  tasks:\n  - lineinfile: {path: /etc/ssh/sshd_config, line: MACs hmac-sha1}\n", vec!["HMAC-SHA-1", "SSH"], ""),
        ("a.yml", "- hosts: a\n  tasks:\n  - lineinfile: {path: /etc/ssh/sshd_config, line: MACs hmac-sha1, state: absent}\n", vec![], ""),
        ("a.yml", "- hosts: a\n  tasks:\n  - lineinfile: {path: /etc/ssh/sshd_config, regexp: ^MACs, line: \"MACs {{ macs }}\"}\n", vec!["SSH"], "a variable or template"),
        ("a.yml", "a: \"{{ b | password_hash('sha512') }}\"\nc: \"{{ d | hash('md5') }}\"\n", vec!["MD5", "SHA-512"], ""),
        ("a.yml", "a: \"{{ b | password_hash }}\"\nc: \"{{ d | password_hash(kind) }}\"\n", vec!["SHA-512"], "a variable or template"),
        ("a.yml", "a: \"{{ lookup('password', '/dev/null encrypt=bcrypt') }}\"\n", vec!["bcrypt"], ""),
        ("a.yml", "a: \"{{ '{{ sha1 | md5 }}' }}\"\n", vec![], "a variable or template"),
        ("a.yml", "a: !vault |\n  $ANSIBLE_VAULT;1.1;AES256\n  3132\n", vec!["AES-CTR-256", "HMAC-SHA-256", "PBKDF2"], ""),
        ("a.yml", "a:\n  ciphers:\n    \"TLS_AES_128_GCM_SHA256\"\n", vec!["AES-GCM-128", "SHA-256", "TLS"], ""),
        ("vault", "$ANSIBLE_VAULT;1.1;AES256\n3132\n", vec!["AES-CTR-256", "HMAC-SHA-256", "PBKDF2"], "is encrypted"),
        ("nginx.conf.j2", "{# ssl_protocols SSLv3; #}\nserver {\n{% if a %}\n  listen 443 ssl;\n{% endif %}\n  ssl_protocols {{ b }};\n}\n", vec!["TLS"], "a variable or template"),
        ("nginx.conf.template", "server {\n  listen 443 ssl;\n}\n", vec!["TLS"], ""),
        ("sshd_config.erb", "<% if @a %>\nMACs hmac-sha1\n<% end %>\nCiphers <%= @ciphers %>\n", vec!["HMAC-SHA-1", "SSH"], "a variable or template"),
        ("keys.sh.j2", "openssl genrsa {{ bits }}\n", vec!["RSA"], "a variable or template"),
    ] {
        let answer = scan(name, text);
        let mut named = names(&answer);
        named.sort_unstable();
        assert_eq!(named, expected, "{text}");
        let said = unread(&answer);
        assert!(said.contains(reason), "{text}: {said}");
        assert_eq!(
            state(&answer) == "covered",
            reason.is_empty(),
            "{text}: {said}"
        );
    }
}

#[test]
fn release_signing_armored_gpg_commands_keep_the_key_uncertainty() {
    for option in ["-ab", "-ba", "-as", "-sa", "-abs", "-sab"] {
        let text = format!("gpg {option} --digest-algo=SHA512 archive");
        let answer = scan("release.sh", &text);
        assert!(names(&answer).contains(&"SHA-512"), "{answer}");
        assert!(unread(&answer).contains("signing key"), "{answer}");
    }
    for command in [
        "gpg -a --export name",
        "gpg --verify -- -ab",
        "gpg -o -as --export name",
    ] {
        assert!(!unread(&scan("release.sh", command)).contains("signing key"));
    }
    let gitlab = "release:\n  script:\n    - gpg2 -abs --digest-algo SHA384 archive\n";
    let answer = scan(".gitlab-ci.yml", gitlab);
    assert!(names(&answer).contains(&"SHA-384"), "{answer}");
    assert!(unread(&answer).contains("signing key"), "{answer}");
}

#[test]
fn release_signing_steps_name_only_explicit_choices() {
    for (command, expected) in [
        ("cosign sign image", "cosign"),
        ("gpg --sign --digest-algo SHA256 app", "SHA-256"),
        ("signtool sign /fd SHA384 app.exe", "SHA-384"),
        (
            "codesign --sign identity --digest-algorithm sha256 app",
            "SHA-256",
        ),
        ("openssl dgst -sha512 -sign private.pem app", "SHA-512"),
    ] {
        let answer = scan("sign.sh", command);
        assert!(answer.to_string().contains(expected), "{answer}");
        assert!(unread(&answer).contains("signing key"), "{answer}");
    }
    for (command, expected) in [
        (
            "jarsigner -sigalg SHA256withRSA -digestalg SHA384 app.jar alias",
            "RSASSA-PKCS1",
        ),
        ("minisign -S -m file", "Ed25519"),
    ] {
        let answer = scan("sign.sh", command);
        assert!(names(&answer).contains(&expected), "{answer}");
    }
    let text="jobs:\n  release:\n    steps:\n      - uses: actions/attest@v4\n      - run: jarsigner -storepass SECRET -sigalg SHA256withRSA f.jar alias\n";
    let answer = written(".github/workflows/sign.yml", text);
    assert!(
        answer.contains("actions/attest")
            && answer.contains("RSASSA-PKCS1")
            && !answer.contains("SECRET"),
        "{answer}"
    );
    let answer = scan(
        ".gitlab-ci.yml",
        "sign:\n  script:\n    - cosign sign-blob artifact\n",
    );
    assert!(unread(&answer).contains("cosign"), "{answer}");
    for name in [
        "cosign verify app",
        "minisign -V -m app",
        "jarsigner -verify file.jar",
        "echo 'cosign sign image'",
    ] {
        assert!(!unread(&scan("script.sh", name)).contains("signing key"));
    }
}

#[test]
#[rustfmt::skip]
fn what_scripts_of_windows_do_is_read() {
    let tls = r"HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL";
    for (name, text, expected, reason) in [
        ("a.ps1", "Get-FileHash a", vec!["SHA-256"], ""),
        ("a.ps1", "Get-FileHash a -Alg MD5", vec!["MD5"], ""),
        ("a.ps1", "Get-FileHash a -Algorithm $kind", vec![], "a variable or template"),
        ("a.ps1", "Get-FileHash a `\n  -Algorithm `\n  SHA1", vec!["SHA-1"], ""),
        ("a.ps1", "# Get-FileHash a\n<# [Security.Cryptography.MD5]::Create()\n#>\n", vec![], ""),
        ("a.ps1", "[Security.Cryptography.MD5]::Create()", vec!["MD5"], ""),
        ("a.ps1", "using namespace System.Security.Cryptography\n[SHA512]::HashData($a)", vec!["SHA-512"], ""),
        ("a.ps1", "New-Object -TypeName System.Security.Cryptography.HMACSHA256", vec!["HMAC-SHA-256"], ""),
        ("a.ps1", "[Security.Cryptography.HashAlgorithm]::Create('SHA384')", vec!["SHA-384"], ""),
        ("a.ps1", "[Security.Cryptography.HashAlgorithm]::Create($a)", vec![], "a variable or template"),
        ("a.ps1", "[Net.ServicePointManager]::SecurityProtocol = 'Tls12'", vec!["TLS"], ""),
        ("a.ps1", "[Net.ServicePointManager]::SecurityProtocol = $a", vec![], "a variable or template"),
        ("a.ps1", "if ($a -eq 'x') { Get-FileHash b -Algorithm SHA512 }", vec!["SHA-512"], ""),
        ("a.ps1", "\"sum: $((Get-FileHash a).Hash)\"", vec!["SHA-256"], ""),
        ("a.ps1", "'sum: $((Get-FileHash a).Hash)'", vec![], ""),
        ("a.ps1", "[BCrypt.Net.BCrypt]::HashPassword($a)", vec![], "names cryptography"),
        ("a.ps1", "$a.ToSha256($b)", vec![], "names cryptography"),
        ("a.ps1", "[A.Text]::Md5($a)", vec![], "names cryptography"),
        ("a.ps1", "Disable-TlsCipherSuite TLS_RSA_WITH_RC4_128_SHA", vec![], ""),
        ("a.ps1", "iwr https://a.example/b", vec!["TLS"], ""),
        ("a.ps1", "iwr http://a.example/$b", vec![], ""),
        ("a.ps1", "iwr \"https://a.example/$b\"", vec!["TLS"], ""),
        ("a.ps1", "iwr $a", vec![], "only known when it runs"),
        ("a.ps1", "iwr @a", vec![], "only known when it runs"),
        ("a.ps1", "$a.DownloadString('https://a.example/b')", vec!["TLS"], ""),
        ("a.ps1", "(New-Object Net.WebClient).DownloadFile($a, 'b')", vec![], "only known when it runs"),
        ("a.ps1", "iex $a", vec![], "only known when it runs"),
        ("a.ps1", "iex 'openssl dgst -sha384 a'", vec!["SHA-384"], ""),
        ("a.ps1", "& openssl dgst -sha512 a", vec!["SHA-512"], ""),
        ("a.ps1", ". .\\other.ps1", vec![], "a script that is not there"),
        ("a.ps1", "powershell -EncodedCommand RwBlAHQALQBGAGkAbABlAEgAYQBzAGgAIABhACAALQBBAGwAZwBvAHIAaQB0AGgAbQAgAE0ARAA1AA==", vec!["MD5"], ""),
        ("a.ps1", "(Get-FileHash a", vec!["SHA-256"], "could not be read to its end"),
        ("a.cmd", "certutil -hashfile a", vec!["SHA-1"], ""),
        ("a.cmd", "CERTUTIL.EXE -hashfile \"a b\" sha512", vec!["SHA-512"], ""),
        ("a.cmd", "certutil -hashfile a %KIND%", vec![], "a variable or template"),
        ("a.cmd", "rem openssl md5 a\n:: openssl md5 b\n:md5\n", vec![], ""),
        ("a.cmd", "if exist a (openssl md5 a) else (openssl sha1 a)", vec!["MD5", "SHA-1"], ""),
        ("a.cmd", "if /i not \"%a%\" == \"b\" openssl md5 a", vec!["MD5"], ""),
        ("a.cmd", "for /f \"skip=1\" %%h in ('certutil -hashfile a MD5 ^| find \"a\"') do openssl sha1 b", vec!["MD5", "SHA-1"], ""),
        ("a.cmd", "openssl ^\n  dgst -sha384 a", vec!["SHA-384"], ""),
        ("a.cmd", "(\necho ssl_protocols TLSv1.2;\n) > nginx.conf", vec!["TLS"], ""),
        ("a.cmd", "cmd /c \"openssl md5 a\"", vec!["MD5"], ""),
        ("a.cmd", "powershell -Command \"Get-FileHash a -Algorithm SHA1\"", vec!["SHA-1"], ""),
        ("a.cmd", "%TOOL% a", vec![], "only known when it runs"),
        ("a.cmd", "signtool sign /a b.exe", vec![], "its own default decides which"),
        ("a.cmd", "for %%a in (b", vec![], "could not be read to its end"),
        ("a.sh", "powershell.exe -Command 'Get-FileHash a -Algorithm SHA1'\ncurl https://a.example/b\n", vec!["SHA-1", "TLS"], ""),
        ("Dockerfile", "FROM mcr.microsoft.com/windows/servercore:ltsc2022\nRUN certutil -hashfile a MD5\nSHELL [\"pwsh\", \"-Command\"]\nRUN Get-FileHash a; \\\n  Get-FileHash b -Algorithm SHA1\n", vec!["MD5", "SHA-1", "SHA-256"], ""),
        ("Dockerfile", "FROM a\nSHELL [\"pwsh\", \"-Command\"]\nRUN Get-FileHash a\nFROM b\nRUN md5sum a\n", vec!["MD5", "SHA-256"], ""),
        ("a.yml", "steps:\n- pwsh: Get-FileHash a\n", vec!["SHA-256"], ""),
        ("a.yml", "steps:\n- task: PowerShell@2\n  inputs:\n    targetType: inline\n    script: Get-FileHash a\n", vec!["SHA-256"], ""),
        ("a.yml", "jobs:\n  a:\n    runs-on: windows-2025\n    steps:\n    - run: Get-FileHash a\n    - run: md5sum a\n      shell: bash\n", vec!["MD5", "SHA-256"], ""),
        ("a.yml", "defaults:\n  run:\n    shell: cmd\njobs:\n  a:\n    steps:\n    - run: certutil -hashfile ${{ a.b }} MD5\n", vec!["MD5"], ""),
        ("a.yml", "- hosts: a\n  tasks:\n  - win_shell: Get-FileHash a\n  - ansible.windows.win_command: certutil -hashfile a MD5\n", vec!["MD5", "SHA-256"], ""),
        ("a.yml", "AWSTemplateFormatVersion: '2010-09-09'\nResources:\n  A:\n    Type: AWS::EC2::Instance\n    Properties:\n      UserData:\n        Fn::Base64: |\n          <powershell>\n          Get-FileHash a\n          </powershell>\n", vec!["SHA-256"], ""),
    ] {
        let answer = scan(name, text);
        let mut named = names(&answer);
        named.sort_unstable();
        assert_eq!(named, expected, "{text}: {}", unread(&answer));
        let said = unread(&answer);
        assert!(said.contains(reason), "{text}: {said}");
        assert_eq!(state(&answer) == "covered", reason.is_empty(), "{text}: {said}");
    }
    // The settings of Windows for TLS, in each way that they are written.
    for (place, value, expected) in [
        (r"Protocols\TLS 1.2\Server", 1, vec!["TLS"]),
        (r"Protocols\TLS 1.0\Server", 0, vec![]),
        (r"Ciphers\RC4 128/128", 1, vec!["RC4-128"]),
        (r"Ciphers\RC4 128/128", 0, vec![]),
        (r"Hashes\MD5", 1, vec!["MD5"]),
    ] {
        for (name, text) in [
            ("a.ps1", format!("New-ItemProperty -Path '{tls}\\{place}' -Name 'Enabled' -Value {value} -PropertyType DWord")),
            ("a.cmd", format!("reg add \"{tls}\\{place}\" /v Enabled /t REG_DWORD /d {value} /f")),
            ("a.reg", format!("[{tls}\\{place}]\n\"Enabled\"=dword:0000000{value}\n")),
            ("a.yml", format!("- hosts: a\n  tasks:\n  - win_regedit:\n      path: {tls}\\{place}\n      name: Enabled\n      data: {value}\n")),
        ] {
            let answer = scan(name, &text);
            assert_eq!(names(&answer), expected, "{text}");
            assert_eq!(state(&answer), "covered", "{text}: {}", unread(&answer));
        }
    }
}

#[test]
fn scripts_in_utf_16_are_read() {
    let units: Vec<_> = "\u{feff}Get-FileHash a -Algorithm SHA1\r\n"
        .encode_utf16()
        .collect();
    let little: Vec<_> = units.iter().flat_map(|unit| unit.to_le_bytes()).collect();
    let big: Vec<_> = units.iter().flat_map(|unit| unit.to_be_bytes()).collect();
    for mut bytes in [little, big] {
        for more in [0, 1] {
            bytes.resize(bytes.len() + more, 0);
            let mut detector = Cryptography::new([]);
            let answer = walk::bytes(&bytes, "a.ps1", &mut [&mut detector], Limits::default());
            assert_eq!(names(&answer), ["SHA-1"], "{answer}");
        }
    }
}

#[test]
#[rustfmt::skip]
fn what_templates_of_azure_and_pulumi_have_is_read() {
    let azure = |inner: &str| format!("resource a 'Microsoft.A/b@2024-01-01' = {{\n{inner}\n}}\n");
    let json = |inner: &str| {
        format!("{{\"$schema\": \"https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#\", \"parameters\": {{\"tlsVersion\": {{\"type\": \"string\", \"defaultValue\": \"1.2\"}}}}, \"resources\": [{{\"type\": \"Microsoft.A/b\", \"apiVersion\": \"2024-01-01\", \"properties\": {{{inner}}}}}]}}")
    };
    let pulumi = |inner: &str| format!("name: a\nruntime: yaml\nconfig:\n  tls: {{type: string, default: '1.2'}}\nresources:\n  a:\n{inner}outputs:\n  tls: ${{a.tls}}\n");
    let whole = "\n    properties:\n      ";
    for (name, text, expected, reason) in [
        ("a.bicep", azure("minimumTlsVersion: 'TLS1_2'"), vec!["TLS"], ""),
        ("a.bicep", azure("minimumTlsVersion: oldest"), vec![], "a variable or template"),
        ("a.bicep", azure("minimumTlsVersion: 'TLS${oldest}'"), vec![], "a variable or template"),
        ("a.bicep", azure("terminateTLS: false"), vec![], ""),
        ("a.bicep", azure("terminateTLS: true"), vec!["TLS"], ""),
        ("a.bicep", azure("enableNonSslPort: true"), vec![], ""),
        ("a.bicep", azure("sslState: 'SniEnabled'"), vec!["TLS"], ""),
        ("a.bicep", azure("keyVersion: { keyType: 'Account' }"), vec![], ""),
        ("a.bicep", azure("kty: 'RSA-HSM'\n keySize: 4096"), vec!["RSA-4096"], ""),
        ("a.bicep", azure("kty: 'EC', crv: 'P-256', keyOps: ['sign', 'verify']"), vec!["EC-P-256"], ""),
        ("a.bicep", azure("dhGroup: 'ECP384'\n pfsGroup: 'None'"), vec!["ECDH-P-384"], ""),
        ("a.bicep", azure("dhGroup: 'Other'"), vec![], "names cryptography"),
        ("a.bicep", azure("kerberosTicketEncryption: 'RC4-HMAC;AES-256'"), vec!["AES-256", "HMAC-MD5", "RC4"], ""),
        ("a.bicep", azure("encryptionOperation: 'EnableEncryption'"), vec![], "turns on encryption"),
        ("a.bicep", azure("encryptionOperation: 'DisableEncryption'"), vec![], ""),
        ("a.bicep", azure("commandToExecute: 'openssl dgst -sha1 a'"), vec!["SHA-1"], ""),
        ("a.bicep", azure("commandToExecute: 'powershell -Command Get-FileHash a'"), vec!["SHA-256"], ""),
        ("a.bicep", azure("scriptContent: '''\nGet-FileHash a -Algorithm MD5\n'''"), vec!["MD5"], ""),
        ("a.bicep", azure("customData: base64('#!/bin/sh\\nopenssl dgst -sha1 a')"), vec!["SHA-1"], ""),
        ("a.bicep", "@allowed(['TLS1_2'])\nparam tlsVersion string = 'TLS1_2'\n// tls: true\n/* tls: true */\n".into(), vec![], ""),
        ("a.bicepparam", "using './a.bicep'\nparam tlsVersion = 'TLS1_2'\n".into(), vec!["TLS"], ""),
        ("a.bicep", "resource a 'A/b@1' existing = {\n  name: 'tls'\n}\n".into(), vec![], ""),
        ("a.bicep", "module a './b.bicep' = {}\n".into(), vec![], "that are not there"),
        ("a.bicep", "module a 'br/public:avm/a:1.0' = {}\n".into(), vec![], "from another place"),
        ("a.bicep", "resource a 'A/b@1' = [for x in y: if (x.z) {\n  httpsOnly: true\n}]\n".into(), vec!["TLS"], ""),
        ("a.bicep", "var a = {\n  algorithm: 'SHA256'\n".into(), vec![], "could not be read to its end"),
        ("a.json", json("\"minimumTlsVersion\": \"[concat('TLS', '1_2')]\""), vec!["TLS"], ""),
        ("a.json", json("\"minimumTlsVersion\": \"[parameters('tlsVersion')]\""), vec![], "a variable or template"),
        ("a.json", json("\"minimumTlsVersion\": \"[format('TLS{0}', '1_2')]\""), vec!["TLS"], ""),
        ("a.json", json("\"commandToExecute\": \"[concat('openssl dgst -md5 ', parameters('a'))]\""), vec!["MD5"], ""),
        ("a.json", "{\"$schema\": \"https://schema.management.azure.com/schemas/2019-04-01/deploymentParameters.json#\", \"parameters\": {\"minimumTlsVersion\": {\"value\": \"1.2\"}, \"keyOps\": {\"value\": [\"encrypt\"]}}}".into(), vec!["TLS"], ""),
        ("Pulumi.yaml", pulumi("    type: aws:kms:Key\n"), vec!["AES-GCM-256"], ""),
        ("Pulumi.yaml", pulumi(&format!("    type: aws:ebs/volume:Volume{whole}encrypted: true\n")), vec!["AES-256"], ""),
        ("Pulumi.yaml", pulumi(&format!("    type: aws:ebs:Volume{whole}encrypted: false\n")), vec![], ""),
        ("Pulumi.yaml", pulumi(&format!("    type: tls:PrivateKey{whole}algorithm: RSA\n      rsaBits: 3072\n")), vec!["RSA-3072"], ""),
        ("Pulumi.yaml", pulumi(&format!("    type: tls:PrivateKey{whole}algorithm: ${{tls}}\n")), vec![], "a variable or template"),
        ("Pulumi.yaml", pulumi(&format!("    type: aws:ec2:Instance{whole}userData:\n        fn::toBase64: |\n          #!/bin/sh\n          openssl dgst -sha1 ${{a}}\n")), vec!["SHA-1"], ""),
        ("Pulumi.yaml", "name: a\nruntime: nodejs\nconfig:\n  tls: {default: true}\n".into(), vec![], ""),
        ("Pulumi.a.yaml", "encryptionsalt: v1:a\n".into(), vec!["AES-GCM-256", "HMAC-SHA-256", "PBKDF2"], ""),
        ("Pulumi.a.yaml", "secretsprovider: awskms://alias/a\nencryptedkey: AAAA\n".into(), vec![], "secretsprovider"),
        ("a.ps1", "a -b `\"c 7`\"; Get-FileHash a\n".into(), vec!["SHA-256"], ""),
        ("a.yaml", "#cloud-config\nruncmd:\n- openssl dgst -md5 a\n- [openssl, dgst, -sha1, a]\n".into(), vec!["MD5", "SHA-1"], ""),
    ] {
        let answer = scan(name, &text);
        let mut named = names(&answer);
        named.sort_unstable();
        let said = unread(&answer);
        assert_eq!(named, expected, "{text}: {said}");
        assert!(said.contains(reason), "{text}: {said}");
        assert_eq!(state(&answer) == "covered", reason.is_empty(), "{text}: {said}");
    }
}

#[test]
fn what_java_and_its_servers_have_is_read() {
    let line = |line: &str| format!("a=b\n{line}\n");
    let tomcat = |inner: &str| format!("<?xml version='1.0'?>\n<Server>{inner}</Server>\n");
    let web = |inner: &str| format!("<web-app>{inner}</web-app>\n");
    for (name, text, expected, reason) in [
        ("a.properties", line("server.ssl.enabled=true"), vec!["TLS"], ""),
        ("a.properties", line("server.ssl.protocol=TLS"), vec!["TLS"], "as a group"),
        ("a.properties", line("server.tomcat.accesslog.enabled=true"), vec![], ""),
        ("a.properties", line("a.useContextClassLoader=true"), vec![], ""),
        ("a.properties", line("management.health.ssl.enabled=true"), vec![], ""),
        ("a.properties", line("a : jwt\\\n  .b\njwt.\\\n  algorithm : HS\\\n  256"), vec!["HMAC-SHA-256"], ""),
        ("a.properties", line("jwt.algorithm=\\u0048S256"), vec!["HMAC-SHA-256"], ""),
        ("a.properties", line("ssl.protocols[0]=TLSv1.2"), vec!["TLS"], ""),
        ("a.properties", line("error.ssl=The handshake has failed"), vec![], "names cryptography"),
        ("LocalStrings.properties", line("error.ssl=The handshake has failed"), vec![], ""),
        ("a_fr.properties", line("a.sslCert=Certificat {0} chargé"), vec![], ""),
        ("a.properties", line("a.password=ENC(AAAA)"), vec![], "is encrypted"),
        ("a.properties", line("a.password={cipher}AAAA"), vec![], "is encrypted"),
        ("a.properties", line("a.url=jdbc:postgresql://b/c?sslmode=verify-full"), vec!["TLS"], ""),
        ("a.properties", line("a.url=jdbc:postgresql://b/c?sslmode=disable"), vec![], ""),
        ("a.properties", line("a.url=jdbc:sqlserver://b;encrypt=true;user=c"), vec!["TLS"], ""),
        ("a.properties", line("a.url=rediss://b"), vec!["TLS"], ""),
        ("a.properties", line("a.page=https://b"), vec![], ""),
        ("a.properties", line("a.sslMode=REQUIRED"), vec!["TLS"], ""),
        ("a.properties", line("sasl.mechanism=SCRAM-SHA-256"), vec!["HMAC-SHA-256", "PBKDF2-SHA-256"], ""),
        ("a.properties", line("sasl.enabled.mechanisms=PLAIN"), vec![], ""),
        ("a.properties", line("listener.security.protocol.map=A:SASL_SSL,B:PLAINTEXT"), vec!["TLS"], ""),
        ("a.properties", line("ssl.keymanager.algorithm=SunX509"), vec![], ""),
        ("a.properties", line("ssl.client.auth=required"), vec![], ""),
        ("a.properties", line("logging.level.javax.net.ssl=DEBUG"), vec![], ""),
        ("a.properties", line("jasypt.encryptor.algorithm=PBEWithMD5AndDES"), vec!["DES-CBC", "MD5", "PBES1"], ""),
        ("a.properties", line("java.security.properties=/etc/b.security"), vec![], "that are not there"),
        ("java.security", line("keystore.pkcs12.macAlgorithm=HmacPBESHA256"), vec!["HMAC-SHA-256"], ""),
        ("java.security", line("security.provider.3=SunJSSE"), vec![], ""),
        ("java.security", line("jdk.tls.ephemeralDHKeySize=2048"), vec!["DH-2048"], ""),
        ("java.security", line("securerandom.drbg.config=Hash_DRBG,SHA-512,256,pr_and_reseed"), vec!["DRBG", "SHA-512"], ""),
        ("java.security", line("securerandom.source=file:/dev/urandom"), vec![], ""),
        ("a.sh", "java -Dhttps.protocols=TLSv1.1 -jar a.jar\n".into(), vec!["TLS"], ""),
        ("a.sh", "export JAVA_OPTS='-Xmx1g -Dhttps.protocols=TLSv1.1'\n".into(), vec!["TLS"], ""),
        ("a.yaml", "env:\n- {name: JAVA_TOOL_OPTIONS, value: '-Xmx1g -Dhttps.protocols=TLSv1.1'}\n".into(), vec!["TLS"], ""),
        ("a.yaml", "server:\n  ssl:\n    bundle: a\n".into(), vec!["TLS"], ""),
        ("server.xml", tomcat("<Connector scheme='https' secure='true'/>"), vec![], ""),
        ("server.xml", tomcat("<Connector SSLEnabled='true' sslProtocol='TLS'/>"), vec!["TLS"], ""),
        ("server.xml", tomcat("<Connector SSLEnabled='true'><SSLHostConfig ciphers='HIGH'/></Connector>"), vec!["TLS"], "as a group"),
        ("server.xml", tomcat("<Connector SSLEnabled='true'><SSLHostConfig><Certificate type='RSA'/></SSLHostConfig></Connector>"), vec!["RSA", "TLS"], ""),
        ("server.xml", tomcat("<Realm digest='SHA-256'/>"), vec!["SHA-256"], ""),
        ("server.xml", tomcat("<CredentialHandler className='a.SecretKeyCredentialHandler'/>"), vec!["PBKDF2-SHA-1"], ""),
        ("server.xml", tomcat("<Interceptor className='a.EncryptInterceptor'/>"), vec![], "its own default"),
        ("server.xml", tomcat("<Valve className='a.SSLValve'/>"), vec![], ""),
        ("server.xml", tomcat("&more;"), vec![], "that are not there"),
        ("server.xml", "<Server><Realm digest='MD5'/><a".into(), vec!["MD5"], "could not be read to its end"),
        ("context.xml", "<Context><Parameter name='jwt.algorithm' value='HS256'/></Context>".into(), vec!["HMAC-SHA-256"], ""),
        ("web.xml", web("<transport-guarantee>CONFIDENTIAL</transport-guarantee>"), vec!["TLS"], ""),
        ("web.xml", web("<transport-guarantee>NONE</transport-guarantee>"), vec![], ""),
        ("web.xml", web("<auth-method>DIGEST</auth-method>"), vec![], "its own default"),
        ("web.xml", web("<param-name>a.digest</param-name><param-value>MD5</param-value>"), vec!["MD5"], ""),
        ("other.xml", "<beans><Realm digest='MD5'/></beans>".into(), vec![], "is not read yet"),
    ] {
        let answer = scan(name, &text);
        let mut named = names(&answer);
        named.sort_unstable();
        let said = unread(&answer);
        assert_eq!(named, expected, "{text}: {said}");
        assert!(said.contains(reason), "{text}: {said}");
        assert_eq!(state(&answer) == "covered", reason.is_empty(), "{text}: {said}");
    }
}

#[test]
fn what_java_does_not_check_is_said() {
    for (text, expected) in [
        (
            "ssl.endpoint.identification.algorithm=\n",
            Some("hostname-off"),
        ),
        ("ssl.endpoint.identification.algorithm=HTTPS\n", None),
        ("quarkus.tls.trust-all=true\n", Some("off")),
        ("quarkus.tls.trust-all=false\n", None),
        (
            "a.url=jdbc:sqlserver://b;encrypt=true;trustServerCertificate=true\n",
            Some("off"),
        ),
    ] {
        let findings = scan("a.properties", text)["findings"].to_string();
        match expected {
            Some(checks) => assert!(
                findings.contains(&format!("\"{checks}\"")),
                "{text}: {findings}"
            ),
            None => assert!(!findings.contains("off\""), "{text}: {findings}"),
        }
    }
}

#[test]
fn what_puppet_and_chef_have_is_read() {
    let chef = |text: &str| format!("include_recipe 'a'\n{text}");
    for (name, text, expected, reason) in [
        ("a.pp", "a { 'b': ssl_protocols => 'TLSv1.2' }\n", &["TLS"][..], ""),
        ("a.pp", "a { 'b': ensure => absent, ssl_protocols => 'TLSv1.2' }\n", &[][..], ""),
        ("a.pp", "a { default: digest => 'sha384'; ['b', 'c']: size => 1 }\n", &["SHA-384"][..], ""),
        ("a.pp", "@@a { 'b': c => 1; 'd': digest => 'sha384', }\n", &["SHA-384"][..], ""),
        ("a.pp", "a { 'b': since => { 'ssl_cert' => '9.2', 'ssl_ciphers' => '10' } }\n", &[][..], ""),
        ("a.pp", "A { digest => 'sha384' }\n", &["SHA-384"][..], ""),
        ("a.pp", "A['b'] -> C['d'] { digest => 'sha384' }\n", &["SHA-384"][..], ""),
        ("a.pp", "if $a { b { 'c': digest => 'sha384' } } elsif $a =~ /{'/ { } else { b { 'd': digest => 'sha224' } }\n", &["SHA-224", "SHA-384"][..], ""),
        ("a.pp", "case $a { 'b', /^c'/: { d { 'e': digest => 'sha384' } } default: { } }\n", &["SHA-384"][..], ""),
        ("a.pp", "class a ($digest = 'md5', $b = { 'digest' => 'md5' }) inherits c { d { 'e': digest => 'sha384' } }\n", &["SHA-384"][..], ""),
        ("a.pp", "define a($digest = 'md5') { }\n# md5\n/* md5 ' */\n", &[][..], ""),
        ("a.pp", "$a = $b.map |$c| { d($c) }\n$digest = 'sha384'\n", &["SHA-384"][..], ""),
        ("a.pp", "$digest = 'sha384' $b = 1\n", &["SHA-384"][..], ""),
        ("a.pp", "a { 'b': c => { 'digest' => Sensitive('sha384') }, d => [{ digest => 'sha224' }] }\n", &["SHA-224", "SHA-384"][..], ""),
        ("a.pp", "sshd_config { 'Ciphers': value => 'aes128-ctr' }\n", &["AES-CTR-128"][..], ""),
        ("a.pp", "file { '/etc/ssh/sshd_config': content => \"Ciphers aes128-ctr\\n\" }\n", &["AES-CTR-128", "SSH"][..], ""),
        ("a.pp", "file { 'b': path => '/etc/ssh/sshd_config', content => @(END) }\n  Ciphers aes128-ctr\n  | END\n", &["AES-CTR-128", "SSH"][..], ""),
        ("a.pp", "file_line { 'b': path => '/etc/ssh/sshd_config', line => 'Ciphers aes128-ctr' }\n", &["AES-CTR-128", "SSH"][..], ""),
        ("a.pp", "exec { 'b': command => ['openssl', 'dgst', '-sha384', $c] }\n", &["SHA-384"][..], ""),
        ("a.pp", "exec { 'b': command => 'c', unless => ['true', 'openssl dgst -sha384 c'] }\n", &["SHA-384"][..], ""),
        ("a.pp", "exec { 'b': provider => powershell, command => 'Get-FileHash c -Algorithm SHA384' }\n", &["SHA-384"][..], ""),
        ("a.pp", "cron { 'openssl dgst -md5 c': command => 'openssl dgst -sha384 c' }\n", &["SHA-384"][..], ""),
        ("a.pp", "dhparam { 'b': }\n", &["DH-512"][..], ""),
        ("a.pp", "ssl_pkey { 'b': }\n", &["RSA-2048"][..], ""),
        ("a.pp", "ssl_pkey { 'b': authentication => ec }\n", &["EC-P-384"][..], ""),
        ("a.pp", "openssl::certificate::x509 { 'b': key_size => 4096 }\n", &["RSA-4096"][..], "its own default"),
        ("a.pp", "$a = pw_hash('b', 'SHA-512', 'c')\n", &["SHA-512"][..], ""),
        ("a.pp", "$a = postgresql::postgresql_password('b', 'c', false, 'md5')\n", &["MD5"][..], ""),
        ("a.pp", "$a = postgresql::postgresql_password('b', 'c')\n", &[][..], "its own default"),
        ("a.pp", "$a = $b.sha256\n$c = \"${sha1('d')}\"\n", &["SHA-256"][..], "chooses which"),
        ("a.pp", "include apache::mod::ssl\n", &[][..], "names cryptography"),
        ("a.pp", "a { 'b': digest => 'sha384' }\n$c = 'd\n", &["SHA-384"][..], "to its end"),
        ("a.pp", "begin\n writeln(md5('a'));\nend.\n", &[][..], "not read"),
        ("a.pp", "procedure a;\nbegin\n b := md5('a');\nend;\n", &[][..], "not read"),
        ("a.pp", "unit Main;\n{ md5 ' }\ninterface\nuses Classes;\n", &[][..], "not read"),
        ("a.rb", "default['a']['digest'] = 'sha384'\n", &["SHA-384"][..], ""),
        ("a.rb", "default['a']['digest'] =\n  'sha384' if b\n", &["SHA-384"][..], ""),
        ("a.rb", "node.override['a'] = { hash_algorithm: 'sha384', 'b' => { :hash_algorithm => 'sha224' } }\n", &["SHA-224", "SHA-384"][..], ""),
        ("a.rb", "if node['a']['digest'] == 'md5'\nend\ninclude_recipe 'a'\n", &[][..], ""),
        ("a.rb", &chef("a 'b' do\n hash_algorithm 'sha384' if c\nend\n"), &["SHA-384"][..], ""),
        ("a.rb", &chef("a 'b' do\n if c\n  hash_algorithm('sha384')\n end\n d.each do |e|\n  hash_algorithm 'md5'\n end\nend\n"), &["SHA-384"][..], ""),
        ("a.rb", &chef("a 'b' do\n hash_algorithm 'sha384'\n action :delete\nend\n"), &[][..], ""),
        ("a.rb", &chef("%w(a b).each do |c|\n d c do\n  hash_algorithm lazy { 'sha384' }\n end\nend\n"), &["SHA-384"][..], ""),
        ("a.rb", &chef("property :digest, String, default: 'md5'\naction :create do\n a 'b' do\n  hash_algorithm 'sha384'\n end\nend\n"), &["SHA-384"][..], ""),
        ("a.rb", &chef("while a do\n b\nend\nc 'd' do\n hash_algorithm 'sha384'\nend\n"), &["SHA-384"][..], ""),
        ("a.rb", &chef("execute 'a' do\n command <<~END\n  openssl dgst -sha384 b\n END\n not_if 'openssl dgst -sha224 b'\nend\n"), &["SHA-224", "SHA-384"][..], ""),
        ("a.rb", &chef("execute 'openssl dgst -sha384 b'\n"), &["SHA-384"][..], ""),
        ("a.rb", &chef("powershell_script 'a' do\n code 'Get-FileHash c -Algorithm SHA384'\nend\n"), &["SHA-384"][..], ""),
        ("a.rb", &chef("script 'a' do\n interpreter 'python'\n code 'hashlib.md5(b)'\nend\n"), &[][..], "names cryptography"),
        ("a.rb", &chef("a = shell_out!('openssl', 'dgst', '-sha384', 'b', timeout: 5)\n"), &["SHA-384"][..], ""),
        ("a.rb", &chef("openssl_dhparam 'a'\n"), &["DH-2048"][..], ""),
        ("a.rb", &chef("openssl_rsa_private_key 'a' do\n key_pass 'b'\nend\n"), &["3DES", "RSA-2048"][..], ""),
        ("a.rb", &chef("openssl_ec_private_key 'a' do\n key_curve 'secp521r1'\nend\n"), &["EC-P-521"][..], ""),
        ("a.rb", &chef("openssl_x509_request 'a' do\n key_file 'b'\nend\n"), &[][..], "its own default"),
        ("a.rb", &chef("openssl_x509_certificate 'a' do\n key_type 'ec'\nend\n"), &["EC-P-256"][..], "its own default"),
        ("a.rb", &chef("a 'b' do\n c 1\nend if d\ne 'f' do end; if g\n hash_algorithm 'md5'\nend\n"), &[][..], ""),
        ("a.rb", &chef("a 'b' do\n c end = if d\n hash_algorithm 'md5'\nend\n"), &[][..], ""),
        ("a.rb", &chef("=begin\na 'b' do\n hash_algorithm 'md5'\nend\n=end\na = b / 2 # '\nc = /'/\nd 'e' do\n hash_algorithm 'sha384'\nend\n"), &["SHA-384"][..], ""),
    ] {
        let answer = scan(name, text);
        let mut named = names(&answer);
        named.sort_unstable();
        named.dedup();
        let said = unread(&answer);
        assert_eq!(named, expected, "{text}: {said}");
        assert!(said.contains(reason), "{text}: {said}");
        // Without a reason to say more, all of it is read.
        assert_eq!(state(&answer) == "covered", reason.is_empty(), "{text}: {said}");
    }
}

#[test]
fn vpn_and_kerberos_choices() {
    for (file, text, expected) in [
        ("wg0.conf", "[Interface]\nPrivateKey=PRIVATE_MARKER\n[Peer]\nPresharedKey=PRIVATE_MARKER\n", &[("X25519", 3), ("ChaCha20-Poly1305", 3), ("BLAKE2s", 3)][..]),
        ("tunnel.wg", "[Interface]\n[Peer]\n", &[("X25519", 2)]),
        ("client.ovpn", "client\ncipher BF-CBC\ndata-ciphers AES-256-GCM:CHACHA20-POLY1305\ndata-ciphers-fallback AES-128-CBC\nauth SHA1\ntls-version-min 1.2\ntls-cipher ECDHE-RSA-AES128-GCM-SHA256\ntls-ciphersuites TLS_AES_256_GCM_SHA384\ndh params.pem\necdh-curve prime256v1\n<tls-auth>\n-----BEGIN OpenVPN Static key V1-----\nPRIVATE_MARKER\ncipher AES-192-CBC\n-----END OpenVPN Static key V1-----\n</tls-auth>\n", &[("Blowfish-CBC", 2), ("AES-GCM-256", 3), ("ChaCha20-Poly1305", 3), ("AES-CBC-128", 4), ("HMAC-SHA-1", 5), ("TLS", 6), ("RSA", 7), ("SHA-384", 8), ("DH", 9), ("EC-P-256", 10)]),
        ("server.conf", "port 1194\nncp-ciphers AES-128-GCM:AES-256-GCM\nsecret PRIVATE_MARKER\n", &[("AES-GCM-128",2), ("AES-GCM-256",2)]),
        ("krb5.conf", "[libdefaults]\npermitted_enctypes = rc4-hmac aes256-cts-hmac-sha384-192\ndefault_tgs_enctypes = aes128-cts\nallow_weak_crypto = false\n", &[("RC4", 2), ("HMAC-MD5", 2), ("AES-256", 2), ("HMAC-SHA-384", 2), ("AES-128", 3), ("HMAC-SHA-1", 3)]),
        ("kdc.conf", "[realms]\n EXAMPLE = {\n supported_enctypes = arcfour-hmac:normal aes256-cts:normal\n }", &[("RC4", 3), ("AES-256", 3)]),
    ] {
        let answer = scan(file, text);
        for &(name, line) in expected {
            assert!(places(&answer, name).iter().any(|(_, at)| *at == line), "{file} {name}: {answer}");
        }
        if file == "client.ovpn" {
            assert!(places(&answer, "AES-GCM-256").contains(&("data-ciphers[1]".to_string(),3)));
            assert!(places(&answer, "ChaCha20-Poly1305").contains(&("data-ciphers[2]".to_string(),3)));
        }
        assert!(!names(&answer).contains(&"AES-CBC-192"));
        assert!(!written(file, text).contains("PRIVATE_MARKER"));
    }
    for (file, text) in [
        ("wg0.conf", "[Interface]\nPrivateKey=PRIVATE_MARKER"),
        ("a.ovpn", "data-ciphers PRIVATE_MARKER"),
        ("krb5.conf", "[libdefaults]\nallow_weak_crypto = true"),
    ] {
        let answer = scan(file, text);
        assert_eq!(state(&answer), "not-covered", "{answer}");
        assert!(names(&answer).is_empty());
        assert!(!written(file, text).contains("PRIVATE_MARKER"));
    }
}

#[test]
fn settings_without_a_reader_are_said() {
    for (name, text) in [
        ("slapd.ldif", "dn: cn=config\nolcTLSProtocolMin: 3.3\n"),
        (
            "jaas.conf",
            "a { org.apache.kafka.common.security.scram.ScramLoginModule required; };\n",
        ),
    ] {
        let said = unread(&scan(name, text));
        assert!(said.contains("not read yet"), "{text}: {said}");
    }
}

#[test]
fn plain_settings_require_the_right_shape_for_each_assignment() {
    for (file, text) in [
        ("a.conf", "[storage]\ncipher = AES-256-GCM # note\n"),
        ("a.cfg", "cipher: 'AES-256-GCM' ; note\n"),
        ("a.ini", "cipher AES-256-GCM // note\nretries 2\n"),
        ("a.properties", "cipher = AES-256-GCM\n"),
        ("a.env", "CIPHER=\"AES-256-GCM\"\n"),
        (".env.local", "CIPHER=AES-256-GCM\n"),
    ] {
        let answer = scan(file, text);
        assert_eq!(names(&answer), ["AES-GCM-256"], "{file}");
        assert_eq!(state(&answer), "covered", "{file}: {}", unread(&answer));
    }
    let mixed = scan("a.cfg", "cipher AES-256-GCM\nretries = 2\n");
    assert!(names(&mixed).is_empty());
    assert!(unread(&mixed).contains("a.cfg:1: uses a settings format that is not read yet"));
    for (text, reason) in [
        ("cipher = AES-256-GCM\nretries 2\n", None),
        ("cipher = AES-256-GCM\nother {\n  retries = 2\n}\n", None),
        ("cipher = AES-256-GCM\ncommand alpha beta\n", None),
        ("cipher = AES-256-GCM\ninclude \"another.conf\"\n", None),
        (
            "cipher = AES-256-GCM\ninclude \"tls.conf\"\n",
            Some("a.cfg:2: uses a settings format that is not read yet"),
        ),
    ] {
        let answer = scan("a.cfg", text);
        assert_eq!(names(&answer), ["AES-GCM-256"]);
        assert_eq!(
            state(&answer),
            if reason.is_some() {
                "partial"
            } else {
                "covered"
            }
        );
        if let Some(reason) = reason {
            assert!(unread(&answer).contains(reason));
        }
    }
    let postgres = scan(
        "postgresql.conf",
        "ssl = on\nssl_min_protocol_version = 'TLSv1.2'\n",
    );
    assert_eq!(names(&postgres), ["TLS"]);
    assert_eq!(state(&postgres), "covered");
    let slapd = scan("slapd.conf", "TLSCipherSuite HIGH\n");
    assert!(unread(&slapd).contains("only as a group"));
}

#[test]
fn plain_settings_ignore_labels_digests_and_comments() {
    let text = "# cipher = AES-256-GCM\n; hash = SHA-256\n// cipher = DES\n\
        title = AES-256-GCM\nname = des\nmode = gcm\n\
        sha256 = 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08\n\
        url = http://localhost:8080/a#part\n";
    for file in ["a.conf", "a.cfg", "a.ini", ".env"] {
        let answer = scan(file, text);
        assert!(names(&answer).is_empty(), "{file}");
        assert_eq!(state(&answer), "covered", "{file}: {}", unread(&answer));
    }
    assert_eq!(
        names(&scan("a.conf", "selected = AES-256-GCM\n")),
        ["AES-GCM-256"]
    );
    assert_eq!(names(&scan("a.conf", "cipher = des\n")), ["DES"]);
}

#[test]
fn generic_settings_keep_secret_values_out_of_every_output() {
    for (file, text) in [
        (
            ".env",
            "API_TOKEN='SECRET # ; // = value'\nCIPHER=AES-256-GCM\n",
        ),
        (
            "a.toml",
            "password = '''\nSECRET\n'''\ncipher = 'AES-256-GCM'\n",
        ),
    ] {
        let text = text.replace("SECRET", SECRET);
        assert_eq!(names(&scan(file, &text)), ["AES-GCM-256"]);
        let said = written(file, &text);
        assert!(!said.contains("7Hx9Qz"), "{file}");
        assert!(!said.contains("9QzSecret"), "{file}");
    }
}

#[test]
fn toml_reads_tables_arrays_dotted_keys_and_multiline_strings() {
    let text = concat!(
        "storage.cipher = \"\"\"\nAES-\\\n  256-GCM\"\"\"\n",
        "[tls]\nmin_version = 1.2\n",
        "[[signers]]\noptions = {signature = 'Ed25519', hash = ['SHA-256', 'SHA-384']}\n",
        "[[signers]]\noptions = {hash = ['SHA-512', # first\n 'SHA-256',]}\n",
        "'not.a.path' = 'value'\n",
        "'odd.key' . \"ci\\u0070her\" = 'AES-128-GCM'\n",
        "created = 2025-12-10 12:30:45Z\n",
    );
    let answer = scan("a.toml", text);
    let mut found = names(&answer);
    found.sort_unstable();
    assert_eq!(
        found,
        [
            "AES-GCM-128",
            "AES-GCM-256",
            "Ed25519",
            "SHA-256",
            "SHA-384",
            "SHA-512",
            "TLS"
        ]
    );
    assert_eq!(
        places(&answer, "AES-GCM-256"),
        [("storage.cipher".into(), 1)]
    );
    assert_eq!(places(&answer, "TLS"), [("tls.min_version".into(), 5)]);
    assert_eq!(state(&answer), "covered", "{}", unread(&answer));
    assert_eq!(answer, scan("a.toml", text));
}

#[test]
fn malformed_toml_never_commits_settings() {
    for tail in [
        "other = [\"never ends\"\n",
        "cipher = 'AES-128-GCM'\n",
        "cipher.more = 1\n",
        "a = {b = 1,}\n",
        "a = 01\n",
        "a = \"\\uD800\"\n",
        "[a]\n[a]\n",
        "[a]\nb.c = 1\n[a.b]\n",
        "a = {b = 1}\n[a]\n",
    ] {
        let answer = scan("a.toml", &format!("cipher = 'AES-256-GCM'\n{tail}"));
        assert!(names(&answer).is_empty(), "{tail}");
        assert!(unread(&answer).contains("not written correctly"), "{tail}");
    }
}

#[test]
fn toml_requires_utf8() {
    let mut detector = Cryptography::new([]);
    let text = b"cipher = 'AES-256-GCM'\ninvalid = '\xff\xff\xff\xff\xff\xff\xff\xff'\n";
    let answer = walk::bytes(text, "a.toml", &mut [&mut detector], Limits::default());
    assert!(names(&answer).is_empty());
    assert!(unread(&answer).contains("not written correctly"));
}

#[test]
fn what_jetty_wildfly_and_liberty_have_is_read() {
    let jetty =
        |text: &str| format!("<Configure class='a.b.SslContextFactory$Server'>{text}</Configure>");
    let wildfly = |text: &str| format!("<server xmlns='urn:jboss:domain:20.0'>{text}</server>");
    let liberty = |text: &str| format!("<server>{text}</server>");
    let cli = |text: &str| format!("embed-server\n{text}\n");
    for (name, text, expected, reason) in [
        ("a.xml", &*jetty("<Set name='IncludeProtocols'><Array><Item>TLSv1.2</Item></Array></Set>"), &["TLS"][..], ""),
        ("a.xml", &jetty("<Call name='setProtocol'><Arg>TLSv1.2</Arg></Call>"), &["TLS"][..], ""),
        ("a.xml", &jetty("<Set name='ExcludeCipherSuites'><Array><Item>TLS_RSA_WITH_RC4_128_MD5</Item></Array></Set>"), &["TLS"][..], ""),
        ("a.xml", &jetty("<Set name='IncludeCipherSuites'><Array><Item>TLS_ECDHE_.*</Item></Array></Set>"), &["TLS"][..], "only as a group"),
        ("a.xml", &jetty("<Set name='KeyStorePath'><Property name='a' default='b'/></Set>"), &[][..], "chooses which"),
        ("a.xml", &jetty("<Set name='Provider' property='a'/>"), &[][..], "chooses which"),
        ("a.xml", "<Configure class='a.Server'><New class='a.security.authentication.DigestAuthenticator'/></Configure>", &[][..], "its own default"),
        ("a.xml", "<Configure class='a.Server'><Set name='algorithm'>SHA-384</Set></Configure>", &["SHA-384"][..], ""),
        ("a.xml", "<Configure class='a.Server'><Call class='java.lang.System' name='setProperty'><Arg>jdk.tls.namedGroups</Arg><Arg>secp384r1</Arg></Call></Configure>", &["ECDH-P-384", "TLS"][..], ""),
        ("a.xml", "<Configure class='a.Server'><Set name='algorithm'>SHA-384</Set></a>", &["SHA-384"][..], "to its end"),
        ("a.xml", "<Configure class='a.Server'><Set name='algorithm'>SHA-384</Ref></Configure>", &["SHA-384"][..], "to its end"),
        ("start.ini", "--module=http,ssl\n", &["TLS"][..], ""),
        ("start.ini", "--module=http2c\njetty.http.port=1\n#--module=ssl\n", &[][..], ""),
        ("a.ini", "--module=server\njetty.sslContext.excludeProtocols=TLSv1\njetty.sslContext.excludeCipherSuites=TLS_RSA_WITH_RC4_128_MD5\n", &[][..], ""),
        ("start.ini", "jetty.sslContext.includeCipherSuites?=TLS_AES_128_GCM_SHA256\n", &["AES-GCM-128", "SHA-256", "TLS"][..], ""),
        ("realm.properties", "a: MD5:0123456789abcdef0123456789abcdef,b\n", &["MD5"][..], ""),
        ("a.xml", &wildfly("<https-listener enabled-protocols='SSLv2Hello,TLSv1.2' ssl-context='a'/>"), &["TLS"][..], ""),
        ("a.xml", &wildfly("<server-ssl-context protocols='${a:TLSv1.2}'/>"), &["TLS"][..], "chooses which"),
        ("a.xml", &wildfly("<server-ssl-context protocols='${a}'/>"), &["TLS"][..], "chooses which"),
        ("a.xml", &wildfly("<server-ssl-context cipher-suite-filter='DEFAULT'/>"), &["TLS"][..], "only as a group"),
        ("a.xml", &wildfly("<key-manager algorithm='SunX509' key-store='a' alias-filter='md5'/><trust-manager algorithm='PKIX'/>"), &[][..], ""),
        ("a.xml", &wildfly("<simple-digest-mapper password-index='1'/>"), &["MD5"][..], ""),
        ("a.xml", &wildfly("<salted-simple-digest-mapper algorithm='password-salt-digest-sha-384'/>"), &["SHA-384"][..], ""),
        ("a.xml", &wildfly("<scram-mapper algorithm='scram-sha-384'/>"), &["HMAC-SHA-384", "PBKDF2-SHA-384"][..], ""),
        ("a.xml", &wildfly("<x509-credential-mapper digest-from='1'/>"), &["SHA-1"][..], ""),
        ("a.xml", &wildfly("<x509-credential-mapper digest-from='1' digest-algorithm='SHA-256'/>"), &["SHA-256"][..], ""),
        ("a.xml", &wildfly("<secret-key-credential-store name='a'/>"), &["AES-256"][..], ""),
        ("a.xml", &wildfly("<secret-key-credential-store key-size='128'/>"), &["AES-128"][..], ""),
        ("a.xml", &wildfly("<credential-store name='a'/>"), &[][..], "its own default"),
        ("a.xml", &wildfly("<mechanism mechanism-name='DIGEST'/><mechanism mechanism-name='BASIC'/>"), &["MD5"][..], ""),
        ("a.xml", &wildfly("<mechanism mechanism-name='SCRAM-SHA-256-PLUS'/>"), &["HMAC-SHA-256", "PBKDF2-SHA-256"][..], ""),
        ("a.xml", &wildfly("<authentication-configuration sasl-mechanism-selector='-DIGEST-MD5 PLAIN'/>"), &[][..], ""),
        ("a.xml", &wildfly("<filter enabling='false' predefined='HASH_MD5'/>"), &[][..], ""),
        ("a.xml", &wildfly("<protocol type='SYM_ENCRYPT'><property name='sym_algorithm'>AES</property></protocol>"), &["AES"][..], ""),
        ("a.xml", &wildfly("<protocol type='SYM_ENCRYPT'/>"), &[][..], "its own default"),
        ("a.xml", &wildfly("<system-properties><property name='https.protocols' value='TLSv1.2'/></system-properties>"), &["TLS"][..], ""),
        ("a.xml", "<e:a xmlns:e='urn:elytron:client:1.7'><e:ssl-context name='b'><e:protocol names='TLSv1.3'/></e:ssl-context></e:a>", &["TLS"][..], ""),
        ("a.cli", &cli("/subsystem=elytron/server-ssl-context=a:add(protocols=[\"TLSv1.2\"])"), &["TLS"][..], ""),
        ("a.cli", &cli("/subsystem=elytron/server-ssl-context=a:remove()\n# md5"), &[][..], ""),
        ("a.cli", &cli("/subsystem=elytron/jdbc-realm=a:add(principal-query=[{sql=\"b, c=d\",simple-digest-mapper={algorithm=simple-digest-sha-384}},{bcrypt-mapper={salt-index=1}}])"), &["SHA-384", "bcrypt"][..], ""),
        ("a.cli", &cli("/subsystem=elytron/server-ssl-context=a:write-attribute(name=protocols, \\\n value=[TLSv1.3])"), &["TLS"][..], ""),
        ("a.cli", &cli("/subsystem=elytron/key-store=a:generate-key-pair(alias=b)"), &["RSA"][..], ""),
        ("a.cli", &cli("/system-property=https.protocols:add(value=TLSv1.2)"), &["TLS"][..], ""),
        ("a.cli", &cli("security enable-ssl-http-server --interactive"), &["TLS"][..], ""),
        ("a.cli", "a tool of another kind has md5\n", &[][..], "not read"),
        ("server.xml", &liberty("<ssl id='a' sslProtocol='SSL_TLSv2'/>"), &["TLS"][..], ""),
        ("server.xml", &liberty("<ssl><sslProtocol>TLSv1.2</sslProtocol></ssl>"), &["TLS"][..], ""),
        ("server.xml", &liberty("<feature>transportSecurity-1.0</feature><httpEndpoint httpsPort='1'/>"), &["TLS"][..], ""),
        ("server.xml", &liberty("<httpEndpoint httpsPort='1'/>"), &[][..], "its own default"),
        ("server.xml", &liberty("<httpEndpoint httpsPort='-1'/>"), &[][..], ""),
        ("server.xml", &liberty("<jwtBuilder id='a'/>"), &["RSASSA-PKCS1", "SHA-256"][..], ""),
        ("server.xml", &liberty("<jwtBuilder><signatureAlgorithm>ES384</signatureAlgorithm></jwtBuilder>"), &["ECDSA-P-384", "SHA-384"][..], ""),
        ("server.xml", &liberty("<jwtConsumer signatureAlgorithm='none'/>"), &[][..], ""),
        ("server.xml", &liberty("<jwtConsumer signatureAlgorithm='${a}'/>"), &[][..], "chooses which"),
        ("server.xml", &liberty("<samlWebSso20 signatureMethodAlgorithm='SHA1'/>"), &["RSASSA-PKCS1", "SHA-1"][..], ""),
        ("server.xml", &liberty("<user password='{xor}Lz4sLCgwLTs='/>"), &[][..], ""),
        ("server.xml", &liberty("<user password='{hash}a'/><a password='{aes}b'/>"), &["AES", "PBKDF2"][..], ""),
        ("server.xml", &liberty("<ltpa expiration='1'/>"), &[][..], "its own default"),
        ("server.xml", &liberty("<include location='ssl/a.xml'/>"), &[][..], "not there"),
    ] {
        let answer = scan(name, text);
        let mut named = names(&answer);
        named.sort_unstable();
        named.dedup();
        let said = unread(&answer);
        assert_eq!(named, expected, "{text}: {said}");
        assert!(said.contains(reason), "{text}: {said}");
        assert_eq!(state(&answer) == "covered", reason.is_empty(), "{text}: {said}");
    }
}

#[test]
fn what_iis_has_of_its_own_is_read() {
    for (name, text, expected, reason) in [
        ("applicationHost.config", "<configuration><binding protocol='https' bindingInformation='*:443:' sslFlags='1'/></configuration>", &["TLS"][..], ""),
        ("applicationHost.config", "<configuration><binding protocol='http' bindingInformation='*:80:' sslFlags='0'/></configuration>", &[][..], ""),
        ("applicationHost.config", "<configuration><ftpServer><ssl serverCertHash='8a' controlChannelPolicy='SslRequire'/></ftpServer></configuration>", &["TLS"][..], ""),
        ("applicationHost.config", "<configuration><ftpServer><ssl serverCertHash='8a'/></ftpServer></configuration>", &["TLS"][..], ""),
        ("applicationHost.config", "<configuration><ftpServer><ssl serverCertHash='8a' controlChannelPolicy='SslAllow'/></ftpServer></configuration>", &[][..], "if the other side offers"),
        ("applicationHost.config", "<configuration><ftpServer><ssl serverCertHash='' controlChannelPolicy='SslRequire'/></ftpServer></configuration>", &[][..], ""),
        ("applicationHost.config", "<configuration><access sslFlags='Ssl, Ssl128'/></configuration>", &["TLS"][..], ""),
        ("applicationHost.config", "<configuration><access sslFlags='264'/></configuration>", &["TLS"][..], ""),
        ("applicationHost.config", "<configuration><access sslFlags='32'/></configuration>", &[][..], ""),
        ("applicationHost.config", "<configuration><access sslFlags='SslNegotiateCert'/></configuration>", &[][..], ""),
        ("applicationHost.config", "<configuration><digestAuthentication enabled='true'/></configuration>", &[][..], "its own default"),
        ("applicationHost.config", "<configuration><digestAuthentication enabled='false'/></configuration>", &[][..], ""),
        ("applicationHost.config", "<configuration><hsts enabled='true' redirectHttpToHttps='true'/></configuration>", &["TLS"][..], ""),
        ("applicationHost.config", "<configuration><hsts enabled='false' redirectHttpToHttps='true'/></configuration>", &[][..], ""),
        ("applicationHost.config", "<configuration><mimeMap fileExtension='.p7b' mimeType='application/x-pkcs7-certificates'/></configuration>", &[][..], ""),
        ("applicationHost.config", "<configuration><processModel password='[enc:IISWASOnlyAesProvider:57:enc]'/></configuration>", &["AES"][..], ""),
        ("applicationHost.config", "<configuration><processModel password='[enc:Own:57:enc]'/></configuration>", &[][..], "turns on encryption"),
        ("applicationHost.config", "<configuration><add type='Microsoft.ApplicationHost.AesProtectedConfigurationProvider' useOAEP='true'/></configuration>", &["AES", "RSAES-OAEP"][..], ""),
        ("applicationHost.config", "<configuration><add type='Microsoft.ApplicationHost.CngProtectedConfigurationProvider'/></configuration>", &[][..], "its own default"),
        ("a.cmd", "appcmd set config /section:access /sslFlags:Ssl,SslRequireCert\n", &["TLS"][..], ""),
        ("a.cmd", "%windir%\\system32\\inetsrv\\appcmd.exe set site /site.name:Contoso /+bindings.[protocol='https',bindingInformation='*:443:']\n", &["TLS"][..], ""),
        ("a.cmd", "%windir%\\system32\\inetsrv\\appcmd.exe set site /site.name:Contoso /-bindings.[protocol='https',bindingInformation='*:443:']\n", &[][..], ""),
        ("a.cmd", "appcmd add site /name:a /bindings:\"http/*:80:,https/*:443:\"\n", &["TLS"][..], ""),
        ("a.cmd", "appcmd.exe set config -section:system.applicationHost/sites /+\"[name='Contoso'].bindings.[protocol='https',bindingInformation='*:443:']\" /commit:apphost\n", &["TLS"][..], ""),
        ("a.cmd", "appcmd set config -section:system.webServer/security/authentication/digestAuthentication /enabled:true\n", &[][..], "its own default"),
        ("a.cmd", "appcmd set site a /[name='a'].ftpServer.security.ssl.controlChannelPolicy:SslRequire\n", &["TLS"][..], ""),
        ("a.cmd", "netsh http add sslcert ipport=0.0.0.0:443 certhash=8a7b appid={a}\n", &["TLS"][..], ""),
        ("a.cmd", "netsh http delete sslcert ipport=0.0.0.0:443\n", &[][..], ""),
        ("a.cmd", "netsh advfirewall consec add rule name=a qmsecmethods=esp:sha1-3des\n", &[][..], "names cryptography"),
        ("a.cmd", "netsh interface show interface\n", &[][..], ""),
        ("a.cmd", "appcmd list config\n", &[][..], ""),
        ("a.cmd", "appcmd set config /section:machineKey /validation:SHA1\n", &[][..], "names cryptography"),
        ("a.ps1", "New-WebBinding -Name a -Protocol https -Port 443 -SslFlags 1\n", &["TLS"][..], ""),
        ("a.ps1", "Set-WebConfigurationProperty -Filter /system.webServer/security/access -Name sslFlags -Value Ssl\n", &["TLS"][..], ""),
        ("a.ps1", "Set-WebConfigurationProperty -PSPath IIS:\\ -Filter \"/system.webServer/security/authentication/digestAuthentication\" -Name enabled -Value $true\n", &[][..], "its own default"),
        ("a.ps1", "Set-WebConfigurationProperty -Filter /a -Name enabled -Value True\n", &[][..], ""),
        ("a.ps1", "Set-ItemProperty IIS:\\Sites\\a -Name ftpServer.security.ssl.controlChannelPolicy -Value 1\n", &["TLS"][..], ""),
        ("a.ps1", "Set-ItemProperty IIS:\\Sites\\a -Name ftpServer.security.ssl.serverCertHash -Value $hash\n", &[][..], ""),
        ("a.ps1", "(Get-WebBinding -Name a -Protocol https).AddSslCertificate($t, \"my\")\n", &["TLS"][..], ""),
        ("a.ps1", "New-Item IIS:\\SslBindings\\0.0.0.0!443 -Value $c\n", &["TLS"][..], ""),
        ("a.ps1", "& \"$env:windir\\system32\\inetsrv\\appcmd.exe\" set config /section:access /sslFlags:Ssl\n", &["TLS"][..], ""),
        ("a.ps1", "netsh http add sslcert ipport=0.0.0.0:443 certhash=$h \"appid={a}\"\n", &["TLS"][..], ""),
    ] {
        let answer = scan(name, text);
        let mut named = names(&answer);
        named.sort_unstable();
        let said = unread(&answer);
        assert_eq!(named, expected, "{text}: {said}");
        assert!(said.contains(reason), "{text}: {said}");
        assert_eq!(state(&answer) == "covered", reason.is_empty(), "{text}: {said}");
    }
}

#[test]
fn wifi_settings_report_only_explicit_algorithms() {
    for (file, text, expected) in [
        ("wpa_supplicant.conf", "network={\n proto=RSN\n pairwise=CCMP TKIP\n group=GCMP-256\n key_mgmt=SAE\n psk=\"PRIVATE_MARKER\"\n}\n", &[("AES-CCM-128", "pairwise", 3), ("RC4", "pairwise", 3), ("AES-GCM-256", "group", 4), ("SAE", "key_mgmt", 5)][..]),
        ("hostapd.conf", "wpa=2\nwpa_pairwise=TKIP\nrsn_pairwise=CCMP\nwpa_key_mgmt=OWE\nieee80211w=2\nwpa_passphrase=PRIVATE_MARKER\n", &[("RC4", "wpa_pairwise", 2), ("AES-CCM-128", "rsn_pairwise", 3), ("OWE", "wpa_key_mgmt", 4)]),
        ("work.nmconnection", "[wifi-security]\nkey-mgmt=wpa-eap\npairwise=ccmp;\ngroup=tkip;\n[802-1x]\npassword=PRIVATE_MARKER\n", &[("TLS", "key-mgmt", 2), ("AES-CCM-128", "pairwise", 3), ("RC4", "group", 4)]),
        ("work.8021x", "[Security]\nEAP-Method=PEAP\nEAP-Password=PRIVATE_MARKER\n", &[("TLS", "EAP-Method", 2)]),
        ("profile.xml", "<WLANProfile xmlns=\"http://www.microsoft.com/networking/WLAN/profile/v1\">\n<MSM><security><authEncryption>\n<authentication>WPA3SAE</authentication>\n<encryption>AES</encryption>\n</authEncryption><sharedKey><keyMaterial>PRIVATE_MARKER</keyMaterial></sharedKey></security></MSM></WLANProfile>", &[("SAE", "authentication", 3), ("AES-CCM-128", "encryption", 4)]),
        ("hostapd.conf", "wep_key0=PRIVATE_MARKER\n", &[("RC4", "WEP", 1)]),
    ] {
        let answer = scan(file, text);
        assert_eq!(names(&answer).len(),expected.len(),"{answer}");
        for &(name, key, line) in expected {
            assert_eq!(places(&answer,name),[(key.to_owned(),line)], "{file} {name}: {answer}");
        }
        assert!(!written(file, text).contains("PRIVATE_MARKER"));
    }
    for (file, text) in [
        ("cafe.open", "[Settings]\nAutoConnect=true\n"),
        ("home.psk", "[Security]\nPassphrase=PRIVATE_MARKER\n"),
        ("hostapd.conf", "wpa=0\nieee80211w=0\n"),
        ("wpa_supplicant.conf", "network={\nkey_mgmt=NONE\n}\n"),
        ("open.nmconnection", "[wifi-security]\nkey-mgmt=none\n"),
        ("open.xml", "<WLANProfile><MSM><security><authEncryption><authentication>open</authentication><encryption>none</encryption></authEncryption></security></MSM></WLANProfile>"),
    ] {
        let answer = scan(file, text);
        assert!(names(&answer).is_empty(), "{file}: {answer}");
        assert!(unread(&answer) == "null" || unread(&answer) == "[]", "{file}: {answer}");
        assert!(!written(file, text).contains("PRIVATE_MARKER"));
    }
    let bad = "pairwise=CCMP PRIVATE_MARKER\npassword=PRIVATE_MARKER";
    let answer = scan("wpa_supplicant.conf", bad);
    assert!(unread(&answer).contains("pairwise"), "{answer}");
    assert!(!written("wpa_supplicant.conf", bad).contains("PRIVATE_MARKER"));
}

#[test]
fn wifi_sections_and_unknown_values_are_local_to_the_format() {
    for (file, text) in [
        (
            "test.nmconnection",
            "group=TKIP\n[Security]\npairwise=CCMP\n[802-1x]\ngroup=TKIP\n",
        ),
        (
            "test.psk",
            "[wifi-security]\npairwise=CCMP\n[Security]\nPassphrase=PRIVATE_MARKER\n",
        ),
        ("test.8021x", "[802-1x]\neap=TLS\n"),
    ] {
        assert!(names(&scan(file, text)).is_empty(), "{file}");
    }
    for (file, text, field) in [
        (
            "test.nmconnection",
            "[wifi-security]\ngroup=PRIVATE_MARKER;",
            "group",
        ),
        (
            "test.8021x",
            "[Security]\nEAP-Method=PRIVATE_MARKER",
            "EAP-Method",
        ),
        (
            "test.psk",
            "[Security]\nEncryptedSecurity=PRIVATE_MARKER",
            "Security",
        ),
        (
            "hostapd.conf",
            "rsn_pairwise=PRIVATE_MARKER",
            "rsn_pairwise",
        ),
        ("hostapd.conf", "wep_key0=", "WEP"),
    ] {
        let answer = scan(file, text);
        assert!(names(&answer).is_empty(), "{answer}");
        assert!(unread(&answer).contains(field), "{answer}");
        for output in [answer.to_string(), written(file, text)] {
            assert!(!output.contains("PRIVATE_MARKER") && !output.contains("wep_key0"));
        }
    }
}

#[test]
fn wifi_enterprise_choices_in_hostapd_and_supplicant_keep_their_lines() {
    for choice in ["FT-EAP-SHA384", "WPA-EAP-SUITE-B"] {
        for (file, text) in [
            ("hostapd.conf", format!("wpa=2\nwpa_key_mgmt={choice}\n")),
            (
                "wpa_supplicant.conf",
                format!("network={{\nkey_mgmt={choice}\n}}\n"),
            ),
        ] {
            let answer = scan(file, &text);
            assert_eq!(names(&answer), ["TLS"], "{file} {choice}: {answer}");
            assert!(places(&answer, "TLS").iter().any(|(_, line)| *line == 2));
            assert_eq!(state(&answer), "covered", "{answer}");
        }
        for (file, text) in [
            ("hostapd.conf", format!("wpa_key_mgmt={choice}-UNKNOWN\n")),
            (
                "lab.nmconnection",
                format!("[wifi-security]\nkey-mgmt={choice}\n"),
            ),
        ] {
            let answer = scan(file, &text);
            assert!(names(&answer).is_empty(), "{answer}");
            assert_ne!(state(&answer), "covered", "{answer}");
        }
    }
}

#[test]
fn wifi_extended_sae_names_are_specific_to_wpa_profiles() {
    for label in ["SAE-EXT-KEY", "FT-SAE-EXT-KEY"] {
        for (file, setting, text) in [
            (
                "hostapd.conf",
                "wpa_key_mgmt",
                format!("wpa=2\nwpa_key_mgmt={label}\n"),
            ),
            (
                "wpa_supplicant.conf",
                "key_mgmt",
                format!("network={{\nkey_mgmt={label}\n}}\n"),
            ),
        ] {
            let answer = scan(file, &text);
            assert_eq!(state(&answer), "covered", "{answer}");
            assert_eq!(names(&answer), ["SAE"], "{answer}");
            assert_eq!(places(&answer, "SAE"), [(setting.to_owned(), 2)]);
        }
        for (file,text) in [
            ("work.nmconnection",format!("[wifi-security]\nkey-mgmt={label}\n")),
            ("hostapd.conf",format!("wpa_key_mgmt={label}-UNKNOWN\n")),
            ("work.xml",format!("<WLANProfile><MSM><security><authEncryption><authentication>{label}</authentication></authEncryption></security></MSM></WLANProfile>")),
        ] {
            let answer=scan(file,&text);
            assert!(names(&answer).is_empty(),"{answer}");
            assert!(unread(&answer).contains("not known"),"{answer}");
        }
    }
}

#[test]
fn wifi_unknown_labels_keep_only_the_setting_and_line() {
    for (file,key,text) in [
        ("wpa_supplicant.conf","key_mgmt","network={\nkey_mgmt=PRIVATE_MARKER\n}\n"),
        ("hostapd.conf","wpa_key_mgmt","wpa=2\nwpa_key_mgmt=PRIVATE_MARKER\n"),
        ("work.nmconnection","key-mgmt","[wifi-security]\nkey-mgmt=PRIVATE_MARKER\n"),
        ("work.8021x","EAP-Method","[Security]\nEAP-Method=PRIVATE_MARKER\n"),
        ("work.xml","authentication","<WLANProfile><MSM><security><authEncryption>\n<authentication>PRIVATE_MARKER</authentication></authEncryption></security></MSM></WLANProfile>"),
    ] {
        let answer=scan(file,text);
        assert!(names(&answer).is_empty(),"{answer}");
        assert!(unread(&answer).contains(&format!("{file}:2 ({key})")),"{answer}");
        assert!(!written(file,text).contains("PRIVATE_MARKER"));
    }
}

#[test]
fn wifi_windows_profile_uses_the_explicit_encryption() {
    let profile = |cipher: &str| {
        format!(
            "<?xml version=\"1.0\"?>\r\n<WLANProfile><MSM><security><authEncryption>\r\n\
         <authentication>WPA2PSK</authentication>\r\n<encryption>{cipher}</encryption>\r\n\
         <useOneX>false</useOneX></authEncryption></security></MSM></WLANProfile>"
        )
    };
    let text = profile("AES");
    let bytes: Vec<_> = std::iter::once(0xfeff)
        .chain(text.encode_utf16())
        .flat_map(u16::to_le_bytes)
        .collect();
    let answer = walk::bytes(
        &bytes,
        "net.xml",
        &mut [&mut Cryptography::new([])],
        Limits::default(),
    );
    assert_eq!(names(&answer), ["AES-CCM-128"], "{answer}");
    assert_eq!(places(&answer, "AES-CCM-128"), [("encryption".into(), 4)]);
    let multiline = scan("net.xml", &profile("\r\n  AES\r\n"));
    assert_eq!(
        places(&multiline, "AES-CCM-128"),
        [("encryption".into(), 5)]
    );
    for field in [
        "AES<!-- -->PRIVATE_MARKER",
        "AES<part>PRIVATE_MARKER</part>",
        "",
    ] {
        let split = profile(field);
        let answer = scan("net.xml", &split);
        assert!(names(&answer).is_empty(), "{answer}");
        assert!(unread(&answer).contains("encryption"), "{answer}");
        assert!(!written("net.xml", &split).contains("PRIVATE_MARKER"));
    }
    let bad = profile("PRIVATE_MARKER");
    let answer = scan("net.xml", &bad);
    assert!(unread(&answer).contains("encryption"), "{answer}");
    assert!(!written("net.xml", &bad).contains("PRIVATE_MARKER"));
}

#[test]
fn system_crypto_policy_names_alone_do_not_imply_algorithms() {
    assert!(!written(
        "etc/crypto-policies/back-ends/openssh.config",
        "HIDDENTOKEN"
    )
    .contains("HIDDENTOKEN"));
    for policy in ["DEFAULT", "LEGACY", "FUTURE", "FIPS", "DEFAULT:SHA1"] {
        let answer = scan("etc/crypto-policies/config", policy);
        assert!(names(&answer).is_empty(), "{answer}");
        assert!(
            unread(&answer).contains(&format!("system crypto policy {policy}")),
            "{answer}"
        );
    }
    assert!(!written("etc/crypto-policies/config", "DEFAULT:HIDDENTOKEN").contains("HIDDENTOKEN"));
}

#[test]
fn system_crypto_policy_nss_allow_lists_retain_scope_and_minima() {
    let file = "etc/crypto-policies/back-ends/nss.config";
    let answer = scan(
        file,
        r#"config="disallow=ALL allow=MD5/pkcs12:aes192-cbc/pkcs12,smime:SHA1/ssl-key-exchange,pkcs12:tls-version-min=tls1.2:dtls-version-min=dtls1.2""#,
    );
    for (name, scope) in [
        ("MD5", "pkcs12"),
        ("AES-CBC-192", "pkcs12,smime"),
        ("SHA-1", "ssl-key-exchange,pkcs12"),
    ] {
        assert_eq!(
            places(&answer, name),
            [(format!("NSS allow ({scope})"), 1)],
            "{answer}"
        );
    }
    assert_eq!(places(&answer, "TLS").len(), 2, "{answer}");
    let tls = answer["findings"]["cryptography"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["name"] == "TLS")
        .unwrap();
    assert_eq!(
        tls["versions"],
        serde_json::json!(["1.2", "DTLS 1.2"]),
        "{answer}"
    );
    // UBI 10 FUTURE sets TLS 1.3 independently of the DTLS setting.
    let future = scan(
        file,
        r#"config="disallow=ALL allow=tls-version-min=tls1.3:dtls-version-min=0""#,
    );
    assert_eq!(
        future["findings"]["cryptography"][0]["versions"],
        serde_json::json!(["1.3"])
    );
    assert_eq!(state(&future), "partial", "{future}");
}

#[test]
fn system_crypto_policy_does_not_use_disabled_algorithms() {
    for (backend, text, expected) in [
        ("java", "jdk.tls.disabledAlgorithms=MD5, RC4", "MD5"),
        ("bind", "disable-algorithms \".\" {\nRSAMD5;\n};", "RSAMD5"),
    ] {
        let answer = scan(
            &format!("etc/crypto-policies/back-ends/{backend}.config"),
            text,
        );
        assert!(names(&answer).is_empty(), "{answer}");
        assert!(answer.to_string().contains(expected), "{answer}");
    }
}

#[test]
fn vpn_late_peer_in_plain_profile() {
    let many = format!("[Interface]\n{}[Peer]\n", "# comment\n".repeat(1100));
    let answer = scan("wg0.conf", &many);
    for name in ["X25519", "ChaCha20-Poly1305", "BLAKE2s"] {
        assert_eq!(
            places(&answer, name),
            [("[Peer]".to_owned(), 1102)],
            "{answer}"
        );
    }
    let unrelated = scan("app.conf", "[Interface]\nMode=local\n");
    assert!(places(&unrelated, "X25519").is_empty());
}

#[test]
fn vpn_tabbed_kerberos_includes_stay_unread() {
    for key in ["include", "includedir"] {
        let text =
            format!("{key}\tPRIVATE_MARKER\n[libdefaults]\npermitted_enctypes = aes128-cts\n");
        let answer = scan("krb5.conf", &text);
        assert_eq!(state(&answer), "partial", "{answer}");
        assert!(unread(&answer).contains("refers to other Kerberos settings"));
        assert!(!places(&answer, "AES-128").is_empty());
        assert!(!written("krb5.conf", &text).contains("PRIVATE_MARKER"));
    }
}
