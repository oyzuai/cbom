//! The same scan answers for people at a terminal and for tools reading bytes.

use oyzu_cbom::{
    crypto::Cryptography,
    cyclonedx::{self, Artifact},
    walk::{self, Limits},
};
use sha2::{Digest, Sha256};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output, Stdio},
};

const DEMO: &str = "#!/bin/sh\nsha256sum input.txt\n";
const EXAMPLE: &str = "\
demo.sh: read completely
Hashes
  SHA-256 | used by its own code | 1 place
    First: demo.sh:2

For the full CycloneDX document, run the scan with --format cyclonedx.
";

struct Demo(PathBuf);

impl Demo {
    fn new(test: &str) -> Self {
        let folder = Path::new(env!("CARGO_TARGET_TMPDIR"))
            .join(format!("output-{}-{test}", std::process::id()));
        fs::create_dir_all(&folder).unwrap();
        fs::write(folder.join("demo.sh"), DEMO).unwrap();
        Self(folder)
    }

    fn scan(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_oyzu-cbom"));
        command.current_dir(&self.0).arg("scan").args(args);
        command
    }
}

impl Drop for Demo {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn stdout(output: Output) -> String {
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap()
}

#[test]
fn explicit_text_matches_the_documented_example() {
    let demo = Demo::new("text");
    let run = || {
        demo.scan(&["--format", "text", "demo.sh"])
            .output()
            .unwrap()
    };
    let output = run();
    assert!(
        output.stderr.is_empty(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(stdout(output), EXAMPLE);
    assert_eq!(stdout(run()), EXAMPLE);
    let saved = demo
        .scan(&["--format", "text", "-o", "answer.txt", "demo.sh"])
        .output()
        .unwrap();
    assert!(stdout(saved).is_empty());
    assert_eq!(
        fs::read_to_string(demo.0.join("answer.txt")).unwrap(),
        EXAMPLE
    );
}

#[test]
fn default_pipe_and_files_keep_the_cyclonedx_bytes() {
    let demo = Demo::new("json");
    let answer = walk::artifact(
        &demo.0.join("demo.sh"),
        "demo.sh",
        &mut [&mut Cryptography::new([])],
        Limits::default(),
    );
    let sha256: String = Sha256::digest(DEMO)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect();
    let expected = cyclonedx::bill(&[Artifact {
        name: "demo.sh",
        sha256: Some(&sha256),
        answer: &answer,
        is_source: false,
    }]);
    let expected = serde_json::to_string_pretty(&expected).unwrap() + "\n";
    let pipe = stdout(demo.scan(&["demo.sh"]).output().unwrap());
    assert_eq!(pipe, expected);
    let file = fs::File::create(demo.0.join("stdout.json")).unwrap();
    let redirect = demo
        .scan(&["demo.sh"])
        .stdout(Stdio::from(file))
        .status()
        .unwrap();
    assert!(redirect.success());
    assert_eq!(
        fs::read(demo.0.join("stdout.json")).unwrap(),
        expected.as_bytes()
    );
    let saved = demo
        .scan(&["--output", "answer.json", "demo.sh"])
        .output()
        .unwrap();
    assert!(stdout(saved).is_empty());
    assert_eq!(
        fs::read(demo.0.join("answer.json")).unwrap(),
        expected.as_bytes()
    );
}

#[cfg(target_os = "linux")]
#[test]
fn a_terminal_defaults_to_text_and_honors_explicit_formats() {
    let demo = Demo::new("terminal");
    let run = |command, no_color| {
        let mut script = Command::new("script");
        script
            .current_dir(&demo.0)
            .env("CBOM_TEST", env!("CARGO_BIN_EXE_oyzu-cbom"));
        script.env("TERM", "xterm").env_remove("NO_COLOR");
        if no_color {
            script.env("NO_COLOR", "1");
        }
        stdout(
            script
                .args(["-qec", command, "/dev/null"])
                .output()
                .unwrap(),
        )
        .replace("\r\n", "\n")
    };
    assert_eq!(run(r#"exec "$CBOM_TEST" scan demo.sh"#, true), EXAMPLE);
    assert!(run(r#"exec "$CBOM_TEST" scan --format text demo.sh"#, false).contains('\x1b'));
    for (command, format, member) in [
        (
            r#"exec "$CBOM_TEST" scan --format cyclonedx demo.sh 2>/dev/null"#,
            "cyclonedx",
            "bomFormat",
        ),
        (
            r#"exec "$CBOM_TEST" scan --format sarif demo.sh 2>/dev/null"#,
            "sarif",
            "runs",
        ),
    ] {
        let explicit = run(command, false);
        let pipe = stdout(
            demo.scan(&["--format", format, "demo.sh"])
                .output()
                .unwrap(),
        );
        assert_eq!(explicit, pipe);
        let json: serde_json::Value = serde_json::from_str(&explicit).unwrap();
        assert!(!json[member].is_null());
    }
    let saved = run(
        r#"exec "$CBOM_TEST" scan -o terminal.json demo.sh 2>/dev/null"#,
        false,
    );
    assert!(saved.is_empty());
    assert_eq!(
        fs::read(demo.0.join("terminal.json")).unwrap(),
        demo.scan(&["demo.sh"]).output().unwrap().stdout
    );
}

#[test]
fn certificates_end_on_a_day_and_private_keys_show_their_kind() {
    let demo = Demo::new("keys");
    let keys = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/built/keys.tar.gz");
    let ran = demo.scan(&["--format", "text"]).arg(keys).output().unwrap();
    assert!(ran.status.success());
    let text = String::from_utf8(ran.stdout).unwrap();
    let (before_keys, keys) = text.split_once("Keys\n").unwrap();
    assert!(before_keys
        .lines()
        .next()
        .unwrap()
        .ends_with("not read completely"));
    let (_, certificates) = before_keys.split_once("Certificates\n").unwrap();
    assert!(
        certificates.lines().any(|line| {
            let Some((_, date)) = line.split_once(" | ends ") else {
                return false;
            };
            date.len() == 10
                && date
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || byte == b'-')
        }),
        "the report must give a certificate end date as a day"
    );
    let entries = keys.lines().take_while(|line| !line.is_empty());
    let private: Vec<_> = entries
        .filter(|line| line.contains("private key"))
        .collect();
    assert!(
        private.contains(&"  Encrypted private key"),
        "the report must list the encrypted private key by kind"
    );
    assert!(
        private.iter().all(|line| line.ends_with(" private key")),
        "a private key entry must end with the kind"
    );
}

#[test]
fn text_distinguishes_dependency_calls_from_presence() {
    let demo = Demo::new("evidence");
    let corpus = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/built");
    let text = stdout(
        demo.scan(&["--format", "text"])
            .arg(corpus.join("node-shipped.tar.gz"))
            .arg(corpus.join("own.dll"))
            .output()
            .unwrap(),
    );
    let (node, assembly) = text.split_once("\nown.dll:").unwrap();
    assert!(node.contains("used by a dependency"), "{node}");
    assert!(assembly.contains("only there"), "{assembly}");
    assert!(assembly.find("Hashes\n").unwrap() < assembly.find("Ciphers\n").unwrap());
}
