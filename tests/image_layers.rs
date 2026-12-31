#![allow(dead_code)]
mod made;

use oyzu_cbom::{
    crypto::Cryptography,
    walk::{self, Limits},
};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::atomic::{AtomicUsize, Ordering},
};

#[test]
fn layer_answers_match_the_serial_walker() {
    let corpus = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/built");
    for name in ["image.tar.zst", "image-layers.tar.zst"] {
        let path = corpus.join(name);
        let limits = Limits::default();
        let mut serial = Cryptography::new([]).tracking_paths();
        let old = walk::artifact(&path, name, &mut [&mut serial], limits);
        assert!(old["images"]
            .as_array()
            .is_some_and(|images| !images.is_empty()));

        let mut layers = Cryptography::new([]).tracking_paths();
        let new = walk::artifact_layers(&path, name, &mut layers, limits);
        assert_eq!(
            serde_json::to_vec(&old).unwrap(),
            serde_json::to_vec(&new).unwrap(),
            "{name}"
        );
        let unread = serial.unread_paths();
        assert!(unread.is_array());
        assert_eq!(unread, layers.unread_paths(), "{name}");
    }
}

#[test]
fn unread_paths_survive_parallel_and_kept_layers() {
    let name = "docker-1.tar";
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/corpus/built/compare")
        .join(name);
    let limits = Limits::default();
    let mut serial = Cryptography::new([]).tracking_paths();
    walk::artifact(&path, name, &mut [&mut serial], limits);
    let mut layers = Cryptography::new([]).tracking_paths();
    walk::artifact_layers(&path, name, &mut layers, limits);
    let unread = serial.unread_paths();
    assert!(
        unread
            .as_array()
            .unwrap()
            .iter()
            .any(|path| path.as_str().unwrap().ends_with("/partial.sh")),
        "{unread}"
    );
    assert_eq!(unread, layers.unread_paths());

    let scratch = Scratch::new();
    let folder = scratch.0.join("compare");
    let cold = scan(&path, Some(&folder));
    let warm = scan(&path, Some(&folder));
    assert!(String::from_utf8_lossy(&warm.stderr).contains("layers from --kept"));
    assert_eq!(without_reuse(&cold.stdout), without_reuse(&warm.stdout));

    let bill: serde_json::Value = serde_json::from_slice(&warm.stdout).unwrap();
    let artifact = &bill["components"][0];
    assert!(artifact["properties"]
        .as_array()
        .unwrap()
        .iter()
        .any(|prop| {
            prop["name"] == "oyzu-cbom:unread-path"
                && prop["value"].as_str().unwrap().ends_with("/partial.sh")
        }));
    assert!(bill["properties"]
        .as_array()
        .unwrap()
        .iter()
        .any(|prop| { prop["name"] == "oyzu-cbom:kept-layers" && prop["value"] != "0" }));
    let saved = scratch.0.join("saved.cdx.json");
    fs::write(&saved, &warm.stdout).unwrap();
    let program = env!("CARGO_BIN_EXE_oyzu-cbom");
    let check = |format| {
        Command::new(program)
            .arg("check")
            .arg(&saved)
            .args(["--rules", "broken-today", "--strict", "--format", format])
            .output()
            .unwrap()
    };
    let verdict = check("json");
    assert!(matches!(verdict.status.code(), Some(3 | 4)), "{verdict:?}");
    let report: serde_json::Value = serde_json::from_slice(&verdict.stdout).unwrap();
    assert!(report["unread"].as_u64().unwrap() > 0, "{report}");
    let text = String::from_utf8(check("text").stdout).unwrap();
    let reports = scratch.0.join("reports");
    let mut sarif = Vec::new();
    for format in ["json", "text", "cyclonedx", "sarif", "reports"] {
        let mut command = Command::new(program);
        command
            .arg("scan")
            .arg(&path)
            .arg("--kept")
            .arg(&folder)
            .args(["--rules", "broken-today", "--strict", "--format", format]);
        if format == "reports" {
            command.arg("--output").arg(&reports);
        }
        let live = command.output().unwrap();
        assert_eq!(live.status, verdict.status, "{format}: {live:?}");
        let stderr = String::from_utf8(live.stderr).unwrap();
        assert!(stderr.contains("layers from --kept"), "{stderr}");
        if format != "json" {
            assert!(stderr.contains(&text), "{format}: {stderr}");
        }
        match format {
            "json" => assert_eq!(live.stdout, verdict.stdout),
            "cyclonedx" => assert_eq!(live.stdout, warm.stdout),
            "sarif" => sarif = live.stdout,
            "reports" => {
                assert_eq!(
                    fs::read(reports.join("cbom.cdx.json")).unwrap(),
                    warm.stdout
                );
                assert_eq!(fs::read(reports.join("cbom.sarif")).unwrap(), sarif);
            }
            _ => {}
        }
    }
}

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "cbom-kept-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        Self(path)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn scan(path: &Path, folder: Option<&Path>) -> Output {
    let mut command = Command::new(env!("CARGO_BIN_EXE_oyzu-cbom"));
    command.arg("scan").arg(path);
    if let Some(folder) = folder {
        command.arg("--kept").arg(folder);
    }
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn without_reuse(bytes: &[u8]) -> serde_json::Value {
    let mut report: serde_json::Value = serde_json::from_slice(bytes).unwrap();
    if let Some(properties) = report
        .get_mut("properties")
        .and_then(|one| one.as_array_mut())
    {
        properties.retain(|one| {
            !matches!(
                one["name"].as_str(),
                Some("oyzu-cbom:kept-layers" | "oyzu-cbom:kept-ownership")
            )
        });
        if properties.is_empty() {
            report.as_object_mut().unwrap().remove("properties");
        }
    }
    report
}

#[test]
fn kept_layers_preserve_the_report_when_entries_are_damaged_or_misplaced() {
    let scratch = Scratch::new();
    let corpus = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/built");
    for name in ["image.tar.zst", "image-layers.tar.zst"] {
        let path = corpus.join(name);
        let folder = scratch.0.join(name);
        let old = scan(&path, None).stdout;
        assert_eq!(scan(&path, Some(&folder)).stdout, old, "{name}");
        let warm = scan(&path, Some(&folder));
        let properties: serde_json::Value = serde_json::from_slice(&warm.stdout).unwrap();
        assert!(
            properties["properties"]
                .as_array()
                .unwrap()
                .iter()
                .any(|one| { one["name"] == "oyzu-cbom:kept-layers" && one["value"] != "0" }),
            "{name}"
        );
        assert!(String::from_utf8_lossy(&warm.stderr).contains("layers from --kept"));
        let expected = serde_json::to_vec(&without_reuse(&old)).unwrap();
        let compare = |out: Output| {
            assert_eq!(
                serde_json::to_vec(&without_reuse(&out.stdout)).unwrap(),
                expected,
                "{name}"
            );
        };
        compare(warm);

        let mut entries: Vec<_> = fs::read_dir(&folder)
            .unwrap()
            .map(|entry| entry.unwrap().path())
            .collect();
        entries.sort();
        assert!(entries.len() >= 2, "{name}");
        let first = fs::read(&entries[0]).unwrap();
        let second = fs::read(&entries[1]).unwrap();
        fs::write(&entries[0], &first[..first.len() / 2]).unwrap();
        compare(scan(&path, Some(&folder)));
        let mut flipped = first.clone();
        let last = flipped.last_mut().unwrap();
        *last ^= 1;
        fs::write(&entries[0], flipped).unwrap();
        compare(scan(&path, Some(&folder)));
        fs::write(&entries[0], &second).unwrap();
        fs::write(&entries[1], &first).unwrap();
        compare(scan(&path, Some(&folder)));
        fs::remove_file(&entries[1]).unwrap();
        fs::write(&entries[0], &second).unwrap();
        compare(scan(&path, Some(&folder)));
    }
}

#[test]
fn a_shared_layer_uses_the_current_images_locations() {
    let scratch = Scratch::new();
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/built/image.tar.zst");
    let first = scratch.0.join("image-a.tar.zst");
    let second = scratch.0.join("image-b.tar.zst");
    fs::copy(&fixture, &first).unwrap();
    fs::copy(&fixture, &second).unwrap();
    let folder = scratch.0.join("kept");
    scan(&first, Some(&folder));
    let kept = scan(&second, Some(&folder));
    assert!(String::from_utf8_lossy(&kept.stderr).contains("layers from --kept"));
    assert_eq!(
        serde_json::to_vec(&without_reuse(&kept.stdout)).unwrap(),
        serde_json::to_vec(&without_reuse(&scan(&second, None).stdout)).unwrap()
    );
}

/// Files in a tar archive, each whole and readable by all.
fn archive(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out = Vec::new();
    for (name, bytes) in files {
        let mut head = [0; 512];
        head[..name.len()].copy_from_slice(name.as_bytes());
        head[100..107].copy_from_slice(b"0000755");
        head[124..135].copy_from_slice(format!("{:011o}", bytes.len()).as_bytes());
        head[148..156].fill(b' ');
        head[156] = b'0';
        head[257..265].copy_from_slice(b"ustar\x0000");
        let sum: u32 = head.iter().map(|byte| u32::from(*byte)).sum();
        head[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
        out.extend(head);
        out.extend(*bytes);
        out.resize(out.len().next_multiple_of(512), 0);
    }
    out.resize(out.len() + 1024, 0);
    out
}

#[test]
fn what_libraries_offer_is_the_same_from_kept_layers() {
    let scratch = Scratch::new();
    let built = |name: &str| {
        let folder = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/built");
        fs::read(folder.join(name)).unwrap()
    };
    let class = include_bytes!("made/Client.class");
    let one = archive(&[
        ("app/go.zst", &built("go-tls.zst")),
        ("app/Client.class", class),
        ("app/jvm.options", b"-Djdk.tls.namedGroups=x25519\n"),
    ]);
    let two = archive(&[
        ("app/rust.zst", &built("rust-tls.zst")),
        ("app/c.zst", &built("c-linux-amd64.zst")),
        ("jdk-a/release", b"JAVA_VERSION=\"11.0.34\"\n"),
        ("jdk-b/release", b"JAVA_VERSION=\"25.0.5\"\n"),
    ]);
    let layers = ["a", "b"].map(|digit| format!("{}/layer.tar", digit.repeat(64)));
    let manifest = serde_json::json!([{"Config": "c.json", "RepoTags": null, "Layers": layers}]);
    let config =
        br#"{"architecture":"amd64","os":"linux","rootfs":{"type":"layers","diff_ids":[]}}"#;
    let image = archive(&[
        (&layers[0], &one),
        (&layers[1], &two),
        ("c.json", config),
        ("manifest.json", manifest.to_string().as_bytes()),
    ]);
    let path = scratch.0.join("image.tar");
    fs::write(&path, image).unwrap();

    let limits = Limits::default();
    let mut serial = Cryptography::new([]);
    let old = walk::artifact(&path, "image.tar", &mut [&mut serial], limits).to_string();
    for library in ["crypto/tls", "SunJSSE", "rustls", "OpenSSL"] {
        assert!(
            old.contains(&format!("\"library\":\"{library}\"")),
            "{library}"
        );
    }
    let mut apart = Cryptography::new([]);
    let new = walk::artifact_layers(&path, "image.tar", &mut apart, limits).to_string();
    assert_eq!(old, new);

    let folder = scratch.0.join("kept");
    let fresh = scan(&path, None);
    scan(&path, Some(&folder));
    // Another name, so that each place in the report has to be the new one.
    let moved = scratch.0.join("other.tar");
    fs::rename(&path, &moved).unwrap();
    let kept = scan(&moved, Some(&folder));
    assert!(String::from_utf8_lossy(&kept.stderr).contains("reused 2 image layers"));
    let fresh_there = scan(&moved, None);
    assert_ne!(fresh.stdout, fresh_there.stdout);
    assert_eq!(
        without_reuse(&kept.stdout),
        without_reuse(&fresh_there.stdout)
    );
}

#[cfg(unix)]
#[test]
fn a_folder_writable_by_other_users_is_ignored() {
    use std::os::unix::fs::PermissionsExt;

    let scratch = Scratch::new();
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/corpus/built/image.tar.zst");
    let folder = scratch.0.join("shared");
    fs::create_dir(&folder).unwrap();
    fs::set_permissions(&folder, fs::Permissions::from_mode(0o770)).unwrap();
    let old = scan(&path, None);
    let kept = scan(&path, Some(&folder));
    assert_eq!(old.stdout, kept.stdout);
    assert_eq!(
        String::from_utf8_lossy(&kept.stderr)
            .matches("ignoring --kept")
            .count(),
        1
    );
    assert_eq!(fs::read_dir(folder).unwrap().count(), 0);
}

#[test]
fn libraries_are_the_same_from_layers_and_from_kept_ones() {
    let npm = |folder: &str, name: &str, version: &str, digest: &str| {
        let about = format!(r#"{{"name":"{name}","version":"{version}"}}"#);
        let code = format!("require('node:crypto').createHash('{digest}')");
        [
            made::entry(&format!("{folder}package.json"), b'0', about.as_bytes()),
            made::entry(&format!("{folder}index.js"), b'0', code.as_bytes()),
        ]
        .concat()
    };
    let end = vec![0; 1024];
    let layers = [
        // At the top of the layer, where the scope is the layer itself.
        [
            made::entry(
                "PyJWT-2.9.0.dist-info/METADATA",
                b'0',
                b"Name: PyJWT\nVersion: 2.9.0\n",
            ),
            made::entry(
                "jwt/algorithms.py",
                b'0',
                b"import hashlib\nhashlib.sha256()\n",
            ),
            end.clone(),
        ]
        .concat(),
        [
            npm("app/node_modules/crypto-js/", "crypto-js", "3.3.0", "md5"),
            made::entry(
                "app/main.js",
                b'0',
                b"require('crypto-js').SHA512('message')",
            ),
            made::entry(
                "usr/lib/libcrypto.so.3",
                b'0',
                b"OpenSSL 3.0.13 30 Jan 2024\0",
            ),
            end.clone(),
        ]
        .concat(),
    ];
    let scratch = Scratch::new();
    let path = scratch.0.join("image.tar");
    let mut image = Vec::new();
    for (at, layer) in layers.iter().enumerate() {
        image.extend(made::entry(&format!("blobs/sha256/{at:064x}"), b'0', layer));
    }
    image.extend(end);
    fs::write(&path, image).unwrap();

    let mut serial = Cryptography::new([]);
    let old = walk::artifact(&path, "image.tar", &mut [&mut serial], Limits::default());
    let found = old["detectors"][0]["details"]["libraries"].to_string();
    for library in ["pkg:pypi/pyjwt@2.9.0", "pkg:npm/crypto-js@3.3.0"] {
        assert!(found.contains(library), "{old}");
    }
    let mut layered = Cryptography::new([]);
    let new = walk::artifact_layers(&path, "image.tar", &mut layered, Limits::default());
    assert_eq!(old, new);

    let folder = scratch.0.join("kept");
    let first = scan(&path, Some(&folder));
    assert_eq!(fs::read_dir(&folder).unwrap().count(), 2, "both are kept");
    let second = scan(&path, Some(&folder));
    assert!(String::from_utf8_lossy(&second.stderr).contains("reused 2 image layers"));
    assert_eq!(without_reuse(&first.stdout), without_reuse(&second.stdout));
}

#[test]
fn password_presets_survive_layer_absorption_and_replay() {
    let sample = include_bytes!("corpus/built/framework-password-spring-class.zip");
    let end = vec![0; 1024];
    let mut image = Vec::new();
    for at in 0..2 {
        let layer = [
            made::entry("app/encoders.zip", b'0', sample),
            made::entry(&format!("app/layer-{at}.txt"), b'0', b""),
            end.clone(),
        ]
        .concat();
        image.extend(made::entry(
            &format!("blobs/sha256/{at:064x}"),
            b'0',
            &layer,
        ));
    }
    image.extend(end);
    let scratch = Scratch::new();
    let path = scratch.0.join("image.tar");
    fs::write(&path, image).unwrap();
    let mut serial = Cryptography::new([]);
    let expected = walk::artifact(&path, "image.tar", &mut [&mut serial], Limits::default());
    assert!(expected["findings"]["cryptography"]
        .to_string()
        .contains("310000"));
    assert_eq!(
        expected,
        walk::artifact_layers(
            &path,
            "image.tar",
            &mut Cryptography::new([]),
            Limits::default()
        )
    );

    let folder = scratch.0.join("kept");
    let first = scan(&path, Some(&folder));
    let second = scan(&path, Some(&folder));
    assert!(String::from_utf8_lossy(&second.stderr).contains("reused 2 image layers"));
    assert_eq!(without_reuse(&first.stdout), without_reuse(&second.stdout));
}

fn write_rules_image(path: &Path, files: &[(&str, &[u8])]) {
    use sha2::{Digest, Sha256};

    let end = vec![0; 1024];
    let mut image = Vec::new();
    let mut layers = Vec::new();
    for &(name, bytes) in files {
        let layer = [made::entry(name, b'0', bytes), end.clone()].concat();
        let digest = Sha256::digest(&layer);
        let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
        let blob = format!("blobs/sha256/{hex}");
        image.extend(made::entry(&blob, b'0', &layer));
        layers.push(blob);
    }
    let manifest = serde_json::json!([{"Config":"none.json","Layers":layers}]);
    image.extend(made::entry(
        "manifest.json",
        b'0',
        manifest.to_string().as_bytes(),
    ));
    image.extend(end);
    fs::write(path, image).unwrap();
}

#[test]
fn rules_keep_tls_configuration_with_its_cached_layer() {
    use serde_json::Value;

    let scratch = Scratch::new();
    let path = scratch.0.join("tls.tar");
    write_rules_image(
        &path,
        &[
            (
                "nginx.conf",
                b"server {\n ssl_protocols TLSv1.2 TLSv1.3;\n}\n",
            ),
            (
                "request.py",
                b"import requests\nrequests.get('https://example.com')\n",
            ),
        ("httpd.conf", &b"SSLProtocol all +TLSv1\n"[..]),
        (
            "contexts.py",
            &b"import ssl\ndef configure(p, b):\n    return ssl.SSLContext(ssl.PROTOCOL_TLSv1_2) if b else ssl.SSLContext(p)\n"[..],
        ),
        (
            "contexts.py",
            &b"import ssl\nssl.SSLContext(ssl.PROTOCOL_TLSv1_2)\n"[..],
        ),
        ],
    );

    let folder = scratch.0.join("kept");
    scan(&path, Some(&folder));
    let warm = scan(&path, Some(&folder));
    assert!(String::from_utf8_lossy(&warm.stderr).contains("reused 5 image layers"));
    let cold = scan(&path, None);
    assert_eq!(without_reuse(&warm.stdout), without_reuse(&cold.stdout));
    let rules = oyzu_cbom::rules::Rules::load(Path::new("broken-today")).unwrap();
    let report = serde_json::to_value(rules.check_bytes(&warm.stdout, false).unwrap()).unwrap();
    let row: &Value = report["rules"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["id"] == "tls10")
        .unwrap();
    assert_eq!(row["kept"], 2, "{row}");
    assert_eq!(row["broken"], 1, "{row}");
    assert!(row["broken_at"].to_string().contains("httpd.conf"), "{row}");
    assert!(
        row["unknown_at"].to_string().contains("request.py"),
        "{row}"
    );
    assert!(
        row["unknown_at"].to_string().contains("contexts.py:3"),
        "{row}"
    );
}

#[test]
fn ssh_hybrid_facts_survive_kept_layers() {
    let scratch = Scratch::new();
    let path = scratch.0.join("ssh.tar");
    write_rules_image(
        &path,
        &[
            (
                "etc/ssh/sshd_config",
                b"KexAlgorithms mlkem768x25519-sha256\n",
            ),
            ("notice.txt", b"Image fixture.\n"),
        ],
    );
    let folder = scratch.0.join("kept");
    scan(&path, Some(&folder));
    let warm = scan(&path, Some(&folder));
    assert!(String::from_utf8_lossy(&warm.stderr).contains("reused 2 image layers"));
    let cold = scan(&path, None);
    assert_eq!(without_reuse(&warm.stdout), without_reuse(&cold.stdout));
    let nist = oyzu_cbom::rules::Rules::load(Path::new("nist-ir-8547"))
        .unwrap()
        .as_of(Some("2036-01-01".parse().unwrap()));
    for bytes in [&warm.stdout, &cold.stdout] {
        assert!(String::from_utf8_lossy(bytes).contains("hybrid-component"));
        let report = serde_json::to_value(nist.check_bytes(bytes, false).unwrap()).unwrap();
        assert_eq!(report["status"], 0, "{report}");
        let row = report["rules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == "ecdh-transition")
            .unwrap();
        assert_eq!(row["broken"], 0, "{row}");
    }
}

#[test]
fn complete_tls_groups_survive_notes_from_other_image_files() {
    let scratch = Scratch::new();
    let image = scratch.0.join("groups.tar");
    let kept = scratch.0.join("kept");
    let nist = oyzu_cbom::rules::Rules::load(Path::new("nist-ir-8547"))
        .unwrap()
        .as_of(Some("2036-01-01".parse().unwrap()));
    for (groups, breaks) in [("X25519MLKEM768", 0), ("X25519:prime256v1", 1)] {
        let nginx = format!("ssl_ecdh_curve {groups};\n");
        write_rules_image(
            &image,
            &[
                ("etc/nginx/nginx.conf", nginx.as_bytes()),
                (
                    "app/runtime_digest.py",
                    b"import hashlib\ndef digest(name, data):\n    return hashlib.new(name, data).digest()\n",
                ),
            ],
        );

        let cold = scan(&image, None);
        scan(&image, Some(&kept));
        let warm = scan(&image, Some(&kept));
        assert!(String::from_utf8_lossy(&warm.stderr).contains("reused 2 image layers"));
        assert_eq!(without_reuse(&warm.stdout), without_reuse(&cold.stdout));
        for bytes in [&warm.stdout, &cold.stdout] {
            assert!(String::from_utf8_lossy(bytes).contains("tls-groups-complete"));
            let report = serde_json::to_value(nist.check_bytes(bytes, false).unwrap()).unwrap();
            assert!(
                report["unread_at"]
                    .to_string()
                    .contains("runtime_digest.py"),
                "{report}"
            );
            let row = report["rules"]
                .as_array()
                .unwrap()
                .iter()
                .find(|row| row["id"] == "tls-key-exchange-transition")
                .unwrap();
            assert_eq!(row["broken"], breaks, "{row}");
            assert!(
                !row["unknown_at"].to_string().contains("nginx.conf"),
                "{row}"
            );
            assert_eq!(
                report["status"],
                if breaks == 0 { 0 } else { 3 },
                "{report}"
            );
        }
    }
}
