use super::{assembly, scan, Limits};
use std::io::Write;

fn word(n: usize) -> [u8; 4] {
    u32::try_from(n).unwrap().to_le_bytes()
}

#[test]
fn portable_pdb_locates_calls_in_three_compiler_outputs() {
    use super::{fs, made::zip, walk, Cryptography, Path};
    let file = |name: &str| fs::read(Path::new("tests/made/pdb").join(name)).unwrap();
    let locate = |bytes: &[u8]| {
        let answer = scan("calls.zip", bytes, Limits::default());
        let digest = answer["findings"]["cryptography"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["name"] == "SHA-256")
            .unwrap_or_else(|| panic!("{answer}"));
        digest["occurrences"][0]["source"].clone()
    };
    for (lang, ext) in [("CS", "cs"), ("VB", "vb"), ("FS", "fs")] {
        let program = file(&format!("{lang}.dll"));
        let symbols = file(&format!("{lang}.pdb"));
        let source = String::from_utf8(file(&format!("Hash.{ext}"))).unwrap();
        let line = source
            .lines()
            .position(|s| s.contains("SHA256.HashData"))
            .unwrap()
            + 1;
        let wanted = format!("Hash.{ext}:{line}");
        {
            let mut detector = Cryptography::of_source([]);
            let answer = walk::bytes(
                source.as_bytes(),
                &format!("Hash.{ext}"),
                &mut [&mut detector],
                Limits::default(),
            );
            assert_eq!(
                answer["findings"]["cryptography"][0]["name"], "SHA-256",
                "{answer}"
            );
            assert_eq!(
                answer["findings"]["cryptography"][0]["occurrences"][0]["line"], line,
                "{answer}"
            );
        }
        for archive in [
            zip(&[("x.dll", &program), ("x.pdb", &symbols)]),
            zip(&[
                ("A.snupkg", &zip(&[("lib/x.pdb", &symbols)])),
                ("Z.dll", &program),
            ]),
        ] {
            assert_eq!(locate(&archive), wanted);
        }
    }
    assert_eq!(
        locate(&zip(&[("embedded.dll", &file("embedded.dll"))])),
        "Hash.cs:4"
    );
}

#[test]
fn portable_pdb_cli_uses_only_supplied_symbols_in_either_order() {
    use std::{fs, process::Command};
    let dir = super::folder("portable-pdb-arguments");
    let (dll, pdb) = sidecar();
    fs::write(dir.join("app.dll"), dll).unwrap();
    fs::write(dir.join("secret.pdb"), &pdb).unwrap();
    fs::write(
        dir.join("package.snupkg"),
        super::made::zip(&[("lib/other.pdb", &pdb)]),
    )
    .unwrap();
    let scan = |args: &[&str]| {
        let run = Command::new(env!("CARGO_BIN_EXE_oyzu-cbom"))
            .current_dir(&dir)
            .args(["scan", "--format", "csv"])
            .args(args)
            .output()
            .unwrap();
        assert!(run.status.success(), "{run:?}");
        String::from_utf8(run.stdout).unwrap()
    };
    assert!(!scan(&["app.dll"]).contains("Here.cs"));
    for symbols in ["secret.pdb", "package.snupkg"] {
        for args in [["app.dll", symbols], [symbols, "app.dll"]] {
            let page = Command::new(env!("CARGO_BIN_EXE_oyzu-cbom"))
                .current_dir(&dir)
                .args(["scan", "--format", "json"])
                .args(args)
                .output()
                .unwrap();
            assert!(page.status.success() && page.stderr.is_empty(), "{page:?}");
            let json: serde_json::Value = serde_json::from_slice(&page.stdout).unwrap();
            assert_eq!(json["records"][0]["artifact"], args[0]);
            assert!(json["records"]
                .as_array()
                .unwrap()
                .iter()
                .any(|row| row["name"] == "SHA-256"));
            let csv = scan(&args);
            assert!(
                csv.find(args[0]).unwrap() < csv.find(args[1]).unwrap(),
                "{csv}"
            );
            for line in [42, 45] {
                assert!(
                    json["records"].as_array().unwrap().iter().any(|row| {
                        row["artifact"] == "app.dll"
                            && row["location"] == "app.dll"
                            && row["source_location"] == format!("Here.cs:{line}")
                    }),
                    "{json}"
                );
                assert!(
                    csv.contains(&format!(r#""app.dll (Here.cs:{line})","{line}""#)),
                    "{csv}"
                );
            }
        }
    }
    fs::remove_dir_all(dir).unwrap();
}

fn sample(name: &str, stamp: u8, size: Option<usize>) -> Vec<u8> {
    // First call line 45, second line 42 (signed -3).
    sample_points(name, stamp, size, &[0, 0, 0, 4, 45, 1, 6, 0, 4, 123, 0])
}

fn sample_points(name: &str, stamp: u8, size: Option<usize>, point_data: &[u8]) -> Vec<u8> {
    let code = [0x28, 1, 0, 0, 0x0a, 0x26, 0x28, 1, 0, 0, 0x0a, 0x26, 0x2a];
    let mut dll = assembly(&code, &[0, 0, 1], &[0, 0, 0x12, 5], [1; 2]);
    // Redirect the synthetic member to SHA256.Create().
    let strings = dll.windows(10).position(|w| w == b"HttpClient").unwrap() - 27;
    dll[strings + 27..strings + 34].copy_from_slice(b"SHA256\0");
    dll[strings + 38..strings + 45].copy_from_slice(b"Create\0");
    dll[strings + 80..strings + 109].copy_from_slice(b"System.Security.Cryptography\0");
    let ns = 0x400 + 72 + 72 + 40 + 6;
    dll[ns..ns + 4].copy_from_slice(&word(80));

    let mut blobs = vec![0, 6];
    blobs.extend(b"secret");
    blobs.push(name.len() as u8);
    blobs.extend(name.as_bytes());
    let doc = blobs.len() as u8;
    blobs.extend([3, b'/', 1, 8]);
    let points = blobs.len() as u8;
    blobs.push(point_data.len() as u8);
    blobs.extend(point_data);
    let mut tables = vec![0; 24];
    tables[14] = 3;
    tables.extend([
        1, 0, 0, 0, 1, 0, 0, 0, doc, 0, 0, 0, 0, 0, 0, 0, 1, 0, points, 0,
    ]);
    let mut id = vec![1; 16];
    id.extend([stamp; 4]);
    id.extend([0; 12]);
    let mut pdb = b"BSJB\x01\0\x01\0\0\0\0\0\x04\0\0\0v4\0\0\0\0\x03\0".to_vec();
    let mut at = 68;
    for (label, bytes) in [
        (b"#Pdb\0\0\0\0".as_slice(), &id),
        (b"#~\0\0", &tables),
        (b"#Blob\0\0\0", &blobs),
    ] {
        pdb.extend(word(at));
        pdb.extend(word(bytes.len()));
        pdb.extend(label);
        at += bytes.len();
    }
    pdb.extend(id);
    pdb.extend(tables);
    pdb.extend(blobs);
    let mut stream = flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::fast());
    stream.write_all(&pdb).unwrap();
    let mut data = b"MPDB".to_vec();
    data.extend(word(size.unwrap_or(pdb.len())));
    data.extend(stream.finish().unwrap());
    let directory = dll.len();
    dll[232..236].copy_from_slice(&word(directory + 0x1000 - 0x400));
    dll[236..240].copy_from_slice(&word(56));
    let mut cv = b"RSDS".to_vec();
    cv.extend([1; 16]);
    cv.extend(word(1));
    cv.extend(b"secret.pdb\0");
    let mut pointer = directory + 56;
    for (kind, bytes) in [(2, &cv), (17, &data)] {
        dll.extend([0, 0, 0, 0, 2, 2, 2, 2, 0, 1, 0x4d, 0x50]);
        dll.extend(word(kind));
        dll.extend(word(bytes.len()));
        dll.extend(word(pointer + 0xc00));
        dll.extend(word(pointer));
        pointer += bytes.len();
    }
    dll.extend(cv);
    dll.extend(data);
    dll[328..332].copy_from_slice(&word(pointer - 0x400));
    dll
}

#[test]
fn embedded_portable_pdb_lines_require_the_build_id() {
    for name in ["Here.cs", "Here.fs", "Here.vb"] {
        let answer = scan("a.dll", &sample(name, 2, None), Limits::default());
        let places = answer["findings"]["cryptography"][0]["occurrences"]
            .as_array()
            .unwrap();
        for line in [45, 42] {
            assert!(
                places
                    .iter()
                    .any(|p| p["source"] == format!("{name}:{line}")),
                "{answer}"
            );
        }
        assert!(!answer.to_string().contains("secret"));
    }
    for bytes in [
        sample("Here.cs", 3, None),
        sample("Here.cs", 2, Some(usize::from(u16::MAX) << 16)),
    ] {
        let answer = scan("a.dll", &bytes, Limits::default());
        assert_eq!(
            answer["findings"]["cryptography"][0]["occurrences"]
                .as_array()
                .unwrap()
                .len(),
            1,
            "{answer}"
        );
        assert!(!answer.to_string().contains("Here.cs"));
    }
}

#[test]
fn declared_broken_portable_pdb_is_reported_without_losing_calls() {
    let mut broken = sample("Here.cs", 2, None);
    let payload = broken.windows(4).rposition(|w| w == b"MPDB").unwrap();
    let mut invalid_stream = broken.clone();
    invalid_stream[payload + 8] = 0xff; // DEFLATE reserved block type
    broken[payload] = 0;
    let mut outside = sample("Here.cs", 2, None);
    let directory = u32::from_le_bytes(outside[232..236].try_into().unwrap()) as usize - 0xc00;
    outside[directory + 52..directory + 56].copy_from_slice(&u32::MAX.to_le_bytes());
    for data in [
        broken,
        invalid_stream,
        outside,
        sample("Here.cs", 2, Some((8 << 20) + 1)),
        sample_points("Here.cs", 2, None, &[0, 0, 0xff]),
    ] {
        let answer = scan("a.dll", &data, Limits::default());
        assert!(
            super::unread(&answer).contains("embedded Portable PDB"),
            "{answer}"
        );
        assert!(answer.to_string().contains("SHA-256"), "{answer}");
        assert!(!answer.to_string().contains("secret.pdb"), "{answer}");
    }
    for data in [
        sidecar().0,
        sample("Here.cs", 3, None),
        sample("Here.cs", 2, None),
    ] {
        let answer = scan("a.dll", &data, Limits::default());
        assert!(
            !super::unread(&answer).contains("embedded Portable PDB"),
            "{answer}"
        );
    }
}

#[test]
fn embedded_portable_pdb_windows_format_is_reported() {
    super::is_reported(
        "old.pdb",
        b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0",
        "Windows PDB",
    );
}

#[test]
fn embedded_portable_pdb_hidden_points_end_previous_line() {
    let dll = sample_points("Here.cs", 2, None, &[0, 0, 0, 4, 45, 1, 6, 0, 0]);
    let answer = scan("a.dll", &dll, Limits::default());
    let places = answer["findings"]["cryptography"][0]["occurrences"]
        .as_array()
        .unwrap();
    assert_eq!(places.len(), 2, "{answer}");
    assert!(
        places.iter().any(|p| p["source"] == "Here.cs:45"),
        "{answer}"
    );
    assert!(places.iter().any(|p| p["source"].is_null()), "{answer}");
}

#[test]
fn embedded_portable_pdb_reports_keep_file_and_assembly() {
    use oyzu_cbom::{cyclonedx::Artifact, html, table};
    let answer = scan("app.dll", &sample("Here.cs", 2, None), Limits::default());
    let artifacts = [Artifact {
        name: "app.dll",
        answer: &answer,
        is_source: false,
        sha256: None,
    }];
    let html = html::report(&artifacts).unwrap();
    let csv = table::report(&artifacts, false).unwrap();
    let markdown = table::report(&artifacts, true).unwrap();
    for line in [42, 45] {
        assert!(html.contains(&format!("<small>Here.cs:{line}</small>")));
        assert!(
            csv.contains(&format!(r#""app.dll (Here.cs:{line})","{line}""#)),
            "{csv}"
        );
        assert!(
            markdown.contains(&format!("Here.cs&#58;{line}")),
            "{markdown}"
        );
    }
    for report in [html, csv, markdown] {
        assert!(report.contains("app.dll") && !report.contains("secret"));
    }
}

fn sidecar() -> (Vec<u8>, Vec<u8>) {
    use std::io::Read;
    let mut dll = sample("Here.cs", 2, None);
    let start = dll.windows(4).rposition(|s| s == b"MPDB").unwrap();
    let mut pdb = Vec::new();
    flate2::read::DeflateDecoder::new(&dll[start + 8..])
        .read_to_end(&mut pdb)
        .unwrap();
    // Leave the CodeView record and drop the embedded metadata entry.
    dll[236..240].copy_from_slice(&word(28));
    dll.truncate(start);
    dll[328..332].copy_from_slice(&word(start - 0x400));
    (dll, pdb)
}

#[test]
fn portable_sidecar_requires_matching_build_in_either_order() {
    let (dll, pdb) = sidecar();
    let package = super::zip(&[("symbols/lib.pdb", &pdb)]);
    for (name, data) in [("other.pdb", &pdb), ("a.snupkg", &package)] {
        let mut members = [("a.dll", dll.as_slice()), (name, data.as_slice())];
        for _ in 0..2 {
            let answer = scan("files.zip", &super::zip(&members), Limits::default());
            let output = answer.to_string();
            for line in ["Here.cs:42", "Here.cs:45"] {
                assert!(output.contains(line), "{answer}");
            }
            assert!(!output.contains("secret"));
            members.reverse();
        }
    }
    let reference = scan("a.zip", &super::zip(&[("a.dll", &dll)]), Limits::default());
    assert!(reference.to_string().contains("SHA-256"));
    assert!(!reference.to_string().contains("Here.cs"));
    let duplicate = scan(
        "a.zip",
        &super::zip(&[("a.dll", &dll), ("one.pdb", &pdb), ("two.pdb", &pdb)]),
        Limits::default(),
    );
    assert_eq!(reference["findings"], duplicate["findings"]);
    for index in [68, 84] {
        let mut mismatch = pdb.clone();
        mismatch[index] ^= 1;
        let other = scan(
            "a.zip",
            &super::zip(&[("a.dll", &dll), ("secret.pdb", &mismatch)]),
            Limits::default(),
        );
        assert_eq!(reference["findings"], other["findings"]);
    }
}
