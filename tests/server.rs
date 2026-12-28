use std::process::{Command, Output};

fn server(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_oyzu-cbom"))
        .arg("server")
        .args(args)
        .output()
        .unwrap()
}

fn invalid(args: &[&str], reason: &str) {
    let result = server(args);
    assert_eq!(result.status.code(), Some(2), "{args:?}");
    assert!(result.stdout.is_empty(), "{args:?}");
    let error = String::from_utf8(result.stderr).unwrap();
    assert!(error.contains(reason), "{args:?}: {error}");
    assert!(error.contains("no check ran"), "{args:?}: {error}");
    assert!(
        error
            .chars()
            .all(|c| !c.is_control() || c == '\n' || c == '\r'),
        "{error:?}"
    );
}

#[test]
fn always_refused_even_with_permission_for_private_addresses() {
    for address in [
        "0.0.0.0",
        "0.255.255.255",
        "169.254.0.0",
        "169.254.169.254",
        "169.254.169.123",
        "224.0.0.1",
        "239.255.255.255",
        "240.0.0.1",
        "255.255.255.255",
        "168.63.129.16",
        "100.100.100.200",
        "::",
        "::c000:201",
        "fe80::1",
        "febf::1",
        "ff02::1",
        "64:ff9b::c000:201",
        "64:ff9b:1::1",
        "2002::1",
        "2001::1",
        "fd00:ec2::254",
        "fd00:ec2::253",
        "fd00:ec2::123",
        "fd00:ec2:0:ffff::1",
        "fd20:ce::254",
        "fd00:c1::a9fe:a9fe",
        "4000::1",
        "fec0::1",
        "::ffff:169.254.169.254",
        "::ffff:a9fe:a9fe",
    ] {
        for flags in [&[][..], &["--allow-private"][..]] {
            let mut args = flags.to_vec();
            args.push(address);
            invalid(&args, "forbidden address");
            assert!(!String::from_utf8(server(&args).stderr)
                .unwrap()
                .contains(address));
        }
    }
}

#[test]
fn invalid_targets_and_ssh_stop_before_lookup() {
    for target in [
        "127.00.0.1",
        "2130706433",
        "0x7f000001",
        "1.2.3",
        "example.0x12",
        "http://example.test",
        "@hosts.txt",
        "2001:db8::192.0.2.1",
        "[::1%lo]:443",
        "name.example:0",
        "name.example:65536",
        "a..b",
        "-a.example",
        "name\u{1b}[31m.example",
    ] {
        invalid(&["--", target], "invalid target");
    }
    invalid(
        &["--protocol", "ssh", "does-not-exist.invalid"],
        "not in this version",
    );
    invalid(&["ssh://does-not-exist.invalid"], "not in this version");
    invalid(&["name.invalid"; 21], "at most 20");
}

#[test]
fn private_addresses_need_explicit_permission() {
    for target in [
        "127.0.0.1",
        "::1",
        "10.0.0.1",
        "172.16.0.1",
        "192.168.0.1",
        "100.64.0.1",
        "192.0.0.8",
        "198.18.0.1",
        "fc00::1",
        "fd00::1",
        "[::ffff:127.0.0.1]:443",
        "::ffff:7f00:1",
    ] {
        invalid(&[target], "allow-private");
    }
}

#[test]
fn limits_are_positive_and_cannot_exceed_the_ceiling() {
    for (flag, high) in [
        ("--max-targets", "21"),
        ("--lookup-ms", "5001"),
        ("--max-answers", "33"),
        ("--max-resolver-workers", "5"),
        ("--attempt-ms", "5001"),
        ("--attempt-bytes", "250001"),
        ("--max-offers", "8"),
        ("--ip-attempts", "13"),
        ("--ip-ms", "45001"),
        ("--ip-bytes", "1300001"),
        ("--ip-timeouts", "3"),
        ("--run-ms", "900001"),
        ("--run-bytes", "26000001"),
    ] {
        for value in ["0", high, "+1"] {
            invalid(&[flag, value, "unused.invalid"], flag);
        }
    }
}

fn peer() -> std::net::TcpListener {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap()
}

#[test]
fn a_run_byte_limit_names_a_target_it_left_out() {
    use std::io::Read;
    let listener = peer();
    let first = listener.local_addr().unwrap().to_string();
    let second = peer();
    let second_address = second.local_addr().unwrap().to_string();
    let output = server(&[
        "--allow-private",
        "--format",
        "text",
        "--run-bytes",
        "32",
        &first,
        &second_address,
    ]);
    assert_eq!(output.status.code(), Some(5));
    let report = String::from_utf8(output.stdout).unwrap();
    assert!(
        report.contains(&format!(
            "{second_address} — not reached (run byte limit reached)"
        )),
        "{report}"
    );
    assert!(
        report.contains("2 of 2 targets stopped at a limit"),
        "{report}"
    );
    listener.set_nonblocking(true).unwrap();
    let (mut accepted, _) = listener.accept().unwrap();
    accepted.set_nonblocking(false).unwrap();
    accepted
        .set_read_timeout(Some(std::time::Duration::from_secs(1)))
        .unwrap();
    let mut bytes = Vec::new();
    accepted.read_to_end(&mut bytes).unwrap();
    assert_eq!(bytes.len(), 32);
    second.set_nonblocking(true).unwrap();
    assert!(second.accept().is_err());
}

#[test]
fn two_absolute_timeouts_stop_the_remaining_offers() {
    use std::{
        io::Write,
        thread,
        time::{Duration, Instant},
    };
    let listener = peer();
    let endpoint = listener.local_addr().unwrap().to_string();
    listener.set_nonblocking(true).unwrap();
    let peer = thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut arrivals = Vec::new();
        let mut sockets = Vec::new();
        let mut closing = None;
        while Instant::now() < deadline {
            match listener.accept() {
                Ok((mut socket, _)) => {
                    arrivals.push(Instant::now());
                    socket.set_nonblocking(true).unwrap();
                    sockets.push((socket, 0usize));
                }
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {}
                Err(error) => panic!("{error}"),
            }
            sockets.retain_mut(|(socket, sent)| {
                let byte = [22, 3, 3, 64, 0, 2, 0, 64, 0]
                    .get(*sent)
                    .copied()
                    .unwrap_or(0);
                match socket.write(&[byte]) {
                    Ok(count) => {
                        *sent += count;
                        true
                    }
                    Err(error) => error.kind() == std::io::ErrorKind::WouldBlock,
                }
            });
            if arrivals.len() >= 2 && sockets.is_empty() {
                let since = closing.get_or_insert_with(Instant::now);
                if since.elapsed() >= Duration::from_millis(400) {
                    break;
                }
            } else {
                closing = None;
            }
            thread::sleep(Duration::from_millis(25));
        }
        arrivals
    });
    let output = server(&[
        "--allow-private",
        "--format",
        "text",
        "--attempt-ms",
        "150",
        &endpoint,
    ]);
    let arrivals = peer.join().unwrap();
    let text = String::from_utf8(output.stdout).unwrap();
    assert!(output.status.success(), "{text}");
    assert_eq!(arrivals.len(), 2, "{text}");
    assert!(arrivals[1] - arrivals[0] >= Duration::from_millis(360));
    assert!(text.contains("2 consecutive timeouts"), "{text}");
}

#[test]
fn server_report_keeps_refusal_separate_from_unknown_and_escapes_output() {
    use std::{
        io::{Read, Write},
        time::Duration,
    };
    let listener = peer();
    let endpoint = listener.local_addr().unwrap().to_string();
    listener.set_nonblocking(true).unwrap();
    let peer = std::thread::spawn(move || {
        for reply in [
            [21, 3, 3, 0, 2, 2, 70],
            [21, 3, 3, 0, 2, 2, 40],
            [21, 3, 3, 0, 2, 27, 7],
            [21, 3, 3, 0, 2, 2, 112],
        ] {
            let until = std::time::Instant::now() + Duration::from_secs(4);
            let mut client = loop {
                match listener.accept() {
                    Ok((client, _)) => break client,
                    Err(error)
                        if error.kind() == std::io::ErrorKind::WouldBlock
                            && std::time::Instant::now() < until =>
                    {
                        std::thread::sleep(Duration::from_millis(10))
                    }
                    Err(error) => panic!("no TLS connection: {error}"),
                }
            };
            client
                .set_read_timeout(Some(Duration::from_secs(1)))
                .unwrap();
            let mut header = [0; 5];
            client.read_exact(&mut header).unwrap();
            assert_eq!(&header[..3], &[22, 3, 1]);
            let size = u16::from_be_bytes([header[3], header[4]]);
            let mut hello = vec![0; usize::from(size)];
            client.read_exact(&mut hello).unwrap();
            assert_eq!(hello[0], 1);
            client.write_all(&reply).unwrap();
            // A reply, including a control character or a partial record, cannot trigger
            // a second handshake, any application data, or evidence copied verbatim.
            let mut extra = [0];
            assert!(matches!(client.read(&mut extra), Ok(0)));
        }
    });
    let result = server(&["--allow-private", "--no-legacy", &endpoint]);
    assert!(result.status.success(), "{:?}", result.stderr);
    peer.join().unwrap();
    for output in [&result.stdout, &result.stderr] {
        let text = std::str::from_utf8(output).unwrap();
        assert!(text.chars().all(|c| !c.is_control() || c == '\n'));
        assert!(!text.contains("\\u001b"));
    }
    let doc: serde_json::Value = serde_json::from_slice(&result.stdout).unwrap();
    assert_eq!(doc["specVersion"], "1.7");
    assert_eq!(
        doc["services"][0]["endpoints"][0],
        format!("tls://{endpoint}")
    );
    let properties = &doc["services"][0]["properties"];
    for (property, phrase) in [
        ("offers-sent", "1, 2, 3, 4"),
        ("offer-1", "refused"),
        ("offer-2", "couldn't tell"),
        ("offer-3", "couldn't tell"),
        ("offer-4", "server name not accepted"),
        ("coverage", "unknown"),
    ] {
        assert!(
            properties.as_array().unwrap().iter().any(|entry| {
                entry["name"] == format!("oyzu-cbom:{property}")
                    && entry["value"]
                        .as_str()
                        .is_some_and(|value| value.contains(phrase))
            }),
            "{properties}"
        );
    }
    assert!(!result
        .stdout
        .windows(b"oyzu-cbom:location".len())
        .any(|w| w == b"oyzu-cbom:location"));
}

#[test]
fn a_failed_report_write_has_its_own_exit_status() {
    let listener = peer();
    let endpoint = listener.local_addr().unwrap().to_string();
    let result = server(&[
        "--allow-private",
        "--max-offers",
        "1",
        "--attempt-ms",
        "75",
        "--output",
        ".",
        &endpoint,
    ]);
    assert_eq!(result.status.code(), Some(1));
    assert!(result.stdout.is_empty());
}
