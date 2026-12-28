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
