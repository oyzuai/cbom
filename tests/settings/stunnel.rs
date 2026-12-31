use super::{names, scan, state, unread, written};

fn off_lines(text: &str) -> Vec<u64> {
    let answer = scan("stunnel.conf", text);
    answer["findings"]["cryptography"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|finding| finding["certificate_check"] == "off")
        .flat_map(|finding| finding["occurrences"].as_array().unwrap())
        .map(|place| place["line"].as_u64().unwrap())
        .collect()
}

#[test]
fn stunnel_client_certificate_settings() {
    assert_eq!(off_lines("client = yes\nconnect = example.test:443\n"), [1]);
    assert_eq!(
        off_lines("client = yes\nverifyChain = yes\n[a]\nverifyChain = no\n[b]\n[c]\nverify = 0\n"),
        [3, 6]
    );
    for verified in [
        "verifyChain = yes",
        "verifyPeer = yes",
        "verify = 1",
        "verify = 2",
        "verify = 3",
        "verify = 4",
    ] {
        let text = format!("[service]\nclient = yes\n{verified}\n");
        assert!(off_lines(&text).is_empty(), "{text}");
    }
    assert!(off_lines("[server]\nverifyChain = no\n").is_empty());
    assert!(off_lines("[psk]\nclient = yes\nPSKsecrets = keys.txt\n").is_empty());
    let text = "client = yes\ninclude = conf.d\n[service]\n";
    assert!(off_lines(text).is_empty());
    assert!(unread(&scan("stunnel.conf", text)).contains("include"));
}

#[test]
fn stunnel_key_purposes_and_provider_choices() {
    let report = written(
        "stunnel.conf",
        "fips = yes\nprovider = legacy\n[service]\nsecurityLevel = 0\n\
         PSKsecrets = do-not-print-the-path.psk\n\
         ticketKeySecret = 0123456789abcdef0123456789abcdef\n\
         ticketMacSecret = fedcba9876543210fedcba9876543210\n",
    );
    for setting in [
        "fips",
        "legacy",
        "securityLevel",
        "pre-shared",
        "ticket encryption",
        "ticket authentication",
    ] {
        assert!(report.contains(setting), "{setting}");
    }
    for value in ["do-not-print-the-path", "01234567", "fedcba98"] {
        assert!(!report.contains(value), "a configured value was repeated");
    }
    let answer = scan("stunnel.conf", "curves =\n");
    assert!(names(&answer).is_empty(), "{answer}");
    assert_ne!(state(&answer), "covered", "{answer}");
}
