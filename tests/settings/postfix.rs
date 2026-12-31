use super::{names, scan, state, unread};
use serde_json::json;

#[test]
fn postfix_package_settings() {
    let answer = scan(
        "main.cf",
        "compatibility_level = 3.11\n\
         cyrus_sasl_config_path = /etc/postfix/sasl\n\
         smtpd_tls_key_file = /etc/ssl/private/ssl-cert-snakeoil.key\n\
         smtpd_tls_cert_file = /etc/ssl/certs/ssl-cert-snakeoil.pem\n\
         smtpd_tls_security_level = may\n\
         smtp_tls_CAfile = /etc/ssl/certs/ca-certificates.crt\n\
         smtp_tls_security_level = may\n\
         smtp_tls_session_cache_database = btree:${data_directory}/smtp_scache\n",
    );
    assert_eq!(names(&answer), ["TLS"], "{answer}");
    assert_eq!(state(&answer), "partial", "{answer}");
    assert!(
        unread(&answer).contains("names TLS material that was not read"),
        "{answer}"
    );
    assert!(answer["findings"]["cryptography"][0]["certificate_check"].is_null());
}

#[test]
fn postfix_levels_and_legacy_switches() {
    for (text, tls, reason) in [
        (
            "smtp_tls_security_level = none\nsmtp_use_tls = yes\n",
            false,
            "",
        ),
        ("smtp_tls_security_level =\nsmtp_use_tls = yes\n", true, ""),
        ("smtpd_enforce_tls = yes\n", true, ""),
        ("lmtp_tls_security_level = dane-only\n", true, ""),
        ("postscreen_tls_security_level = encrypt\n", true, ""),
        ("tlsproxy_tls_security_level = may\n", true, ""),
        ("tlsproxy_client_security_level = verify\n", true, ""),
        ("smtp_use_tls = no\nsmtp_enforce_tls = no\n", false, ""),
        ("smtp_tls_security_level = mystery\n", false, "not known"),
        ("smtp_tls_security_level = ${outside}\n", false, "variable"),
    ] {
        let answer = scan("main.cf", text);
        assert_eq!(names(&answer).contains(&"TLS"), tls, "{text}: {answer}");
        assert_eq!(state(&answer) == "covered", reason.is_empty(), "{answer}");
        assert!(unread(&answer).contains(reason), "{answer}");
    }
}

#[test]
fn postfix_protocol_lists_and_bounds() {
    for (value, versions, reason) in [
        (
            "TLSv1.1, TLSv1.2:TLSv1.3 !TLSv1.1",
            json!(["1.2", "1.3"]),
            "",
        ),
        (">=TLSv1.2 <=0x0304", json!(["1.2", "1.3"]), ""),
        (">=TLSv1.2", json!(["1.2", "1.3"]), "upper bound"),
        (">=0303:<=TLSv1.3:!TLSv1.2", json!(["1.3"]), ""),
        ("", json!(null), ""),
        ("!SSLv4", json!(null), "not known"),
    ] {
        let answer = scan("main.cf", &format!("smtp_tls_protocols = {value}"));
        assert_eq!(
            answer["findings"]["cryptography"][0]["versions"], versions,
            "{answer}"
        );
        assert_eq!(state(&answer) == "covered", reason.is_empty(), "{answer}");
        assert!(unread(&answer).contains(reason), "{answer}");
    }
}

#[test]
fn postfix_parameters_and_references() {
    let answer = scan(
        "main.cf.proto",
        "smtpd_tls_mandatory_protocols = TLSv1.1\n\
         smtpd_tls_mandatory_protocols = TLSv1.2,\n\
         # a comment between continued lines\n\
         \x20 TLSv1.3\n\
         smtp_tls_mandatory_protocols = ${smtpd_tls_mandatory_protocols}\n\
         smtp_tls_fingerprint_digest = $digest\n\
         digest = sha256\n\
         smtpd_tls_CApath = /etc/ssl/certs\n\
         smtpd_tls_chain_files = /etc/ssl/aes256.pem\n\
         smtpd_tls_loglevel = 1\n",
    );
    assert_eq!(state(&answer), "partial", "{answer}");
    assert!(
        unread(&answer).contains("names TLS material that was not read"),
        "{answer}"
    );
    assert_eq!(names(&answer), ["SHA-256", "TLS"], "{answer}");
    let tls = &answer["findings"]["cryptography"][1];
    assert_eq!(tls["versions"], json!(["1.2", "1.3"]), "{answer}");
    assert_eq!(tls["occurrences"].as_array().unwrap().len(), 2, "{answer}");

    let answer = scan(
        "main.cf.tls",
        "smtp_tls_ciphers = high\ntls_high_cipherlist = AES128-SHA\n",
    );
    assert!(unread(&answer).contains("only as a group"), "{answer}");
    assert!(names(&answer).contains(&"TLS"), "{answer}");

    let answer = scan("main.cf", "a = $b\nb = $a\nsmtp_tls_protocols = $a\n");
    assert!(unread(&answer).contains("variable"), "{answer}");
    assert!(names(&answer).is_empty(), "{answer}");
}

#[test]
fn postfix_service_overrides() {
    for name in ["master.cf", "master.cf.proto"] {
        let answer = scan(
            name,
            "smtp inet n - y - - smtpd\n\
             \x20-o smtpd_tls_security_level=none\n\
             smtps inet n - y - - smtpd -o smtpd_tls_wrappermode=yes\n\
             # service options continue across comments\n\
             \x20-o { smtpd_tls_mandatory_protocols = TLSv1.2,\n\
             \x20 TLSv1.3 }\n\
             tlsmgr unix - - n 1000? 1 tlsmgr\n",
        );
        assert_eq!(state(&answer), "covered", "{answer}");
        assert_eq!(names(&answer), ["TLS"], "{answer}");
        let tls = &answer["findings"]["cryptography"][0];
        assert_eq!(tls["versions"], json!(["1.2", "1.3"]), "{answer}");
        assert_eq!(tls["occurrences"].as_array().unwrap().len(), 2, "{answer}");
    }
    let answer = scan("master.cf", "tlsmgr unix - - n 1000? 1 tlsmgr\n");
    assert_eq!(state(&answer), "covered", "{answer}");
    assert!(names(&answer).is_empty(), "{answer}");
}

#[test]
fn postfix_list_and_line_limits() {
    let answer = scan(
        "main.cf",
        &format!("smtp_tls_protocols = {}", "TLSv1.2,".repeat(25000)),
    );
    assert_eq!(names(&answer), ["TLS"], "{answer}");
    let answer = scan(
        "master.cf",
        &"tlsmgr unix - - n 1000? 1 tlsmgr\n".repeat(100_000),
    );
    assert_ne!(state(&answer), "covered", "{answer}");
}
