use super::{names, scan, state, unread};

fn tls_lines(text: &str) -> Vec<u64> {
    let answer = scan("Caddyfile", text);
    answer["findings"]["cryptography"]
        .as_array()
        .into_iter()
        .flatten()
        .filter(|finding| finding["name"] == "TLS")
        .flat_map(|finding| finding["occurrences"].as_array().unwrap())
        .map(|place| place["line"].as_u64().unwrap())
        .collect()
}

#[test]
fn caddy_site_addresses() {
    assert_eq!(tls_lines("example.test {\n respond ok\n}\n"), [1]);
    assert_eq!(tls_lines("localhost\nrespond ok\n"), [1]);
    assert_eq!(
        tls_lines("http://a.test,\n [::1]:8443 {\n respond ok\n}\n"),
        [2]
    );
    assert_eq!(tls_lines("a.test {\n tls internal\n}\n"), [2]);
    assert_eq!(
        tls_lines("{\n auto_https disable_certs disable_redirects\n}\nexample.test\n"),
        [4]
    );
    assert_eq!(tls_lines("{\n auto_https off\n}\nlocalhost\n"), [4]);
    for text in [
        "http://example.test\n",
        "example.test:80\n",
        ":8080\n",
        "{\n http_port 8080\n}\nexample.test:8080\n",
        "{$SITE}\n",
    ] {
        assert!(tls_lines(text).is_empty(), "{text}");
    }
    assert!(unread(&scan("Caddyfile", "{$SITE}\n")).contains("variable"));
}

#[test]
fn caddy_upstream_addresses() {
    for directive in ["reverse_proxy", "forward_auth"] {
        let site = format!("http://local.test {{\n {directive} https://upstream.test\n}}\n");
        assert_eq!(tls_lines(&site), [2], "{site}");
    }
    assert_eq!(
        tls_lines(
            "http://local.test {\n php_fastcgi https://backend.test {\n  transport http\n }\n}\n"
        ),
        [2]
    );
    assert!(tls_lines("http://local.test {\n php_fastcgi backend:9000\n}\n").is_empty());
    assert_eq!(
        tls_lines("http://local.test {\n reverse_proxy {\n  to https://upstream.test\n }\n}\n"),
        [3]
    );
    assert_eq!(
        tls_lines("http://local.test {\n reverse_proxy backend {\n  transport http {\n   network_proxy url https://proxy.test\n  }\n }\n}\n"),
        [4]
    );
    assert!(tls_lines("http://local.test {\n respond https://example.test\n}\n").is_empty());
}

#[test]
fn caddy_ech_and_certificate_authority() {
    let answer = scan(
        "Caddyfile",
        "{\n ech cover.test\n pki {\n  ca local {\n   name Local\n  }\n }\n}\nhttp://a.test\n",
    );
    assert!(names(&answer).contains(&"HPKE"), "{answer}");
    assert!(
        answer.to_string().contains("certificate authority"),
        "{answer}"
    );
    assert_eq!(state(&answer), "covered", "{answer}");
}
