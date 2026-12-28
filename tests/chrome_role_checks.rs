use oyzu_cbom::{
    crypto::Cryptography,
    walk::{self, Limits},
};
use serde_json::Value;

const LEAF: &[u8] = include_bytes!("chrome_role_data/leaf.pem");
const EXPLICIT: &[u8] = include_bytes!("chrome_role_data/explicit-curve-ca.der");

fn scan(bytes: &[u8], name: &str) -> Value {
    walk::bytes(
        bytes,
        name,
        &mut [&mut Cryptography::new([])],
        Limits::default(),
    )
}

fn findings(answer: &Value) -> impl Iterator<Item = &Value> {
    answer["findings"]["cryptography"]
        .as_array()
        .unwrap()
        .iter()
}

fn cert(answer: &Value) -> &Value {
    findings(answer)
        .find(|one| one["kind"] == "certificate")
        .unwrap()
}

#[test]
fn issuer_key_and_signature_width() {
    let leaf = scan(LEAF, "leaf.pem");
    let fingerprint = &cert(&leaf)["fingerprint"];
    for (case, extra, expected) in [
        ("unmatched", &b""[..], Some("may-be-issued-by-authority")),
        (
            "other width",
            &include_bytes!("chrome_role_data/decoy.pem")[..],
            Some("may-be-issued-by-authority"),
        ),
        (
            "other key kind",
            &include_bytes!("chrome_role_data/matched-rsa.pem")[..],
            Some("may-be-issued-by-authority"),
        ),
        (
            "other purpose",
            &include_bytes!("chrome_role_data/matched-limited.pem")[..],
            Some("may-be-issued-by-authority"),
        ),
        (
            "another 256-bit curve",
            &include_bytes!("chrome_role_data/matched-other-256.pem")[..],
            Some("may-be-issued-by-authority"),
        ),
        (
            "P-256 for TLS",
            &include_bytes!("chrome_role_data/matched-p256.pem")[..],
            Some("issued-by-authority"),
        ),
    ] {
        let bundle = [LEAF, b"\n", extra].concat();
        let answer = scan(&bundle, "bundle.pem");
        let leaf = findings(&answer)
            .find(|one| &one["fingerprint"] == fingerprint)
            .unwrap();
        let role = leaf["chrome_p256_plan"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .find(|role| matches!(*role, "issued-by-authority" | "may-be-issued-by-authority"));
        assert_eq!(role, expected, "{case}");
    }
}

#[test]
fn named_curve_roles_for_the_two_base_point_encodings() {
    for bytes in [
        EXPLICIT,
        &include_bytes!("chrome_role_data/explicit-compressed.der")[..],
    ] {
        let answer = scan(bytes, "authority.der");
        let certificate = cert(&answer);
        assert_eq!(answer["detectors"][0]["state"], "covered");
        assert!(certificate["algorithms"]
            .as_array()
            .unwrap()
            .iter()
            .any(|algorithm| algorithm == "EC-P-256"));
        assert_eq!(certificate["chrome_p256_plan"][0], "authority");
    }
}

#[test]
fn curve_parameters_have_to_agree() {
    // Each value is the end of one field in the OpenSSL certificate.
    for (field, value) in [
        ("prime field", &b"\xff\xff\xff\xff\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff"[..]),
        ("a", &b"\xff\xff\xff\xff\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xff\xfc"[..]),
        ("b", &b"\x5a\xc6\x35\xd8\xaa\x3a\x93\xe7"[..]),
        ("base point x", &b"\x6b\x17\xd1\xf2\xe1\x2c\x42\x47"[..]),
        ("base point y", &b"\x4f\xe3\x42\xe2\xfe\x1a\x7f\x9b"[..]),
        ("order", &b"\xf3\xb9\xca\xc2\xfc\x63\x25\x51"[..]),
    ] {
        let start = EXPLICIT.windows(value.len()).position(|part| part == value).unwrap();
        let mut bytes = EXPLICIT.to_vec();
        bytes[start + value.len() - 1] ^= 1;
        let answer = scan(&bytes, "different.der");
        assert_eq!(answer["detectors"][0]["state"], "partial", "{field}");
        assert!(cert(&answer)["chrome_p256_plan"].is_null(), "{field}");
    }
    let answer = scan(
        include_bytes!("chrome_role_data/explicit-other.pem"),
        "other.pem",
    );
    assert_eq!(answer["detectors"][0]["state"], "partial");
    assert!(cert(&answer)["chrome_p256_plan"].is_null());
}

#[test]
fn standalone_explicit_public_key_keeps_its_inventory() {
    let answer = scan(
        include_bytes!("chrome_role_data/explicit-public-key.pem"),
        "key.pem",
    );
    assert_eq!(answer["detectors"][0]["state"], "covered");
    let key = findings(&answer).find(|one| one["kind"] == "key").unwrap();
    assert_eq!(key["algorithm"], "EC");
}

/// A P-384 key can't have made a signature this short, whatever the two names say.
#[test]
fn a_name_equal_to_the_issuer_does_not_settle_the_issuer() {
    let answer = scan(
        include_bytes!("chrome_role_data/same-name-384.pem"),
        "same.pem",
    );
    assert_eq!(
        cert(&answer)["chrome_p256_plan"][0],
        "may-be-issued-by-authority"
    );
}

/// Its two integers are shorter than the curve, as in one P-256 signature of 65,536.
#[test]
fn a_short_signature_can_be_of_p256() {
    let answer = scan(
        include_bytes!("chrome_role_data/short-signature.pem"),
        "short.pem",
    );
    assert_eq!(
        cert(&answer)["chrome_p256_plan"][0],
        "may-be-issued-by-authority"
    );
}

/// Each integer is 20 bytes. Nothing forces a signer to keep both near the curve's size.
#[test]
fn a_much_shorter_signature_can_be_of_p256() {
    let answer = scan(
        include_bytes!("chrome_role_data/shorter-signature.pem"),
        "shorter.pem",
    );
    assert_eq!(
        cert(&answer)["chrome_p256_plan"][0],
        "may-be-issued-by-authority"
    );
}
