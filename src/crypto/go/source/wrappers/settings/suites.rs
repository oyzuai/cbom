use crate::crypto::go::source::{hash, named, Algorithm};

type Parts = [Option<Algorithm>; 4];

// Names and IDs from Go's crypto/tls and the IANA TLS Cipher Suites registry.
const SUITES: &[(&str, u16)] = &[
    ("TLS_RSA_WITH_RC4_128_SHA", 0x0005),
    ("TLS_RSA_WITH_3DES_EDE_CBC_SHA", 0x000a),
    ("TLS_RSA_WITH_AES_128_CBC_SHA", 0x002f),
    ("TLS_RSA_WITH_AES_256_CBC_SHA", 0x0035),
    ("TLS_RSA_WITH_AES_128_CBC_SHA256", 0x003c),
    ("TLS_RSA_WITH_AES_128_GCM_SHA256", 0x009c),
    ("TLS_RSA_WITH_AES_256_GCM_SHA384", 0x009d),
    ("TLS_AES_128_GCM_SHA256", 0x1301),
    ("TLS_AES_256_GCM_SHA384", 0x1302),
    ("TLS_CHACHA20_POLY1305_SHA256", 0x1303),
    ("TLS_ECDHE_ECDSA_WITH_RC4_128_SHA", 0xc007),
    ("TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA", 0xc009),
    ("TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA", 0xc00a),
    ("TLS_ECDHE_RSA_WITH_RC4_128_SHA", 0xc011),
    ("TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA", 0xc012),
    ("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA", 0xc013),
    ("TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA", 0xc014),
    ("TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256", 0xc023),
    ("TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256", 0xc027),
    ("TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256", 0xc02b),
    ("TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384", 0xc02c),
    ("TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256", 0xc02f),
    ("TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384", 0xc030),
    ("TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256", 0xcca8),
    ("TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256", 0xcca9),
];

pub(super) fn suite(name: &str) -> Option<(&'static str, Parts)> {
    let name = match name {
        "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305" => "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305" => "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
        _ => name,
    };
    let &(name, _) = SUITES.iter().find(|row| row.0 == name)?;
    let (key, auth, cipher) = match name.strip_prefix("TLS_")?.split_once("_WITH_") {
        Some(("RSA", cipher)) => (named("RSAES-PKCS1"), named("RSA"), cipher),
        Some(("ECDHE_RSA", cipher)) => (named("ECDH"), named("RSA"), cipher),
        Some(("ECDHE_ECDSA", cipher)) => (named("ECDH"), named("ECDSA"), cipher),
        None => (None, None, name.strip_prefix("TLS_")?),
        _ => return None,
    };
    let (cipher, digest) = cipher.rsplit_once('_')?;
    let cipher = match cipher {
        "RC4_128" => named("RC4"),
        "3DES_EDE_CBC" => named("3DES").map(|cipher| cipher.in_mode("cbc")),
        "AES_128_CBC" => named("AES-CBC").map(|cipher| cipher.with(Some("128"))),
        "AES_256_CBC" => named("AES-CBC").map(|cipher| cipher.with(Some("256"))),
        "AES_128_GCM" => named("AES-GCM").map(|cipher| cipher.with(Some("128"))),
        "AES_256_GCM" => named("AES-GCM").map(|cipher| cipher.with(Some("256"))),
        "CHACHA20_POLY1305" => named("ChaCha20-Poly1305"),
        _ => return None,
    }?;
    let digest = hash(if digest == "SHA" { "SHA-1" } else { digest })?;
    Some((name, [key, auth, Some(cipher), Some(digest)]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn go_suite_names_and_iana_numbers() {
        assert!(SUITES.windows(2).all(|rows| rows[0].1 < rows[1].1));
        assert!(SUITES.iter().all(|row| suite(row.0).is_some()));
        assert_eq!(
            SUITES
                .iter()
                .find(|row| row.0 == "TLS_AES_128_GCM_SHA256")
                .unwrap()
                .1,
            0x1301
        );
        let (name, parts) = suite("TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305").unwrap();
        assert_eq!(name, "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256");
        assert_eq!(
            parts.map(|part| part.map(Algorithm::full_name)),
            [
                Some("ECDH".into()),
                Some("ECDSA".into()),
                Some("ChaCha20-Poly1305".into()),
                Some("SHA-256".into()),
            ]
        );
    }
}
