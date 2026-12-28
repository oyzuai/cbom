//! Published strengths and object identifiers for the variants a finding identifies.

use serde_json::{json, Value};

#[derive(Default)]
pub(crate) struct Details {
    classical: Option<u16>,
    quantum: Option<u8>,
    pub(crate) oid: Option<&'static str>,
}

impl Details {
    pub(crate) fn classical(&self) -> Option<u16> {
        self.classical
    }

    pub(crate) fn write_levels(self, properties: &mut Value) {
        if let Some(bits) = self.classical {
            properties["classicalSecurityLevel"] = json!(bits);
        }
        if let Some(category) = self.quantum {
            properties["nistQuantumSecurityLevel"] = json!(category);
        }
    }
}

const fn details(
    classical: Option<u16>,
    quantum: Option<u8>,
    oid: Option<&'static str>,
) -> Details {
    Details {
        classical,
        quantum,
        oid,
    }
}

pub(crate) fn of(finding: &Value) -> Details {
    let Some(name) = finding["name"]
        .as_str()
        .filter(|_| finding["kind"] == "algorithm")
    else {
        return Details::default();
    };
    if let Some(details) = by_name(name) {
        return details;
    }

    let parameter = finding["parameter"].as_str();
    let base = parameter
        .and_then(|parameter| name.strip_suffix(parameter))
        .and_then(|name| name.strip_suffix('-'))
        .unwrap_or(name);
    match (base, finding["family"].as_str()) {
        (_, Some("AES")) => aes(base, parameter),
        ("RSA" | "RSAES-OAEP" | "RSAES-PKCS1" | "RSASSA-PKCS1" | "RSASSA-PSS", _) => {
            rsa(base, parameter)
        }
        ("EC", _) | (_, Some("ECDSA" | "ECDH" | "EdDSA" | "SM2")) => {
            elliptic_curve(base, parameter)
        }
        ("ChaCha20", _) if matches!(parameter, None | Some("256")) => {
            // RFC 8439 §4 gives the classical strength of the cipher.
            details(Some(256), None, None)
        }
        (_, Some("DES")) => {
            // FIPS 46-3 §3 (Explanation) gives 56 key bits without parity.
            let classical = matches!(parameter, None | Some("56")).then_some(56);
            details(classical, Some(0), None)
        }
        (_, Some("3DES")) => {
            // SP 800-57 Part 1 Rev. 5 Table 2 gives values that hold only within the limit
            // on 64-bit blocks for each key (SP 800-67 Rev. 2 §3.3).
            details(None, Some(0), None)
        }
        (_, Some("RC2" | "RC4")) if parameter == Some("40") => {
            // RFC 2246 Appendix C gives the 40-bit effective key bounds.
            details(None, Some(0), None)
        }
        // SP 800-57 Part 1 Rev. 5 §5.6.1 and Table 2.
        // A modulus size alone does not identify a finite-field parameter set.
        (_, Some("DSA")) => details(None, Some(0), None),
        (_, Some("FFDH")) => details(
            parameter
                .and_then(|set| ffdhe_strength(set).or_else(|| dh_strength(set.parse().ok()?))),
            Some(0),
            None,
        ),
        _ => Details::default(),
    }
}

pub(crate) fn dh_strength(modulus_bits: u32) -> Option<u16> {
    // SP 800-57 Part 1 Rev. 5, Table 2, FFC column. This is a modulus-based
    // estimate. A subgroup too small for the row can lower the actual strength.
    [
        (15360, 256),
        (7680, 192),
        (3072, 128),
        (2048, 112),
        (1024, 80),
    ]
    .into_iter()
    .find_map(|(size, level)| (modulus_bits >= size).then_some(level))
}

pub(crate) fn ffdhe_strength(group: &str) -> Option<u16> {
    // SP 800-56A Rev. 3 Appendix D, Table 26 (maximum of each supported range).
    Some(match group {
        "ffdhe2048" => 112,
        "ffdhe3072" => 128,
        "ffdhe4096" => 152,
        "ffdhe6144" => 176,
        "ffdhe8192" => 200,
        _ => return None,
    })
}

fn rsa(name: &str, parameter: Option<&str>) -> Details {
    let classical = match parameter {
        // SP 800-57 Part 1 Rev. 5 Table 2 (IFC).
        Some("1024") => Some(80),
        // SP 800-57 Part 1 Rev. 5 Table 2 (IFC).
        Some("2048") => Some(112),
        // SP 800-57 Part 1 Rev. 5 Table 2 (IFC).
        Some("3072") => Some(128),
        // SP 800-56B Rev. 2 §6.3, Table 2.
        Some("4096") => Some(152),
        // SP 800-56B Rev. 2 §6.3, Table 2.
        Some("6144") => Some(176),
        // SP 800-57 Part 1 Rev. 5 Table 2 (IFC).
        Some("7680") => Some(192),
        // SP 800-56B Rev. 2 §6.3, Table 2.
        Some("8192") => Some(200),
        // SP 800-57 Part 1 Rev. 5 Table 2 (IFC).
        Some("15360") => Some(256),
        _ => None,
    };
    let oid = match name {
        "RSAES-OAEP" => Some("1.2.840.113549.1.1.7"), // RFC 8017 §A.2.1
        "RSAES-PKCS1" => Some("1.2.840.113549.1.1.1"), // RFC 8017 §A.2.2
        "RSASSA-PSS" => Some("1.2.840.113549.1.1.10"), // RFC 8017 §A.2.3
        _ => None,
    };
    // SP 800-57 Part 1 Rev. 5 §5.6.1.
    details(classical, Some(0), oid)
}

fn elliptic_curve(name: &str, curve: Option<&str>) -> Details {
    let (classical, oid) = match curve {
        // SP 800-57 Part 1 Rev. 5 Table 2; SEC 2 §A.2.1.
        Some("P-192") => (80, "1.2.840.10045.3.1.1"),
        // SP 800-57 Part 1 Rev. 5 Table 2; SEC 2 §A.2.1.
        Some("P-224") => (112, "1.3.132.0.33"),
        // SP 800-57 Part 1 Rev. 5 Table 2; SEC 2 §A.2.1.
        Some("P-256") => (128, "1.2.840.10045.3.1.7"),
        // SP 800-57 Part 1 Rev. 5 Table 2; SEC 2 §A.2.1.
        Some("P-384") => (192, "1.3.132.0.34"),
        // SP 800-57 Part 1 Rev. 5 Table 2; SEC 2 §A.2.1.
        Some("P-521") => (256, "1.3.132.0.35"),
        Some("secp256k1") => (128, "1.3.132.0.10"), // SEC 2 v2 Table 1 and §A.2.1
        // RFC 5639 §3, §4.1 and Table 1.
        Some("brainpoolP160r1") => (80, "1.3.36.3.3.2.8.1.1.1"),
        // RFC 5639 §3, §4.1 and Table 1.
        Some("brainpoolP160t1") => (80, "1.3.36.3.3.2.8.1.1.2"),
        // RFC 5639 §3, §4.1 and Table 1.
        Some("brainpoolP192r1") => (96, "1.3.36.3.3.2.8.1.1.3"),
        // RFC 5639 §3, §4.1 and Table 1.
        Some("brainpoolP192t1") => (96, "1.3.36.3.3.2.8.1.1.4"),
        // RFC 5639 §3, §4.1 and Table 1.
        Some("brainpoolP224r1") => (112, "1.3.36.3.3.2.8.1.1.5"),
        // RFC 5639 §3, §4.1 and Table 1.
        Some("brainpoolP224t1") => (112, "1.3.36.3.3.2.8.1.1.6"),
        // RFC 5639 §3, §4.1 and Table 1.
        Some("brainpoolP256r1") => (128, "1.3.36.3.3.2.8.1.1.7"),
        // RFC 5639 §3, §4.1 and Table 1.
        Some("brainpoolP256t1") => (128, "1.3.36.3.3.2.8.1.1.8"),
        // RFC 5639 §3, §4.1 and Table 1.
        Some("brainpoolP320r1") => (160, "1.3.36.3.3.2.8.1.1.9"),
        // RFC 5639 §3, §4.1 and Table 1.
        Some("brainpoolP320t1") => (160, "1.3.36.3.3.2.8.1.1.10"),
        // RFC 5639 §3, §4.1 and Table 1.
        Some("brainpoolP384r1") => (192, "1.3.36.3.3.2.8.1.1.11"),
        // RFC 5639 §3, §4.1 and Table 1.
        Some("brainpoolP384t1") => (192, "1.3.36.3.3.2.8.1.1.12"),
        // RFC 5639 §3, §4.1 and Table 1.
        Some("brainpoolP512r1") => (256, "1.3.36.3.3.2.8.1.1.13"),
        // RFC 5639 §3, §4.1 and Table 1.
        Some("brainpoolP512t1") => (256, "1.3.36.3.3.2.8.1.1.14"),
        _ => return details(None, Some(0), None), // SP 800-57 Part 1 Rev. 5 §5.6.1
    };
    // SP 800-57 Part 1 Rev. 5 §5.6.1. The OID names the domain parameters
    // of an EC finding. ECDH and ECDSA identifiers name specific schemes.
    details(Some(classical), Some(0), (name == "EC").then_some(oid))
}

fn aes(name: &str, parameter: Option<&str>) -> Details {
    let (bits, category, column) = match parameter {
        // SP 800-57 Part 1 Rev. 5 Table 2; NIST PQC Call §4.A.5.
        Some("128") => (128, 1, 0),
        // SP 800-57 Part 1 Rev. 5 Table 2; NIST PQC Call §4.A.5.
        Some("192") => (192, 3, 1),
        // SP 800-57 Part 1 Rev. 5 Table 2; NIST PQC Call §4.A.5.
        Some("256") => (256, 5, 2),
        _ => return Details::default(),
    };
    let oids = match name {
        // NIST CSOR, AES.
        "AES-ECB" => [
            "2.16.840.1.101.3.4.1.1",
            "2.16.840.1.101.3.4.1.21",
            "2.16.840.1.101.3.4.1.41",
        ],
        // NIST CSOR, AES.
        "AES-CBC" => [
            "2.16.840.1.101.3.4.1.2",
            "2.16.840.1.101.3.4.1.22",
            "2.16.840.1.101.3.4.1.42",
        ],
        // NIST CSOR, AES.
        "AES-OFB" => [
            "2.16.840.1.101.3.4.1.3",
            "2.16.840.1.101.3.4.1.23",
            "2.16.840.1.101.3.4.1.43",
        ],
        // NIST CSOR, AES.
        "AES-GCM" => [
            "2.16.840.1.101.3.4.1.6",
            "2.16.840.1.101.3.4.1.26",
            "2.16.840.1.101.3.4.1.46",
        ],
        // NIST CSOR, AES.
        "AES-CCM" => [
            "2.16.840.1.101.3.4.1.7",
            "2.16.840.1.101.3.4.1.27",
            "2.16.840.1.101.3.4.1.47",
        ],
        // The AES-KW name covers wrap with and without padding.
        // AES-CFB findings collapse the feedback widths (NIST CSOR, CFBParameters).
        "AES" | "AES-CFB" | "AES-CTR" | "AES-EAX" | "AES-KW" | "AES-OCB" => {
            return details(Some(bits), Some(category), None);
        }
        // NIST SP 800-38E §4 and RFC 8452 §6 name these by the underlying AES key size.
        "AES-XTS" | "AES-GCM-SIV" if bits != 192 => {
            return details(Some(bits), Some(category), None);
        }
        _ => return Details::default(),
    };
    details(Some(bits), Some(category), Some(oids[column]))
}

fn by_name(name: &str) -> Option<Details> {
    Some(match name {
        // RFC 7748 §4.1; RFC 8410 §3.
        "X25519" => details(Some(128), Some(0), Some("1.3.101.110")),
        // RFC 7748 §4.2; RFC 8410 §3.
        "X448" => details(Some(224), Some(0), Some("1.3.101.111")),
        // RFC 8032 §1; RFC 8410 §3.
        "Ed25519" => details(Some(128), Some(0), Some("1.3.101.112")),
        // RFC 8032 §1; RFC 8410 §3.
        "Ed448" => details(Some(224), Some(0), Some("1.3.101.113")),
        // FIPS 203 §8; NIST CSOR, ML-KEM.
        "ML-KEM-512" => details(None, Some(1), Some("2.16.840.1.101.3.4.4.1")),
        // FIPS 203 §8; NIST CSOR, ML-KEM.
        "ML-KEM-768" => details(None, Some(3), Some("2.16.840.1.101.3.4.4.2")),
        // FIPS 203 §8; NIST CSOR, ML-KEM.
        "ML-KEM-1024" => details(None, Some(5), Some("2.16.840.1.101.3.4.4.3")),
        // FIPS 204 Table 1; NIST CSOR, ML-DSA.
        "ML-DSA-44" => details(None, Some(2), Some("2.16.840.1.101.3.4.3.17")),
        // FIPS 204 Table 1; NIST CSOR, ML-DSA.
        "ML-DSA-65" => details(None, Some(3), Some("2.16.840.1.101.3.4.3.18")),
        // FIPS 204 Table 1; NIST CSOR, ML-DSA.
        "ML-DSA-87" => details(None, Some(5), Some("2.16.840.1.101.3.4.3.19")),
        // FIPS 205 Table 2; NIST CSOR, SLH-DSA.
        "SLH-DSA-SHA2-128s" => details(None, Some(1), Some("2.16.840.1.101.3.4.3.20")),
        // FIPS 205 Table 2; NIST CSOR, SLH-DSA.
        "SLH-DSA-SHA2-128f" => details(None, Some(1), Some("2.16.840.1.101.3.4.3.21")),
        // FIPS 205 Table 2; NIST CSOR, SLH-DSA.
        "SLH-DSA-SHA2-192s" => details(None, Some(3), Some("2.16.840.1.101.3.4.3.22")),
        // FIPS 205 Table 2; NIST CSOR, SLH-DSA.
        "SLH-DSA-SHA2-192f" => details(None, Some(3), Some("2.16.840.1.101.3.4.3.23")),
        // FIPS 205 Table 2; NIST CSOR, SLH-DSA.
        "SLH-DSA-SHA2-256s" => details(None, Some(5), Some("2.16.840.1.101.3.4.3.24")),
        // FIPS 205 Table 2; NIST CSOR, SLH-DSA.
        "SLH-DSA-SHA2-256f" => details(None, Some(5), Some("2.16.840.1.101.3.4.3.25")),
        // FIPS 205 Table 2; NIST CSOR, SLH-DSA.
        "SLH-DSA-SHAKE-128s" => details(None, Some(1), Some("2.16.840.1.101.3.4.3.26")),
        // FIPS 205 Table 2; NIST CSOR, SLH-DSA.
        "SLH-DSA-SHAKE-128f" => details(None, Some(1), Some("2.16.840.1.101.3.4.3.27")),
        // FIPS 205 Table 2; NIST CSOR, SLH-DSA.
        "SLH-DSA-SHAKE-192s" => details(None, Some(3), Some("2.16.840.1.101.3.4.3.28")),
        // FIPS 205 Table 2; NIST CSOR, SLH-DSA.
        "SLH-DSA-SHAKE-192f" => details(None, Some(3), Some("2.16.840.1.101.3.4.3.29")),
        // FIPS 205 Table 2; NIST CSOR, SLH-DSA.
        "SLH-DSA-SHAKE-256s" => details(None, Some(5), Some("2.16.840.1.101.3.4.3.30")),
        // FIPS 205 Table 2; NIST CSOR, SLH-DSA.
        "SLH-DSA-SHAKE-256f" => details(None, Some(5), Some("2.16.840.1.101.3.4.3.31")),
        // SP 800-57 Part 1 Rev. 5 Table 3; NIST PQC Call §4.A.5; NIST CSOR, SHA.
        "SHA-224" => details(Some(112), Some(0), Some("2.16.840.1.101.3.4.2.4")),
        // SP 800-57 Part 1 Rev. 5 Table 3; NIST PQC Call §4.A.5; NIST CSOR, SHA.
        "SHA-256" => details(Some(128), Some(2), Some("2.16.840.1.101.3.4.2.1")),
        // SP 800-57 Part 1 Rev. 5 Table 3; NIST PQC Call §4.A.5; NIST CSOR, SHA.
        "SHA-384" => details(Some(192), Some(4), Some("2.16.840.1.101.3.4.2.2")),
        // SP 800-57 Part 1 Rev. 5 Table 3; NIST CSOR, SHA.
        "SHA-512" => details(Some(256), None, Some("2.16.840.1.101.3.4.2.3")),
        // SP 800-57 Part 1 Rev. 5 Table 3; NIST PQC Call §4.A.5; NIST CSOR, SHA.
        "SHA-512/224" => details(Some(112), Some(0), Some("2.16.840.1.101.3.4.2.5")),
        // SP 800-57 Part 1 Rev. 5 Table 3; NIST CSOR, SHA.
        "SHA-512/256" => details(Some(128), None, Some("2.16.840.1.101.3.4.2.6")),
        // SP 800-57 Part 1 Rev. 5 Table 3; NIST PQC Call §4.A.5; NIST CSOR, SHA.
        "SHA3-224" => details(Some(112), Some(0), Some("2.16.840.1.101.3.4.2.7")),
        // SP 800-57 Part 1 Rev. 5 Table 3; NIST PQC Call §4.A.5; NIST CSOR, SHA.
        "SHA3-256" => details(Some(128), Some(2), Some("2.16.840.1.101.3.4.2.8")),
        // SP 800-57 Part 1 Rev. 5 Table 3; NIST PQC Call §4.A.5; NIST CSOR, SHA.
        "SHA3-384" => details(Some(192), Some(4), Some("2.16.840.1.101.3.4.2.9")),
        // SP 800-57 Part 1 Rev. 5 Table 3; NIST CSOR, SHA.
        "SHA3-512" => details(Some(256), None, Some("2.16.840.1.101.3.4.2.10")),
        // FIPS 202 Table 4 bounds SHA-1 collision strength below 80; RFC 3279 §2.1.3.
        "SHA-1" => details(None, Some(0), Some("1.3.14.3.2.26")),
        // RFC 6149 §6 (collisions); RFC 3279 §2.1.1 (OID).
        "MD2" => details(None, Some(0), Some("1.2.840.113549.2.2")),
        // RFC 6150 §6.1 (collisions); RFC 1320 §1 (OID).
        "MD4" => details(None, Some(0), Some("1.2.840.113549.2.4")),
        // RFC 6151 §2.1 (collisions); RFC 3279 §2.1.2 (OID).
        "MD5" => details(None, Some(0), Some("1.2.840.113549.2.5")),
        // RFC 7693 §4 (collision strengths and OIDs).
        "BLAKE2b-160" => details(Some(80), Some(0), Some("1.3.6.1.4.1.1722.12.2.1.5")),
        "BLAKE2b-256" => details(Some(128), None, Some("1.3.6.1.4.1.1722.12.2.1.8")),
        "BLAKE2b-384" => details(Some(192), None, Some("1.3.6.1.4.1.1722.12.2.1.12")),
        "BLAKE2b-512" => details(Some(256), None, Some("1.3.6.1.4.1.1722.12.2.1.16")),
        "BLAKE2s-128" => details(Some(64), Some(0), Some("1.3.6.1.4.1.1722.12.2.2.4")),
        "BLAKE2s-160" => details(Some(80), Some(0), Some("1.3.6.1.4.1.1722.12.2.2.5")),
        "BLAKE2s-224" => details(Some(112), Some(0), Some("1.3.6.1.4.1.1722.12.2.2.7")),
        "BLAKE2s-256" => details(Some(128), None, Some("1.3.6.1.4.1.1722.12.2.2.8")),
        // RFC 8018 §B.1.1.
        "HMAC-SHA-1" => details(None, None, Some("1.2.840.113549.2.7")),
        // RFC 8018 §B.1.2.
        "HMAC-SHA-224" => details(None, None, Some("1.2.840.113549.2.8")),
        // RFC 8018 §B.1.2.
        "HMAC-SHA-256" => details(None, None, Some("1.2.840.113549.2.9")),
        // RFC 8018 §B.1.2.
        "HMAC-SHA-384" => details(None, None, Some("1.2.840.113549.2.10")),
        // RFC 8018 §B.1.2.
        "HMAC-SHA-512" => details(None, None, Some("1.2.840.113549.2.11")),
        // NIST CSOR, HMAC with a SHA3 hash function.
        "HMAC-SHA3-256" => details(None, None, Some("2.16.840.1.101.3.4.2.14")),
        // NIST CSOR, HMAC with a SHA3 hash function.
        "HMAC-SHA3-384" => details(None, None, Some("2.16.840.1.101.3.4.2.15")),
        // NIST CSOR, HMAC with a SHA3 hash function.
        "HMAC-SHA3-512" => details(None, None, Some("2.16.840.1.101.3.4.2.16")),
        "PBKDF2" => details(None, None, Some("1.2.840.113549.1.5.12")), // RFC 8018 §A.2
        "PBES2" => details(None, None, Some("1.2.840.113549.1.5.13")),  // RFC 8018 §A.4
        "scrypt" => details(None, None, Some("1.3.6.1.4.1.11591.4.11")), // RFC 7914 §7
        "ChaCha20-Poly1305" => details(None, None, Some("1.2.840.113549.1.9.16.3.18")), // RFC 8103 §2
        _ => return None,
    })
}
