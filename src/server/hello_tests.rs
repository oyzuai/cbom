use super::*;

fn hex(parts: &str) -> Vec<u8> {
    parts
        .split_ascii_whitespace()
        .map(|byte| u8::from_str_radix(byte, 16).unwrap())
        .collect()
}

#[test]
fn client_hello_bytes_match_each_fixed_offer() {
    let modern = "04 03 05 03 08 07 08 04 08 05 08 09 08 0a 04 01 05 01";
    let long = "c0 09 c0 0a c0 13 c0 14 00 33 00 39 c0 23 c0 24 c0 27 c0 28 00 3c 00 3d 00 67 00 6b 00 9e 00 9f 00 9c 00 9d 00 2f 00 35 00 0a c0 12 c0 08 00 05 c0 11 c0 07";
    let short =
        "c0 09 c0 0a c0 13 c0 14 00 33 00 39 00 2f 00 35 00 0a c0 12 c0 08 00 05 c0 11 c0 07";
    for (id, version, suites, groups) in [
        (
            1,
            3,
            "00 0c c0 2b c0 2f cc a9 cc a8 c0 2c c0 30",
            "00 06 00 1d 00 17 00 18",
        ),
        (
            2,
            3,
            "00 06 13 01 13 02 13 03",
            "00 08 00 1d 00 17 00 18 11 ec",
        ),
        (3, 3, "00 06 13 01 13 02 13 03", "00 02 11 ec"),
        (4, 3, "00 06 13 01 13 02 13 03", "00 06 00 1d 00 17 00 18"),
        (5, 3, &format!("00 34 {long}"), "00 06 00 1d 00 17 00 18"),
        (6, 2, &format!("00 1c {short}"), "00 06 00 1d 00 17 00 18"),
        (7, 1, &format!("00 1c {short}"), "00 06 00 1d 00 17 00 18"),
    ] {
        let tls13 = (2..=4).contains(&id);
        for sni in [None, Some("a.test")] {
            let wire = Offer::new(id).hello(sni, [0x5a; 32]);
            assert_eq!(&wire[..3], &[22, 3, 1]);
            assert_eq!(
                u16::from_be_bytes([wire[3], wire[4]]) as usize,
                wire.len() - 5
            );
            assert_eq!(wire[5], 1);
            assert_eq!(
                u32::from_be_bytes([0, wire[6], wire[7], wire[8]]) as usize,
                wire.len() - 9
            );
            assert_eq!(&wire[9..11], &[3, version]);
            assert_eq!(&wire[11..43], &[0x5a; 32]);
            assert_eq!(wire[43], 0);
            let mut prefix = hex(suites);
            prefix.extend([1, 0]);
            assert_eq!(&wire[44..44 + prefix.len()], &prefix);
            let rest = &wire[44 + prefix.len()..];
            assert_eq!(
                u16::from_be_bytes([rest[0], rest[1]]) as usize,
                rest.len() - 2
            );
            let mut expected = Vec::new();
            if sni.is_some() {
                expected.extend(hex("00 00 00 0b 00 09 00 00 06 61 2e 74 65 73 74"));
            }
            if tls13 {
                expected.extend(hex("00 2b 00 03 02 03 04"));
            }
            let groups = hex(groups);
            expected.extend([0, 10, 0, groups.len() as u8]);
            expected.extend(groups);
            if id <= 4 {
                expected.extend(hex(&format!("00 0d 00 14 00 12 {modern}")));
            } else if id == 5 {
                expected.extend(hex(&format!("00 0d 00 18 00 16 {modern} 02 01 02 03")));
            }
            expected.extend(hex(if tls13 {
                "00 33 00 02 00 00"
            } else {
                "00 0b 00 02 01 00 00 17 00 00 ff 01 00 01 00"
            }));
            assert_eq!(&rest[2..], expected, "offer {id}");
        }
    }
}
