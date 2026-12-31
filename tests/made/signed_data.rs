//! Small DER metadata fixtures. Signature bytes are placeholders.
fn part(tag: u8, pieces: &[&[u8]]) -> Vec<u8> {
    let value = pieces.concat();
    let size = u16::try_from(value.len()).unwrap();
    let mut out = vec![tag];
    match size {
        0..=127 => out.push(size as u8),
        128..=255 => out.extend([0x81, size as u8]),
        _ => {
            out.push(0x82);
            out.extend(size.to_be_bytes());
        }
    }
    out.extend(value);
    out
}
const VERSION: &[u8] = &[2, 1, 1];
fn digest() -> Vec<u8> {
    part(0x30, &[b"\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01"])
}
fn signer(attributes: &[u8]) -> Vec<u8> {
    let issuer = part(0x30, &[&[0x30, 0], VERSION]);
    let rsa = part(0x30, &[b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x01\x01"]);
    let extra = if attributes.is_empty() {
        vec![]
    } else {
        part(0xa1, &[attributes])
    };
    part(
        0x30,
        &[
            VERSION,
            &issuer,
            &digest(),
            &rsa,
            &part(4, &[&[7; 256]]),
            &extra,
        ],
    )
}
pub fn signed(attributes: &[u8], timestamp: bool) -> Vec<u8> {
    let content = if timestamp {
        let imprint = part(0x30, &[&digest(), &part(4, &[&[3; 32]])]);
        let info = part(
            0x30,
            &[
                VERSION,
                &[6, 2, 42, 3],
                &imprint,
                VERSION,
                &part(0x18, &[b"20260101000000Z"]),
            ],
        );
        part(
            0x30,
            &[
                b"\x06\x0b\x2a\x86\x48\x86\xf7\x0d\x01\x09\x10\x01\x04",
                &part(0xa0, &[&part(4, &[&info])]),
            ],
        )
    } else {
        part(0x30, &[b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x01"])
    };
    let body = part(
        0x30,
        &[
            VERSION,
            &part(0x31, &[&digest()]),
            &content,
            &part(0x31, &[&signer(attributes)]),
        ],
    );
    part(
        0x30,
        &[
            b"\x06\x09\x2a\x86\x48\x86\xf7\x0d\x01\x07\x02",
            &part(0xa0, &[&body]),
        ],
    )
}
pub fn attribute(id: &[u8], value: &[u8]) -> Vec<u8> {
    part(0x30, &[&part(6, &[id]), &part(0x31, &[value])])
}
pub fn times() -> Vec<u8> {
    let counter = attribute(b"\x2a\x86\x48\x86\xf7\x0d\x01\x09\x06", &signer(&[]));
    let token = signed(&[], true);
    let stamp = attribute(b"\x2a\x86\x48\x86\xf7\x0d\x01\x09\x10\x02\x0e", &token);
    let other = attribute(b"\x2b\x06\x01\x04\x01\x82\x37\x03\x03\x01", &token);
    signed(&[counter, stamp, other].concat(), false)
}
