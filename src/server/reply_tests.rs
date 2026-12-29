use super::*;
use std::io::Cursor;

const CERTIFICATE: &[u8] = include_bytes!("../../tests/corpus/built/chrome-p256/rsa-inventory.der");

fn record(kind: u8, data: &[u8]) -> Vec<u8> {
    let mut out = vec![kind, 3, 3];
    out.extend((data.len() as u16).to_be_bytes());
    out.extend(data);
    out
}

fn message(kind: u8, bytes: &[u8]) -> Vec<u8> {
    let mut out = vec![kind];
    out.extend(&(bytes.len() as u32).to_be_bytes()[1..]);
    out.extend(bytes);
    out
}

fn hello(version: u16, random: [u8; 32], suite: u16, extensions: &[u8]) -> Vec<u8> {
    let mut body = version.to_be_bytes().to_vec();
    body.extend(random);
    body.push(0);
    body.extend(suite.to_be_bytes());
    body.push(0);
    if !extensions.is_empty() {
        body.extend((extensions.len() as u16).to_be_bytes());
        body.extend(extensions);
    }
    message(2, &body)
}

fn read_bytes(id: u8, bytes: &[u8]) -> Reply {
    read(
        Cursor::new(bytes),
        Offer::new(id),
        matches!(id, 1 | 5),
        false,
    )
}

fn chunks(bytes: &[u8], size: usize) -> Vec<u8> {
    bytes
        .chunks(size)
        .flat_map(|part| record(22, part))
        .collect()
}

#[test]
fn retry_validates_extensions_and_never_invents_a_group() {
    let version = [0, 43, 0, 2, 3, 4];
    let cookie = [0, 44, 0, 3, 0, 1, 7];
    let hybrid = [0, 51, 0, 2, 0x11, 0xec];
    let retry = |extensions: &[u8]| hello(0x0303, RETRY, 0x1301, extensions);
    let selected = read_bytes(2, &chunks(&retry(&[version, hybrid].concat()), 13))
        .selected
        .unwrap();
    assert_eq!(selected.group, Some(0x11ec));
    assert!(
        read_bytes(4, &record(22, &retry(&[version, hybrid].concat())))
            .selected
            .is_none()
    );
    let cookie_only = [version.as_slice(), cookie.as_slice()].concat();
    let mut wire = record(20, &[1]);
    wire.extend(record(22, &retry(&cookie_only)));
    let reply = read_bytes(3, &wire);
    assert!(reply.close_alerts);
    assert_eq!(reply.selected.unwrap().group, None);
    for extra in [
        &[][..],
        &[0, 44, 0, 2, 0, 0],
        &[0, 51, 0, 3, 0, 0x1d, 0],
        &[0, 42, 0, 0],
        &version,
        &[0, 51, 0, 2, 0xff, 0xff],
    ] {
        let extensions = [version.as_slice(), extra].concat();
        assert!(read_bytes(2, &record(22, &retry(&extensions)))
            .selected
            .is_none());
    }
    assert!(read_bytes(
        2,
        &record(22, &hello(0x0303, [1; 32], 0x1301, &cookie_only))
    )
    .selected
    .is_none());
}

#[test]
fn only_an_exact_fatal_version_alert_refuses_an_offer() {
    for (payload, refused) in [
        (&[2, 70][..], true),
        (&[1, 70][..], false),
        (&[2, 40][..], false),
        (&[2, 70, 0][..], false),
        (&[2, 112][..], false),
    ] {
        assert_eq!(read_bytes(2, &record(21, payload)).refused, refused);
    }
    let mut partial = record(22, &[2]);
    partial.extend(record(21, &[2, 70]));
    assert!(!read_bytes(2, &partial).refused);
}

fn certificate_message(der: &[u8], trailing: &[u8]) -> Vec<u8> {
    let length = (der.len() as u32).to_be_bytes();
    let mut list = length[1..].to_vec();
    list.extend(der);
    list.extend(trailing);
    let mut body = (list.len() as u32).to_be_bytes()[1..].to_vec();
    body.extend(list);
    message(11, &body)
}

#[test]
fn coalesced_and_fragmented_tls12_keeps_real_der_and_selected_parameters() {
    let mut flight = hello(0x0303, [7; 32], 0xc02f, &[]);
    flight.extend(certificate_message(CERTIFICATE, &[]));
    let mut key = vec![3, 0, 29, 32];
    key.extend([1; 32]);
    key.extend([8, 4, 0, 1, 99]);
    flight.extend(message(12, &key));
    flight.extend(message(14, &[]));
    for size in [17, flight.len()] {
        let reply = read_bytes(1, &chunks(&flight, size));
        assert!(reply.gap.is_none(), "{reply:?}");
        assert!(reply.close_alerts);
        let selected = reply.selected.unwrap();
        assert_eq!(selected.group, Some(29));
        assert_eq!(selected.signature, Some(0x0804));
        assert_eq!(reply.chain.len(), 1);
        assert!(reply.chain[0]
            .algorithms
            .iter()
            .any(|a| a.starts_with("RSA")));
    }
    let mut partial = hello(0x0303, [7; 32], 0xc02f, &[]);
    partial.extend(certificate_message(CERTIFICATE, &[1, 0, 1]));
    let reply = read_bytes(1, &chunks(&partial, 128));
    assert!(reply.selected.is_some());
    assert_eq!(reply.chain.len(), 1);
    assert!(reply.gap.is_some());
    assert!(!reply.close_alerts);
}

#[test]
fn ceilings_and_message_order_are_checked_before_reading_bodies() {
    assert!(matches!(
        read_bytes(2, &[22, 3, 3, 64, 1]).gap,
        Some(Failure::Limit(_))
    ));
    assert!(matches!(
        read_bytes(2, &record(22, &[2, 0, 64, 1])).gap,
        Some(Failure::Limit(_))
    ));
    for (size, body) in [(192 * 1024 + 4, vec![]), (6, vec![0, 0, 3, 1, 0, 1])] {
        let mut flight = hello(0x0303, [0; 32], 0xc02f, &[]);
        flight.push(11);
        flight.extend(&(size as u32).to_be_bytes()[1..]);
        flight.extend(body);
        assert!(matches!(
            read_bytes(1, &record(22, &flight)).gap,
            Some(Failure::Limit(_))
        ));
    }
    let mut list = Vec::new();
    for _ in 0..16 {
        list.extend(&(CERTIFICATE.len() as u32).to_be_bytes()[1..]);
        list.extend(CERTIFICATE);
    }
    let mut flight = hello(0x0303, [0; 32], 0xc02f, &[]);
    flight.extend(certificate_message(CERTIFICATE, &list));
    let reply = read_bytes(1, &chunks(&flight, 2000));
    assert_eq!(reply.chain.len(), 16);
    assert!(matches!(reply.gap, Some(Failure::Limit(_))));
    let hello = hello(0x0303, [0; 32], 0xc02f, &[]);
    let mut flight = hello.clone();
    flight.extend(hello);
    let reply = read_bytes(1, &record(22, &flight));
    assert!(reply.selected.is_some());
    assert!(reply.gap.is_some());
}

#[test]
fn legacy_only_claims_the_version_the_server_selected() {
    let cbc = hello(0x0301, [5; 32], 0xc013, &[]);
    let reply = read_bytes(6, &record(22, &cbc));
    assert_eq!(reply.selected.unwrap().version, 0x0301);
    let gcm = hello(0x0301, [5; 32], 0x009c, &[]);
    assert!(read_bytes(5, &record(22, &gcm)).selected.is_none());
    assert!(read_bytes(1, &record(22, &cbc)).selected.is_none());
}
