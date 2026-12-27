//! The same file always gives the same report. Whoever compares two of them has to see
//! what changed in the artifact, and not in what order something was looked at.

#[allow(dead_code)]
mod packs;

use packs::{built, image, scan};

/// A map that has no order is gone through in another one each time.
const TIMES: usize = 30;

fn is_the_same(name: &str, bytes: &[u8], says: &str) {
    let first = scan(name, bytes).to_string();
    assert!(first.contains(says), "{name}: {first}");
    for _ in 1..TIMES {
        assert_eq!(first, scan(name, bytes).to_string(), "{name}");
    }
}

fn changed(mut bytes: Vec<u8>, changes: &[(usize, u8)]) -> Vec<u8> {
    for (at, to) in changes {
        assert_ne!(bytes[*at], *to);
        bytes[*at] = *to;
    }
    bytes
}

/// Only one of the files that are missing is named, and it has to be the same one.
#[test]
fn what_is_missing_from_a_package_is_the_same() {
    let flatpak = changed(image("links.flatpak"), &[(1742, 0x15), (1796, 0x98)]);
    is_the_same("a.flatpak", &flatpak, "is not in this file");
    let msi = changed(built("planted.msi"), &[(16328, 0)]);
    is_the_same("a.msi", &msi, "beside it or on a server");
}

#[test]
fn a_damaged_disk_is_the_same() {
    let changes = [(13976, 0), (197_112, 0xff), (197_238, 0), (199_513, 8)];
    let disk = changed(image("hidden.hfs"), &changes);
    is_the_same("a.img", &disk, "a.img!/");
}

/// Nothing is wrong with this one. It has two clients, and either could be meant.
#[test]
fn source_with_two_clients_is_the_same() {
    let source = br#"
        use reqwest::Client;
        use ureq::Agent;
        pub async fn go(client: Client) {
            client.get("https://a.example").send().await;
            ureq::get("https://b.example").call();
        }
    "#;
    is_the_same("a.rs", source, "ureq");
}
