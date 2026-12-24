//! No cryptography, but what can look like it: a map with hashes, and texts
//! that name algorithms.

use std::collections::HashMap;

fn main() {
    let text = std::env::args().nth(1).unwrap_or_default();
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for word in text.split(' ') {
        *counts.entry(word).or_default() += 1;
    }
    let names = ["AES-256-GCM", "sha256", "RSA", "TLSv1.0"];
    println!("{}", serde_json::json!({"counts": counts, "names": names}));
}
