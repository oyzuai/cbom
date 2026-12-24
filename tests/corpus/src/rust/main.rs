//! Cryptography in a Rust program, which is not read yet: SHA-256.

use sha2::{Digest, Sha256};

fn main() {
    println!("{:?}", Sha256::digest(b"x"));
}
