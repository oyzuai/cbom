//! Uses `ring`, which is part C and assembly, and TLS that is built on it.

use ring::{aead, digest, rand, signature};
use std::sync::Arc;

fn main() {
    let mut data = std::env::args().next().unwrap().into_bytes();
    let key = aead::UnboundKey::new(&aead::AES_256_GCM, &[7; 32]).unwrap();
    let nonce = aead::Nonce::assume_unique_for_key([0; 12]);
    aead::LessSafeKey::new(key)
        .seal_in_place_append_tag(nonce, aead::Aad::empty(), &mut data)
        .unwrap();
    let random = rand::SystemRandom::new();
    let pair = signature::Ed25519KeyPair::generate_pkcs8(&random).unwrap();
    let pair = signature::Ed25519KeyPair::from_pkcs8(pair.as_ref()).unwrap();
    println!("{:?}", digest::digest(&digest::SHA256, &data));
    println!("{:?}", pair.sign(&data).as_ref());

    let provider = Arc::new(rustls::crypto::ring::default_provider());
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    let name = "example.com".try_into().unwrap();
    let mut client = rustls::ClientConnection::new(Arc::new(config), name).unwrap();
    println!("{}", client.write_tls(&mut Vec::new()).unwrap());
}
