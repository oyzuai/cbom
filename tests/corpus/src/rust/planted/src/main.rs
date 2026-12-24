//! Uses cryptography that cases.json expects to see again, from crates that
//! are written in Rust.

use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm,
};
use cbc::cipher::{block_padding::Pkcs7, BlockEncryptMut, KeyIvInit};
use hmac::Mac;
use ml_kem::{kem::Encapsulate, KemCore, MlKem768};
use p256::ecdsa::signature::Signer;
use rand_core::OsRng;
use sha2::{Digest, Sha256};

fn ciphers(text: &[u8]) -> usize {
    let nonce = [2; 12].into();
    let aes = Aes256Gcm::new(&[1; 32].into()).encrypt(&nonce, text);
    let chacha = chacha20poly1305::ChaCha20Poly1305::new(&[1; 32].into()).encrypt(&nonce, text);
    let old = cbc::Encryptor::<des::TdesEde3>::new(&[3; 24].into(), &[4; 8].into())
        .encrypt_padded_vec_mut::<Pkcs7>(text);
    aes.unwrap().len() + chacha.unwrap().len() + old.len()
}

fn digests(text: &[u8]) -> usize {
    let mut mac = <hmac::Hmac<Sha256> as Mac>::new_from_slice(b"key").unwrap();
    mac.update(text);
    let firsts = [
        md5::Md5::digest(text)[0],
        sha1::Sha1::digest(text)[0],
        Sha256::digest(text)[0],
        sha3::Sha3_256::digest(text)[0],
        blake3::hash(text).as_bytes()[0],
        mac.finalize().into_bytes()[0],
    ];
    firsts.map(usize::from).iter().sum()
}

fn signatures(text: &[u8]) -> usize {
    let ed25519 = ed25519_dalek::SigningKey::generate(&mut OsRng).sign(text);
    let ecdsa: p256::ecdsa::Signature = p256::ecdsa::SigningKey::random(&mut OsRng).sign(text);
    let rsa = rsa::RsaPrivateKey::new(&mut OsRng, 2048).unwrap();
    let digest = Sha256::digest(text);
    let pss = rsa.sign_with_rng(&mut OsRng, rsa::Pss::new::<Sha256>(), &digest);
    ed25519.to_vec().len() + ecdsa.to_vec().len() + pss.unwrap().len()
}

fn exchanges() -> usize {
    let mine = x25519_dalek::StaticSecret::random_from_rng(OsRng);
    let shared = mine.diffie_hellman(&x25519_dalek::PublicKey::from([9; 32]));
    let (_, public) = MlKem768::generate(&mut OsRng);
    let (_, secret) = public.encapsulate(&mut OsRng).unwrap();
    usize::from(shared.as_bytes()[0]) + usize::from(secret[0])
}

fn passwords(text: &[u8]) -> [u8; 32] {
    let (mut key, mut salt, mut out) = ([0; 32], [0; 32], [0; 32]);
    pbkdf2::pbkdf2_hmac::<Sha256>(text, b"salt", 1000, &mut salt);
    let argon2 = argon2::Argon2::default();
    argon2.hash_password_into(text, &salt, &mut key).unwrap();
    let hkdf = hkdf::Hkdf::<Sha256>::new(None, &key);
    hkdf.expand(b"info", &mut out).unwrap();
    out
}

fn main() {
    let text = std::env::args().next().unwrap();
    let text = text.as_bytes();
    let sizes = [ciphers(text), digests(text), signatures(text), exchanges()];
    println!("{sizes:?} {:?}", passwords(text));
}

/// The compiler leaves this out, so only the source has it. It is at the end so
/// that the lines of everything else stay what they are.
#[cfg(feature = "legacy")]
pub fn legacy(text: &[u8]) -> Vec<u8> {
    md4::Md4::digest(text).to_vec()
}
