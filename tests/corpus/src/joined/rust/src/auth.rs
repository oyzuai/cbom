use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm,
};
use hmac::{Hmac, Mac};
use sha2::Sha512;

type Signer = Hmac<Sha512>;

pub fn sign(text: &[u8], key: &[u8]) -> Vec<u8> {
    let mut signer = <Signer as Mac>::new_from_slice(key).unwrap(); // ships: yes
    signer.update(text);
    signer.finalize().into_bytes().to_vec()
}

pub struct Sealed {
    cipher: Aes256Gcm,
}

impl Sealed {
    pub fn new(key: [u8; 32]) -> Self {
        let cipher = Aes256Gcm::new(&key.into()); // ships: yes
        Self { cipher }
    }

    pub fn seal(&self, text: &[u8]) -> Vec<u8> {
        self.cipher.encrypt(&[0; 12].into(), text).unwrap()
    }
}

/// Called by nothing, so it is not in the program. Nobody can tell that from the
/// program, since code that is built into other code can leave no name.
pub fn old(key: &[u8]) -> des::TdesEde3 {
    des::TdesEde3::new_from_slice(key).unwrap() // ships: unknown
}

#[cfg(test)]
mod tests {
    use sha2::Digest;

    #[test]
    fn signs() {
        let key = sha2::Sha224::digest(b"key"); // ships: unknown
        assert_eq!(super::sign(b"text", &key).len(), 64);
    }
}
