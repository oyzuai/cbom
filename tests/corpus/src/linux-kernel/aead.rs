use libc::{sockaddr_alg as AlgorithmAddress, AF_ALG};

pub fn configure(address: &mut AlgorithmAddress) {
    address.salg_family = AF_ALG as u16;
    address.salg_type[..4].copy_from_slice(b"aead");
    address.salg_name[..17].copy_from_slice(b"rfc4106(gcm(aes))");
}
