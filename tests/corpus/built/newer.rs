fn sample() {
    ml_kem::MlKem768::generate(&mut rng);
    ml_dsa::MlDsa65::generate(&mut rng);
    slh_dsa::SigningKey::<slh_dsa::Shake128f>::new(&mut rng);
    pqcrypto_kyber::kyber512::keypair();
    pqcrypto::kem::mlkem512::keypair();
    pqcrypto::sign::dilithium3::keypair();
    pqcrypto::sign::sphincssha2128fsimple::keypair();
    oqs::kem::Kem::new(oqs::kem::Algorithm::MlKem1024);
}
