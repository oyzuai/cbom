import oqs
from pqcrypto.kem import ml_kem_512
from cryptography.hazmat.primitives.asymmetric import mldsa
oqs.KeyEncapsulation("Kyber768")
oqs.Signature("Dilithium2")
ml_kem_512.generate_keypair()
mldsa.MLDSA65PrivateKey.generate()
