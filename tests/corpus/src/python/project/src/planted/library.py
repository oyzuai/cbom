"""The library that most programs use, called cryptography."""

import os

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa, x25519
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF


def encrypt(data: bytes) -> list[bytes]:
    nonce = os.urandom(12)
    block = Cipher(algorithms.AES(os.urandom(16)), modes.CTR(os.urandom(16))).encryptor()
    return [
        AESGCM(AESGCM.generate_key(bit_length=256)).encrypt(nonce, data, None),
        ChaCha20Poly1305(ChaCha20Poly1305.generate_key()).encrypt(nonce, data, None),
        Fernet(Fernet.generate_key()).encrypt(data),
        block.update(data) + block.finalize(),
    ]


def sign(data: bytes) -> list[bytes]:
    key = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    curve = ec.generate_private_key(ec.SECP256R1())
    pss = padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32)
    return [
        key.sign(data, padding.PKCS1v15(), hashes.SHA256()),
        key.sign(data, pss, hashes.SHA256()),
        curve.sign(data, ec.ECDSA(hashes.SHA256())),
        ed25519.Ed25519PrivateKey.generate().sign(data),
    ]


def exchange() -> bytes:
    ours, theirs = x25519.X25519PrivateKey.generate(), x25519.X25519PrivateKey.generate()
    shared = ours.exchange(theirs.public_key())
    return HKDF(algorithm=hashes.SHA384(), length=32, salt=None, info=b"").derive(shared)
