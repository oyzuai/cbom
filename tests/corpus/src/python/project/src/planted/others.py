"""Other libraries: PyCryptodome, PyNaCl, bcrypt, argon2 and PyJWT."""

import argon2
import bcrypt
import jwt
import nacl.secret
import nacl.utils
from Crypto.Cipher import ARC4, DES3
from Crypto.Random import get_random_bytes


def encrypt(data: bytes) -> list[bytes]:
    key = DES3.adjust_key_parity(get_random_bytes(24))
    return [
        DES3.new(key, DES3.MODE_CBC, get_random_bytes(8)).encrypt(data),
        ARC4.new(get_random_bytes(16)).encrypt(data),
        nacl.secret.SecretBox(nacl.utils.random(32)).encrypt(data),
    ]


def passwords(password: str) -> list[str]:
    return [
        bcrypt.hashpw(password.encode(), bcrypt.gensalt(12)).decode(),
        argon2.PasswordHasher().hash(password),
    ]


def token(key: str) -> str:
    return jwt.encode({"sub": "planted"}, key, algorithm="ES384")
