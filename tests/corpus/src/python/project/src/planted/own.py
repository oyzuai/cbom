"""What Python brings with it."""

import hashlib
import hmac
import ssl


def hashes(data: bytes) -> list[bytes]:
    return [
        hashlib.md5(data, usedforsecurity=False).digest(),
        hashlib.new("sha3_256", data).digest(),
        hmac.new(b"key", data, hashlib.sha512).digest(),
        hmac.digest(b"key", data, "sha384"),
    ]


def passwords(password: bytes, salt: bytes) -> list[bytes]:
    return [
        hashlib.pbkdf2_hmac("sha256", password, salt, 600_000),
        hashlib.scrypt(password, salt=salt, n=2**14, r=8, p=1),
    ]


def connection() -> ssl.SSLContext:
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context
