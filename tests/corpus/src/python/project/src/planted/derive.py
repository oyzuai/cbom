"""Key derivations that are written out here, and one that only asks for it."""

import hashlib
import hmac
from hashlib import sha256


def _mac(key: bytes, data: bytes) -> bytes:
    return hmac.new(key, data, sha256).digest()


def hkdf(key: bytes, salt: bytes, info: bytes, size: int) -> bytes:
    key, out, block = _mac(salt, key), b"", b""
    for count in range(1, size // 32 + 2):
        block = _mac(key, block + info + bytes([count]))
        out += block
    return out[:size]


class ConcatKDF:
    def __init__(self, info: bytes) -> None:
        self.info = info

    def derive(self, secret: bytes, size: int) -> bytes:
        rounds = range(1, size // 32 + 2)
        blocks = (sha256(count.to_bytes(4, "big") + secret + self.info) for count in rounds)
        return b"".join(block.digest() for block in blocks)[:size]


def pbkdf2(password: bytes, salt: bytes) -> bytes:
    """Python does this one."""
    return hashlib.pbkdf2_hmac("sha256", password, salt, 600_000)
