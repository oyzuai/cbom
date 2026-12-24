"""Nothing here uses cryptography: not hashlib.md4(), and not AES-ECB."""

import random

# hashlib.new("md4")
TEXT = "hashlib.md4(b'')"


class hashlib:  # noqa: N801
    @staticmethod
    def md4(data: bytes) -> bytes:
        return data


def use(data: bytes) -> bytes:
    print("DES", TEXT, random.random())
    return hashlib.md4(data)
