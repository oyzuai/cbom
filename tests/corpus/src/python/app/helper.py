"""Another's package, which the program above calls."""

import hashlib
import hmac


def checksum(data: bytes) -> str:
    return hashlib.md5(data).hexdigest()


def tag(data: bytes, name: str) -> str:
    return hmac.new(b"key", data, name).hexdigest()
