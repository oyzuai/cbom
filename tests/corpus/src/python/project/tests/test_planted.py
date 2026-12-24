"""Stays behind when the wheel is made, and so does its use of SHA3-384."""

import hashlib

from planted import never


def test_never():
    data = b"data"
    assert hashlib.sha3_384(never.use(data)).digest() == hashlib.sha3_384(data).digest()
