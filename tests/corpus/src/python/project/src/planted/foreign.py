"""Calls functions of C libraries with nothing between."""

import ctypes
import ctypes.util

_crypto = ctypes.CDLL(ctypes.util.find_library("crypto"))


def digest(data: bytes) -> bytes:
    out = ctypes.create_string_buffer(20)
    _crypto.RIPEMD160(data, len(data), out)
    return out.raw


def encrypts(bits: int):
    return getattr(_crypto, "EVP_camellia_256_" + "cbc")()
