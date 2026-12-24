"""The same questions, asked in the ways that hide them from a plain search."""

import hashlib
import hashlib as h
import hmac as _mac
import os
from functools import partial
from hashlib import *  # noqa: F403

from . import settings
from .settings import KINDS


class Digest:
    kind = "ripemd160"

    def __init__(self, name: str = "sha512_256"):
        self.name = name

    def of(self, data: bytes) -> bytes:
        return h.new(self.name, data).digest()

    def old(self, data: bytes) -> bytes:
        return getattr(hashlib, "new")(self.kind, data).digest()


def through(factory, data: bytes) -> bytes:
    return factory(data).digest()


def digest(data: bytes) -> list[bytes]:
    make = __import__("importlib").import_module("hashlib")
    return [
        h.new(settings.DIGEST, data).digest(),
        hashlib.new(KINDS["short"], data).digest(),
        through(sha1, data),  # noqa: F405
        getattr(make, "sha3" + "_" + str(512))(data).digest(),
        Digest().of(data),
    ]


def sign(data: bytes) -> bytes:
    mac = partial(_mac.new, b"key")
    return mac(data, "md5").digest()


def chosen(data: bytes) -> bytes:
    return hashlib.new(os.environ["DIGEST"], data).digest()
