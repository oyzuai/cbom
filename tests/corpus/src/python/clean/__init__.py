"""A package that uses no cryptography. It names some: hashlib.sha256(), AES."""

import json
import random
from dataclasses import dataclass

NAMES = ["AES", "sha256", "RSA-2048"]


@dataclass
class Record:
    name: str
    sha256: str  # what someone else has computed

    def digest(self) -> str:
        return self.sha256


def new(name: str) -> Record:
    return Record(name, "0" * 64)


def text(records: list[Record]) -> str:
    random.shuffle(records)
    return json.dumps([record.digest() for record in records])
