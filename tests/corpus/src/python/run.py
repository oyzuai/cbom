"""Runs everything that is planted, to know that it is right: every library has
to take these calls. It needs what `planted` imports."""

import os
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

sys.path.append(str(Path(__file__).parent / "project/src"))
import clean  # noqa: E402
from planted import derive, library, names, never, others, own  # noqa: E402

data = b"0" * 16
shared = bytes([11] * 22), bytes(range(13)), bytes(range(0xF0, 0xFA))
assert derive.hkdf(*shared, 42).hex().startswith("3cb25f25faacd57a90434f64d0362f2a")  # RFC 5869, A.1
assert len(derive.ConcatKDF(data).derive(data, 40)) == 40 and derive.pbkdf2(data, data)
own.hashes(data), own.passwords(data, data), own.connection()
library.encrypt(data), library.sign(data), library.exchange()
key = ec.generate_private_key(ec.SECP384R1())
pem = key.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption())
others.encrypt(data), others.passwords("secret"), others.token(pem.decode())
os.environ["DIGEST"] = "sha256"
names.digest(data), names.sign(data), names.chosen(data), names.Digest().old(data)
assert never.use(data) == data
clean.text([clean.new("a")])
print("all of it runs")
