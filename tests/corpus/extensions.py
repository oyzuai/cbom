"""Write extension and Lambda fixtures with Python's standard library."""

from io import BytesIO
from pathlib import Path
from struct import pack
from zipfile import ZipFile, ZipInfo

OUT = Path(__file__).with_name("built")


def archive(files):
    data = BytesIO()
    with ZipFile(data, "w") as bundle:
        for name, content in files.items():
            bundle.writestr(ZipInfo(name), content)
    return data.getvalue()


def der(tag, data):
    length = len(data)
    if length >= 128:
        encoded = length.to_bytes((length.bit_length() + 7) // 8, "big")
        return bytes([tag, 0x80 | len(encoded)]) + encoded + data
    return bytes([tag, length]) + data


def oid(data):
    return der(6, bytes.fromhex(data))


def sequence(*fields):
    return der(0x30, b"".join(fields))


def varint(number):
    if number < 128:
        return bytes([number])
    return bytes([0x80 | (number & 127)]) + varint(number >> 7)


def field(number, data):
    return varint(number * 8 + 2) + varint(len(data)) + data


# These fixtures describe signatures and public keys. The fixed signature bytes
# are placeholders because the scanner inventories signing metadata.
version = der(2, b"\x01")
rsa = sequence(oid("2a864886f70d010101"), der(5, b""))
modulus = der(2, b"\x00\xc7" + b"\x5a" * 254 + b"\x33")
rsa_key = sequence(rsa, der(3, b"\0" + sequence(modulus, der(2, b"\x01\0\x01"))))
ec = sequence(oid("2a8648ce3d0201"), oid("2a8648ce3d030107"))
point = bytes.fromhex(
    "046b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296"
    "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5"
)
ec_key = sequence(ec, der(3, b"\0" + point))
rsa_signature = bytes(256)
ec_signature = sequence(version, version)

manifest = '{"manifest_version":3,"name":"Planted extension","version":"1.0"}'
minified = 'const d=(e)=>globalThis.crypto.subtle.digest("SHA-256",e);'
clean = 'const d=(e)=>e.length;'
browser = archive({"manifest.json": manifest, "background.min.js": minified})
clean_browser = archive({"manifest.json": manifest, "background.min.js": clean})

crx2 = b"Cr24" + pack("<III", 2, len(rsa_key), len(rsa_signature)) + rsa_key + rsa_signature
signed_data = field(10000, field(1, bytes(16)))
proofs = field(2, field(1, rsa_key) + field(2, rsa_signature))
proofs += field(3, field(1, ec_key) + field(2, ec_signature))


def crx3(proofs, payload):
    header = proofs + signed_data
    return b"Cr24" + pack("<II", 3, len(header)) + header + payload


# Detached CMS SignedData, with a SHA-1 signer and a SHA-256 certificate.
sha1 = sequence(oid("2b0e03021a"))
rsa_sha256 = sequence(oid("2a864886f70d01010b"), der(5, b""))
subject = sequence(der(0x31, sequence(oid("550403"), der(12, b"Extension fixture"))))
validity = sequence(der(23, b"260101000000Z"), der(23, b"360101000000Z"))


def certificate(key):
    return sequence(
        sequence(version, rsa_sha256, subject, validity, subject, key),
        rsa_sha256,
        der(3, b"\0" + rsa_signature),
    )


signer = sequence(version, sequence(subject, version), sha1, rsa, der(4, rsa_signature))
cms = sequence(
    oid("2a864886f70d010702"),
    der(0xA0, sequence(version, der(0x31, sha1), sequence(oid("2a864886f70d010701")),
                       der(0xA0, certificate(rsa_key)), der(0x31, signer))),
)


def byte_string(content):
    return b"\x59" + pack(">H", len(content)) + content


# Tagged COSE_Sign with a detached payload and a certificate in the signer's kid.
protected = b"\xa2\x01\x26\x04" + byte_string(certificate(ec_key))
cose = bytes.fromhex("d8628440a0f68183") + byte_string(protected) + b"\xa0\x58\x40" + bytes(64)

xpi = {"manifest.json": manifest, "background.min.js": minified}
vsix = {
    "[Content_Types].xml": "<Types/>",
    "extension.vsixmanifest": "<PackageManifest/>",
    "extension/package.json": '{"name":"planted-extension","version":"1.0.0"}',
    "extension/out/main.min.js": minified,
}

fixtures = {
    "extension-v2.crx": crx2 + browser,
    "extension-v3.crx": crx3(proofs, browser),
    "extension-clean.crx": crx3(b"", clean_browser),
    "extension.xpi": archive({**xpi, "META-INF/mozilla.rsa": cms, "META-INF/cose.sig": cose}),
    "extension-clean.xpi": clean_browser,
    "extension.vsix": archive({**vsix, ".signature.p7s": cms}),
    "extension-clean.vsix": archive({**vsix, "extension/out/main.min.js": clean}),
    "lambda-function.zip": archive({"index.js": 'const c=require("node:crypto");exports.handler=(e)=>c.createHash("sha256").update(e).digest("hex");'}),
    "lambda-function-clean.zip": archive({"index.js": "exports.handler=(e)=>e.length;"}),
    "lambda-layer.zip": archive({"python/planted.py": "import hashlib\ndef digest(data):\n    return hashlib.sha512(data).digest()\n"}),
    "lambda-layer-clean.zip": archive({"python/planted.py": "def digest(data):\n    return len(data)\n"}),
}
for name, content in fixtures.items():
    (OUT / name).write_bytes(content)
