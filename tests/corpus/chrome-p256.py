"""Run with Python 3.12.10 and OpenSSL 3.2.3: python tests/corpus/chrome-p256.py."""

from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory


HERE = Path(__file__).resolve().parent
OUT = HERE / "built" / "chrome-p256"

CONFIG = """[ca]
default_ca = issuing
[issuing]
database = index
new_certs_dir = .
serial = serial
default_md = sha256
policy = subject
[subject]
commonName = supplied
[authority]
basicConstraints = critical,CA:TRUE,pathlen:1
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid:always
[server]
basicConstraints = critical,CA:FALSE
extendedKeyUsage = serverAuth
authorityKeyIdentifier = keyid:always
[server-with-issuer]
basicConstraints = critical,CA:FALSE
extendedKeyUsage = serverAuth
authorityKeyIdentifier = keyid:always,issuer:always
[code]
basicConstraints = critical,CA:FALSE
extendedKeyUsage = codeSigning
authorityKeyIdentifier = keyid:always
[mail]
basicConstraints = critical,CA:FALSE
extendedKeyUsage = emailProtection
authorityKeyIdentifier = keyid:always
[empty-identifier]
basicConstraints = critical,CA:FALSE
authorityKeyIdentifier = none
[rsa-inventory]
basicConstraints = critical,CA:FALSE
2.5.29.35 = DER:30:03:80:7F:01
[self]
basicConstraints = CA:FALSE
extendedKeyUsage = serverAuth
"""


def generate(work):
    def openssl(*args):
        subprocess.run(["openssl", *args], cwd=work, check=True)

    (work / "config.cnf").write_text(CONFIG, encoding="ascii")
    (work / "index").touch()
    (work / "index.attr").write_text("unique_subject = no\n", encoding="ascii")
    (work / "serial").write_text("0100\n", encoding="ascii")
    for name, subject, curve in [
        ("root", "shared.example", "prime256v1"),
        ("other", "shared.example", "secp256k1"),
        ("parent", "parent.example", "secp384r1"),
        ("site", "site.example", "prime256v1"),
        ("alternate", "alternate.example", "secp384r1"),
        ("clean", "clean.example", "secp384r1"),
        ("code", "code.example", "prime256v1"),
        ("mail", "mail.example", "prime256v1"),
        ("self", "self.example", "prime256v1"),
        ("empty-identifier", "empty-identifier.example", "prime256v1"),
        ("rsa-inventory", "rsa-inventory.example", None),
    ]:
        algorithm = (["EC", "-pkeyopt", f"ec_paramgen_curve:{curve}"] if curve
                     else ["RSA", "-pkeyopt", "rsa_keygen_bits:2048"])
        openssl("genpkey", "-algorithm", *algorithm, "-out", f"{name}.key")
        openssl("req", "-new", "-key", f"{name}.key", "-subj", f"/CN={subject}",
                "-out", f"{name}.csr")

    for name, request, issuer, usage in [
        ("root", "root", "root", "authority"),
        ("other", "other", "other", "authority"),
        ("parent", "parent", "parent", "authority"),
        ("cross", "root", "parent", "authority"),
        ("site", "site", "root", "server"),
        ("alternate", "alternate", "other", "server-with-issuer"),
        ("clean", "clean", "parent", "server"),
        ("code", "code", "root", "code"),
        ("mail", "mail", "root", "mail"),
        ("self", "self", "self", "self"),
        ("empty-identifier", "empty-identifier", "parent", "empty-identifier"),
        ("rsa-inventory", "rsa-inventory", "rsa-inventory", "rsa-inventory"),
    ]:
        signing = ["-selfsign"] if request == issuer else ["-cert", f"{issuer}.pem"]
        openssl("ca", "-batch", "-config", "config.cnf", "-notext", *signing,
                "-keyfile", f"{issuer}.key", "-in", f"{request}.csr", "-out", f"{name}.pem",
                "-extensions", usage, "-startdate", "20260101000000Z",
                "-enddate", "20300101000000Z")
        output = OUT / f"{name}.der"
        openssl("x509", "-in", f"{name}.pem", "-outform", "DER", "-out", str(output))
        if name == "empty-identifier":
            empty_identifier(output, work, openssl)


def empty_identifier(output, work, openssl):
    # OpenSSL's certificate commands omit an empty AKI. Add it and sign the
    # certificate body again with the issuer's temporary key.
    def take(data):
        size = data[1]
        start = 2
        if size >= 128:
            start += size & 127
            size = int.from_bytes(data[2:start], "big")
        end = start + size
        return data[:end], data[start:end], data[end:]

    def item(tag, data):
        size = len(data)
        width = (size.bit_length() + 7) // 8
        length = bytes([size]) if size < 128 else bytes([128 + width]) + size.to_bytes(width, "big")
        return bytes([tag]) + length + data

    _, body, _ = take(output.read_bytes())
    _, fields, rest = take(body)
    algorithm, _, _ = take(rest)
    tail = fields
    while tail[0] != 0xa3:
        _, _, tail = take(tail)
    _, wrapper, extra = take(tail)
    assert not extra
    _, extensions, extra = take(wrapper)
    assert not extra
    assert bytes.fromhex("0603551d23") not in extensions
    aki = bytes.fromhex("30090603551d2304023000")
    extensions = item(0xa3, item(0x30, extensions + aki))
    tbs = item(0x30, fields[:len(fields) - len(tail)] + extensions)
    (work / "tbs.der").write_bytes(tbs)
    openssl("dgst", "-sha256", "-sign", "parent.key", "-out", "signature.der", "tbs.der")
    signature = (work / "signature.der").read_bytes()
    output.write_bytes(item(0x30, tbs + algorithm + item(0x03, b"\0" + signature)))
    openssl("pkey", "-in", "parent.key", "-pubout", "-out", "issuer.pub")
    openssl("dgst", "-sha256", "-verify", "issuer.pub", "-signature", "signature.der", "tbs.der")


if __name__ == "__main__":
    OUT.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix="chrome-p256-", dir=HERE) as work:
        generate(Path(work))
