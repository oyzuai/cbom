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
    ]:
        openssl("genpkey", "-algorithm", "EC", "-pkeyopt", f"ec_paramgen_curve:{curve}",
                "-out", f"{name}.key")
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
        ("self", "self", "self", "server"),
    ]:
        signing = ["-selfsign"] if request == issuer else ["-cert", f"{issuer}.pem"]
        if name == "self":
            # There is no issuing CA or authority key identifier on this certificate.
            config = CONFIG.replace("[code]", "[self]\nbasicConstraints = CA:FALSE\n"
                                    "extendedKeyUsage = serverAuth\n[code]")
            (work / "config.cnf").write_text(config, encoding="ascii")
            usage = "self"
        openssl("ca", "-batch", "-config", "config.cnf", "-notext", *signing,
                "-keyfile", f"{issuer}.key", "-in", f"{request}.csr", "-out", f"{name}.pem",
                "-extensions", usage, "-startdate", "20260101000000Z",
                "-enddate", "20300101000000Z")
        openssl("x509", "-in", f"{name}.pem", "-outform", "DER", "-out", str(OUT / f"{name}.der"))


if __name__ == "__main__":
    OUT.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(prefix="chrome-p256-", dir=HERE) as work:
        generate(Path(work))
