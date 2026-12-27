"""Make disposable test keys with OpenSSL 3.2.3 and OpenSSH 9.5p2."""

from pathlib import Path
from shutil import copyfile
from subprocess import DEVNULL, run
from tempfile import TemporaryDirectory
from zipfile import ZIP_DEFLATED, ZipFile


here = Path(__file__).resolve().parent

with TemporaryDirectory(dir=here) as temp:
    work = Path(temp)

    def make(*args):
        run(args, cwd=work, check=True, stdout=DEVNULL, stderr=DEVNULL)

    def public(name, key):
        make("openssl", "pkey", "-in", key, "-pubout", "-outform", "DER", "-out", name)

    make("ssh-keygen", "-t", "rsa", "-b", "2048", "-m", "PEM", "-N", "", "-C", "fixture",
         "-f", "a.key")
    make("openssl", "req", "-x509", "-key", "a.key", "-out", "a.crt", "-days", "3650",
         "-subj", "/CN=Key identity fixture")
    make("openssl", "genpkey", "-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048",
         "-out", "b.key")
    make("openssl", "pkey", "-in", "a.key", "-out", "a-copy.key")
    make("openssl", "pkey", "-in", "a.key", "-outform", "DER", "-out", "a-copy.der")
    public("a.spki.der", "a.key")
    (work / "a.key.pub").rename(work / "a.pub")

    make("openssl", "genpkey", "-algorithm", "ED25519", "-out", "ed.key")
    copyfile(work / "ed.key", work / "ed-copy.key")
    make("ssh-keygen", "-t", "ed25519", "-N", "x", "-C", "fixture", "-f", "ssh.key")

    make("openssl", "genpkey", "-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256",
         "-out", "ec.key")
    make("openssl", "ec", "-in", "ec.key", "-no_public", "-out", "ec-no-point.key")
    public("ec.spki.der", "ec.key")
    make("openssl", "genpkey", "-genparam", "-algorithm", "DSA", "-pkeyopt",
         "dsa_paramgen_bits:2048", "-out", "dsa-params.pem")
    make("openssl", "genpkey", "-paramfile", "dsa-params.pem", "-out", "dsa.key")
    public("dsa.spki.der", "dsa.key")
    make("openssl", "genpkey", "-algorithm", "DH", "-pkeyopt", "group:ffdhe2048",
         "-out", "dh.key")
    public("dh.spki.der", "dh.key")

    with ZipFile(here / "built/key-identity.zip", "w", ZIP_DEFLATED) as archive:
        for path in sorted(work.iterdir()):
            if path.name != "dsa-params.pem":
                archive.writestr(path.name, path.read_bytes())
    with ZipFile(here / "built/key-identity-clean.zip", "w") as archive:
        archive.writestr("readme.txt", "This is an ordinary text file.\n")
