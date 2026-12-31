"""Read signatures made locally by osslsigncode. No Windows file is run."""
import json
from pathlib import Path
import subprocess
import tempfile
import unittest

BUILT = Path(__file__).resolve().parents[1] / "tests/corpus/built"


def run(*args):
    return subprocess.run(args, check=True, capture_output=True, timeout=60).stdout


class Authenticode(unittest.TestCase):
    def test_single_and_nested_signers(self):
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            key, cert = folder / "key.pem", folder / "cert.pem"
            run("openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                "-subj", "/CN=CBOM-inventory-test", "-days", "1",
                "-addext", "extendedKeyUsage=codeSigning", "-keyout", key, "-out", cert)
            for sample, suffix in [("planted-7z.exe", ""), ("planted.msi", "/DigitalSignature")]:
                for hashes in [("sha1",), ("sha256",), ("sha1", "sha256")]:
                    with self.subTest(sample=sample, hashes=hashes):
                        source = BUILT / sample
                        expected = set()
                        for index, digest in enumerate(hashes):
                            target = folder / (digest + "-" + source.name)
                            if not target.exists():
                                run("osslsigncode", "sign", "-certs", cert, "-key", key,
                                    "-h", digest, *(["-nest"] if index else []),
                                    "-in", source, "-out", target)
                            source = target
                            name = {"sha1": "SHA-1", "sha256": "SHA-256"}[digest]
                            label = "Nested Authenticode file digest" if index else "Authenticode file digest"
                            signer = "PKCS #7 nested signer" if index else "PKCS #7 signer"
                            expected.update([(name, label), (name, signer), ("RSASSA-PKCS1", signer)])
                        report = json.loads(run("oyzu-cbom", "scan", "--format", "cyclonedx", source))
                        observed = set()
                        for component in report["components"]:
                            for place in component.get("evidence", {}).get("occurrences", []):
                                if place["location"].endswith("!/(signature)" + suffix):
                                    symbol = place.get("symbol", "")
                                    if symbol.endswith("file digest") or symbol.endswith("signer"):
                                        observed.add((component["name"], symbol))
                        self.assertEqual(expected, observed)
                        self.assertNotIn("PKCS #7 unsigned attributes that were not read", str(report))


if __name__ == "__main__":
    unittest.main()
