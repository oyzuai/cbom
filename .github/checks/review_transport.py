"""Same-run artifact exchange and a one-use recipient for private findings."""

import base64
import io
import json
import os
from pathlib import Path
import re
import subprocess
from time import monotonic, sleep
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import Request
from zipfile import ZipFile

from guard import API, Problem
from review_format import ALERT_BYTES, REVIEW_BYTES, json_bytes, reply_value


ARTIFACT_LIMIT = 1_000_000
BEGIN_ALERTS = "-----BEGIN CBOM AI REVIEW ALERTS-----"
END_ALERTS = "-----END CBOM AI REVIEW ALERTS-----"
CMS_OVERHEAD = 8192
ALERT_FRAME_BYTES = ALERT_BYTES + CMS_OVERHEAD
OAEP = ("-keyopt", "rsa_padding_mode:oaep", "-keyopt", "rsa_oaep_md:sha256")


def refusal(error):
    """GitHub's own short reason. The log is public, so anything that isn't plain words stays out."""
    try:
        with error:
            message = json.loads(error.read(10_000))["message"]
        return f" It says: {message}" if re.fullmatch(r"[A-Za-z0-9 .,'-]{1,200}", message) else ""
    except (OSError, ValueError, KeyError, TypeError):
        return ""


class GitHub(API):
    def post(self, path, data):
        return self.write("POST", path, data)

    def patch(self, path, data):
        return self.write("PATCH", path, data)

    def write(self, method, path, data):
        request = Request(self.root + path, method=method, data=json.dumps(data).encode(), headers={
            "Accept": "application/vnd.github+json",
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self.token}",
            "X-GitHub-Api-Version": "2022-11-28",
        })
        try:
            with self.opener.open(request, timeout=20) as response:
                return json.load(response)
        except HTTPError as error:
            said = refusal(error) if method == "PATCH" else ""
            raise Problem(f"GitHub did not accept the review result (HTTP {error.code}).{said}") from None
        except (OSError, ValueError):
            raise Problem("GitHub did not accept the review result.") from None

    def artifact_json(self, artifact, filename):
        path = f"actions/artifacts/{int(artifact['id'])}/zip"
        request = Request(self.root + path, headers={"Authorization": f"Bearer {self.token}"})
        try:
            response = self.opener.open(request, timeout=20)
        except HTTPError as error:
            try:
                url = error.headers.get("Location", "")
                if error.code != 302 or urlsplit(url).scheme != "https":
                    raise Problem("GitHub could not download a review artifact.") from None
            finally:
                error.close()
            # The storage URL signs the download. The repository token stays at the API.
            response = self.opener.open(Request(url), timeout=20)
        with response:
            data = response.read(ARTIFACT_LIMIT + 1)
        if len(data) > ARTIFACT_LIMIT:
            raise Problem("A review artifact was too large.")
        with ZipFile(io.BytesIO(data)) as archive:
            if archive.namelist() != [filename] or archive.getinfo(filename).file_size > ARTIFACT_LIMIT:
                raise Problem("A review artifact had the wrong files.")
            with archive.open(filename) as file:
                return json.load(file)

    def run_artifact(self, run_id, name, filename, *, wait=0, interval=4):
        deadline = monotonic() + wait
        while True:
            path = f"actions/runs/{int(run_id)}/artifacts"
            matches = [item for page in self.pages(path, name=name) for item in page["artifacts"]
                       if not item["expired"] and item["name"] == name]
            if len(matches) > 1:
                raise Problem("Multiple copies of a review artifact were found.")
            if matches:
                return self.artifact_json(matches[0], filename)
            remaining = deadline - monotonic()
            if remaining <= 0:
                return None
            sleep(min(interval, remaining))


def openssl(args, data=b"", *, pem=None, options=()):
    if pem is None:
        return subprocess.run(["openssl", *args], input=data, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, check=True, timeout=20).stdout
    if not 1 <= len(pem) <= 4096:
        raise Problem("The review recipient was invalid.")
    read, write = os.pipe()
    try:
        with os.fdopen(write, "wb") as writer:
            writer.write(pem)
        return subprocess.run(["openssl", *args, f"/proc/self/fd/{read}", *options], input=data, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, check=True, timeout=20, pass_fds=(read,)).stdout
    finally:
        os.close(read)


def recipient(folder=None):
    args = ["req", "-new", "-x509", "-newkey", "rsa:3072", "-noenc", "-days", "1", "-subj", "/CN=cbom review"]
    if folder is not None:
        key = folder / "key.pem"
        certificate = folder / "certificate.pem"
        openssl([*args, "-keyout", str(key), "-out", str(certificate)])
        return key, certificate.read_bytes()
    pem = openssl([*args, "-keyout", "/dev/stdout", "-out", "/dev/stdout"])
    start = pem.index(b"-----BEGIN CERTIFICATE-----")
    return pem[:start], pem[start:]


def alert_certificate(value):
    data = value.strip().encode("ascii")
    if len(data) > 5464:  # Base64 of a 4096-byte PEM.
        raise Problem("The review recipient was invalid.")
    if not data.startswith(b"-----BEGIN CERTIFICATE-----"):
        data = base64.b64decode(data, validate=True)
    if not 1 <= len(data) <= 4096:
        raise Problem("The review recipient was invalid.")
    data = data.replace(b"\r\n", b"\n")
    if not re.fullmatch(rb"-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+/=\n]+\n-----END CERTIFICATE-----\n?", data):
        raise Problem("The review recipient was invalid.")
    public_key = openssl(["x509", "-noout", "-pubkey"], data.rstrip(b"\n") + b"\n")
    info = openssl(["rsa", "-pubin", "-noout", "-text"], public_key)
    if not re.match(rb"(?:RSA )?Public-Key: \(3072 bit\)\r?\n", info):
        raise Problem("The review recipient was invalid.")
    return data


def seal_bytes(data, certificate):
    return openssl(["cms", "-encrypt", "-aes-256-gcm", "-binary", "-outform", "DER", "-recip"],
                   data, pem=certificate, options=OAEP)


def unseal_bytes(data, key):
    # The CMS parameters tell OpenSSL how to decrypt. Accept only this envelope's algorithms.
    info = openssl(["cms", "-cmsout", "-inform", "DER", "-noout", "-print", "-nameopt", "RFC2253"], data)
    if (not re.search(rb"(?m)^ +contentType: id-smime-ct-authEnvelopedData ", info)
            or re.findall(rb"(?m)^ +algorithm: (\S+)", info) != [b"rsaesOaep", b"aes-256-gcm"]
            or not re.search(rb"(?m)^.*\bOBJECT\s+:sha256\r?$", info)):
        raise Problem("The review envelope was invalid.")
    args = ["cms", "-decrypt", "-binary", "-inform", "DER", "-inkey"]
    if isinstance(key, Path):
        return openssl([*args, str(key)], data)
    return openssl(args, data, pem=key)


def seal(details, certificate):
    if not isinstance(certificate, str) or not certificate.startswith("-----BEGIN CERTIFICATE-----\n"):
        raise Problem("The review recipient was invalid.")
    data = json_bytes(details)
    if len(data) > REVIEW_BYTES:
        raise Problem("The review answer was too large.")
    sealed = seal_bytes(data.ljust(REVIEW_BYTES), certificate.encode("ascii"))
    return base64.b64encode(sealed).decode("ascii")


def unseal(sealed, key):
    return json.loads(unseal_bytes(base64.b64decode(sealed, validate=True), key))


def alert_log(pull, head, alerts, certificate, *, other=()):
    data = json_bytes(reply_value(pull, head, alerts, other))
    if len(data) > ALERT_BYTES:
        raise Problem("The review answer was too large.")
    locked = seal_bytes(data.ljust(ALERT_BYTES), certificate)
    # CMS headers depend on the certificate's issuer and serial number.
    frame = len(locked).to_bytes(4, "big") + locked
    if len(frame) > ALERT_FRAME_BYTES:
        raise Problem("The review answer was too large.")
    encoded = base64.b64encode(frame.ljust(ALERT_FRAME_BYTES, b"\0")).decode("ascii")
    lines = (encoded[i:i + 76] for i in range(0, len(encoded), 76))
    return "\n".join((BEGIN_ALERTS, *lines, END_ALERTS, ""))
