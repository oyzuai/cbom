"""Same-run artifact exchange and a one-use recipient for private findings."""

import base64
import io
import json
import os
import subprocess
from time import monotonic, sleep
from urllib.error import HTTPError
from urllib.parse import urlsplit
from urllib.request import Request
from zipfile import ZipFile

from guard import API, Problem


ARTIFACT_LIMIT = 1_000_000


class GitHub(API):
    def post(self, path, data):
        request = Request(self.root + path, method="POST", data=json.dumps(data).encode(), headers={
            "Accept": "application/vnd.github+json",
            "Content-Type": "application/json",
            "Authorization": f"Bearer {self.token}",
            "X-GitHub-Api-Version": "2022-11-28",
        })
        try:
            with self.opener.open(request, timeout=20) as response:
                return json.load(response)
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


def openssl(args, data=b"", *, pem=None):
    if pem is None:
        return subprocess.run(["openssl", *args], input=data, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, check=True, timeout=20).stdout
    if not 1 <= len(pem) <= 4096:
        raise Problem("The review recipient was invalid.")
    read, write = os.pipe()
    try:
        with os.fdopen(write, "wb") as writer:
            writer.write(pem)
        return subprocess.run(["openssl", *args, f"/proc/self/fd/{read}"], input=data, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, check=True, timeout=20, pass_fds=(read,)).stdout
    finally:
        os.close(read)


def recipient():
    pem = openssl(["req", "-new", "-x509", "-newkey", "rsa:3072", "-noenc", "-days", "1",
                   "-subj", "/CN=cbom review", "-keyout", "/dev/stdout", "-out", "/dev/stdout"])
    start = pem.index(b"-----BEGIN CERTIFICATE-----")
    return pem[:start], pem[start:]


def seal(details, certificate):
    if not isinstance(certificate, str) or not certificate.startswith("-----BEGIN CERTIFICATE-----\n"):
        raise Problem("The review recipient was invalid.")
    sealed = openssl(["cms", "-encrypt", "-aes-256-gcm", "-binary", "-outform", "DER", "-recip"],
                     json.dumps(details).encode(), pem=certificate.encode("ascii"))
    return base64.b64encode(sealed).decode("ascii")


def unseal(sealed, key):
    decoded = base64.b64decode(sealed, validate=True)
    return json.loads(openssl(["cms", "-decrypt", "-binary", "-inform", "DER", "-inkey"], decoded, pem=key))
