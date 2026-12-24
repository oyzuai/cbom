"""Writes a container image as an OCI archive: image.py ROOT OUT."""

import gzip
import hashlib
import io
import json
import subprocess
import sys
import tarfile
from pathlib import Path


def tar(files: dict[str, bytes]) -> bytes:
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w") as archive:
        for name, data in sorted(files.items()):
            entry = tarfile.TarInfo(name)
            entry.size, entry.mode = len(data), 0o755
            archive.addfile(entry, io.BytesIO(data))
    return out.getvalue()


def main(root: Path, out: Path) -> None:
    files = {str(p.relative_to(root)): p.read_bytes() for p in root.rglob("*") if p.is_file()}
    program = {name: data for name, data in files.items() if name.startswith("app/")}
    system = {name: data for name, data in files.items() if name not in program}
    blobs: dict[str, bytes] = {}

    def blob(data: bytes, kind: str) -> dict:
        digest = hashlib.sha256(data).hexdigest()
        blobs[f"blobs/sha256/{digest}"] = data
        return {
            "mediaType": f"application/vnd.oci.image.{kind}",
            "digest": f"sha256:{digest}",
            "size": len(data),
        }

    zstd = subprocess.run(
        ["node", str(Path(__file__).with_name("zstd.js"))],
        input=tar(program),
        capture_output=True,
        check=True,
    )
    layers = [
        blob(gzip.compress(tar(system), mtime=0), "layer.v1.tar+gzip"),
        blob(zstd.stdout, "layer.v1.tar+zstd"),
    ]
    config = {"architecture": "amd64", "os": "linux", "config": {"Entrypoint": ["/app/server"]}}
    manifest = {
        "schemaVersion": 2,
        "config": blob(json.dumps(config).encode(), "config.v1+json"),
        "layers": layers,
    }
    index = {"schemaVersion": 2, "manifests": [blob(json.dumps(manifest).encode(), "manifest.v1+json")]}
    blobs["index.json"] = json.dumps(index).encode()
    blobs["oci-layout"] = b'{"imageLayoutVersion":"1.0.0"}'
    out.write_bytes(tar(blobs))


main(Path(sys.argv[1]), Path(sys.argv[2]))
