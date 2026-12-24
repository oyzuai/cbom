"""Writes an image as `docker save` does, with a base image, a layer of its own
and one that deletes a file: layers.py BASE APP DELETED OUT."""

import hashlib
import io
import json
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


def main(base: Path, app: Path, deleted: str, out: Path) -> None:
    def of(root: Path) -> bytes:
        return tar({str(p.relative_to(root)): p.read_bytes() for p in root.rglob("*") if p.is_file()})

    folder, _, name = deleted.rpartition("/")
    layers = [of(base), of(app), tar({f"{folder}/.wh.{name}": b""})]
    digests = [hashlib.sha256(layer).hexdigest() for layer in layers]
    steps = [
        ("ADD rootfs.tar.xz / # buildkit", False),
        ('CMD ["sh"]', True),
        ("COPY server /app/server # buildkit", False),
        (f"RUN /bin/sh -c rm /{deleted} # buildkit", False),
        ('ENTRYPOINT ["/app/server"]', True),
    ]
    config = {
        "architecture": "amd64",
        "os": "linux",
        "config": {"Entrypoint": ["/app/server"]},
        "rootfs": {"type": "layers", "diff_ids": [f"sha256:{digest}" for digest in digests]},
        "history": [{"created_by": made, "empty_layer": empty} for made, empty in steps],
    }
    paths = [f"{digest}/layer.tar" for digest in digests]
    text = json.dumps(config).encode()
    name = f"{hashlib.sha256(text).hexdigest()}.json"
    manifest = [{"Config": name, "RepoTags": ["planted:1"], "Layers": paths}]
    files = dict(zip(paths, layers, strict=True))
    files |= {name: text, "manifest.json": json.dumps(manifest).encode()}
    out.write_bytes(tar(files))


main(Path(sys.argv[1]), Path(sys.argv[2]), sys.argv[3], Path(sys.argv[4]))
