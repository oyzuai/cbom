#!/usr/bin/env python3
"""Package the comparison fixtures without running any member."""

from gzip import compress
from hashlib import sha256
from io import BytesIO
import json
from pathlib import Path
import tarfile
from zipfile import ZipFile, ZipInfo


built = Path(__file__).parent / "built"
clean = "printf '%s\\n' input.txt\n"


def pack(name, scripts):
    with ZipFile(built / name, "w") as archive:
        for path, body in scripts.items():
            archive.writestr(ZipInfo(path), "#!/bin/sh\n" + body)


pack("compare-1.0.zip", {
    "keep.sh": "sha256sum input.txt\n",
    "gone.sh": "sha1sum input.txt\n",
    "missing.sh": "sha512sum input.txt\n",
})
pack("compare-2.0.zip", {
    "keep.sh": "\nsha256sum input.txt\n",
    "gone.sh": clean,
    "extra.sh": "sha256sum input.txt\nsha384sum input.txt\n",
})
pack("compare-clean.zip", {"keep.sh": clean, "gone.sh": clean, "missing.sh": clean})


def tar(files):
    stream = BytesIO()
    with tarfile.open(fileobj=stream, mode="w") as archive:
        for path, contents in files.items():
            member = tarfile.TarInfo(path)
            member.size = len(contents)
            archive.addfile(member, BytesIO(contents))
    return stream.getvalue()


def ar(files):
    return b"!<arch>\n" + b"".join(
        f"{path + '/':16}0           0     0     100644  {len(data):<10}`\n".encode()
        + data + b"\n" * (len(data) % 2) for path, data in files.items()
    )


def shell(command):
    return ("#!/bin/sh\n" + command + "\n").encode()


def image(layers, oci):
    blobs = {sha256(layer).hexdigest(): layer for layer in layers}
    config = json.dumps({"architecture": "amd64", "os": "linux", "rootfs": {
        "type": "layers", "diff_ids": ["sha256:" + digest for digest in blobs]
    }}).encode()
    config_digest = sha256(config).hexdigest()
    if not oci:
        layers = {digest + "/layer.tar": layer for digest, layer in blobs.items()}
        config_name = config_digest + ".json"
        manifest = json.dumps([{"Config": config_name, "Layers": list(layers)}]).encode()
        return tar({"manifest.json": manifest, config_name: config, **layers})

    def descriptor(kind, digest, data):
        return {"mediaType": "application/vnd.oci.image." + kind,
                "digest": "sha256:" + digest, "size": len(data)}

    manifest = json.dumps({"schemaVersion": 2,
        "config": descriptor("config.v1+json", config_digest, config),
        "layers": [descriptor("layer.v1.tar", digest, data) for digest, data in blobs.items()]
    }).encode()
    manifest_digest = sha256(manifest).hexdigest()
    index = json.dumps({"schemaVersion": 2, "manifests": [
        descriptor("manifest.v1+json", manifest_digest, manifest)
    ]}).encode()
    return tar({"index.json": index, "oci-layout": b'{"imageLayoutVersion":"1.0.0"}',
                **{"blobs/sha256/" + digest: data for digest, data in {
                    **blobs, config_digest: config, manifest_digest: manifest}.items()}})


built = built / "compare"
built.mkdir(exist_ok=True)
for version in (1, 2):
    common = shell("sha256sum input.txt" if version == 1 else "\nsha256sum input.txt")
    files = {"usr/bin/check.sh": common}
    control = tar({"control": f"Package: sample\nVersion: {version}.0-1\nArchitecture: all\n".encode()})
    (built / f"sample_{version}.0-1_all.deb").write_bytes(ar({
        "debian-binary": b"2.0\n", "control.tar.gz": compress(control, mtime=0),
        "data.tar.gz": compress(tar(files), mtime=0),
    }))
    pack(f"sample-{version}.0-py3-none-any.whl", {
        f"sample-{version}.0.dist-info/check.sh": "sha256sum input.txt",
        f"sample-{version}.0.egg-info/check.sh": "sha384sum input.txt",
    })
    pack(f"partial-{version}.0.zip", {"check.sh": (
        "sha1sum input.txt\n" if version == 1 else "sha512sum input.txt\n"
    ) + '. "$script"\n'})
    layers = [tar({**files, "usr/bin/twice.sh": shell("sha384sum input.txt")}),
              tar({"usr/bin/twice.sh": shell(f"# layer {version}\nsha384sum input.txt"),
                   "usr/bin/partial.sh": shell('. "$script"')})]
    for oci in (False, True):
        kind = "oci" if oci else "docker"
        (built / f"{kind}-{version}.tar").write_bytes(image(layers, oci))
