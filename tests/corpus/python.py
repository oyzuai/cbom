"""Packs the Python programs in every shape that they are shipped in. Two runs
give the same bytes, as long as the same Python makes the compiled files."""

import gzip
import importlib.util
import io
import marshal
import sys
import tarfile
import zipfile
from pathlib import Path

here, out = Path(sys.argv[1]), Path(sys.argv[2])
METADATA = "Metadata-Version: 2.1\nName: {}\nVersion: 1.0.0\n"
NEEDS = "argon2-cffi", "bcrypt", "cryptography", "pycryptodome", "PyJWT", "PyNaCl"
WHEEL = "Wheel-Version: 1.0\nGenerator: corpus\nRoot-Is-Purelib: true\nTag: py3-none-any\n"


def files(folder: str) -> dict[str, bytes]:
    root = here / folder
    found = (path for path in sorted(root.rglob("*")) if path.is_file())
    return {
        str(path.relative_to(root)): path.read_bytes()
        for path in found
        if "__pycache__" not in path.parts
    }


def compiled(source: bytes, name: str) -> bytes:
    """What Python writes when it is told to go by the digest of the source."""
    code = compile(source, name, "exec", dont_inherit=True, optimize=0)
    kind = (0b11).to_bytes(4, "little")
    return importlib.util.MAGIC_NUMBER + kind + importlib.util.source_hash(source) + marshal.dumps(code)


def metadata(name: str, needs: tuple[str, ...] = ()) -> bytes:
    lines = "".join(f"Requires-Dist: {need}\n" for need in needs)
    return (METADATA.format(name) + lines + "\nAbout hashlib, AES and RSA.\n").encode()


def wheel(name: str, package: dict[str, bytes], needs: tuple[str, ...] = ()) -> None:
    about = f"{name}-1.0.0.dist-info"
    everything = {f"{name}/{path}": data for path, data in package.items()} | {
        f"{about}/METADATA": metadata(name, needs),
        f"{about}/WHEEL": WHEEL.encode(),
        f"{about}/top_level.txt": f"{name}\n".encode(),
    }
    record = "".join(f"{path},sha256=0,{len(data)}\n" for path, data in everything.items())
    everything[f"{about}/RECORD"] = record.encode()
    (out / f"{name}-1.0.0-py3-none-any.whl").write_bytes(archive(everything))


def archive(content: dict[str, bytes]) -> bytes:
    file = io.BytesIO()
    with zipfile.ZipFile(file, "w", zipfile.ZIP_DEFLATED) as made:
        for path, data in content.items():
            info = zipfile.ZipInfo(path)
            info.compress_type = zipfile.ZIP_DEFLATED
            made.writestr(info, data)
    return file.getvalue()


def tarball(target: Path, content: dict[str, bytes]) -> None:
    file = io.BytesIO()
    with tarfile.open(fileobj=file, mode="w", format=tarfile.PAX_FORMAT) as made:
        for path, data in content.items():
            info = tarfile.TarInfo(path)
            info.size = len(data)
            made.addfile(info, io.BytesIO(data))
    target.write_bytes(gzip.compress(file.getvalue(), mtime=0))


planted = files("project/src/planted")
wheel("planted", planted, NEEDS)
wheel("clean", files("clean"))
wheel("compiled", {"__init__.pyc": compiled(b"import hashlib\nhashlib.md5()\n", "compiled")})

project = {f"planted-1.0.0/{path}": data for path, data in files("project").items()}
about = metadata("planted", NEEDS)
project["planted-1.0.0/PKG-INFO"] = project["planted-1.0.0/src/planted.egg-info/PKG-INFO"] = about
tarball(out / "planted-1.0.0.tar.gz", project)

# One file that Python runs, with a line for the shell before the zip.
app = files("app")
single = {"__main__.py": app["main.py"], "helper.py": app["helper.py"]}
(out / "app.pyz").write_bytes(b"#!/usr/bin/env python3\n" + archive(single))

# A folder with the packages that were installed for it, as in an image.
packages = "app/venv/lib/python3.13/site-packages"
installed = {"app/main.py": app["main.py"], f"{packages}/helper.py": app["helper.py"]}
cached = compiled(app["helper.py"], "helper.py")
installed[f"{packages}/__pycache__/helper.cpython-{sys.version_info[0]}{sys.version_info[1]}.pyc"] = cached
installed[f"{packages}/helper-1.0.0.dist-info/METADATA"] = metadata("helper")
tarball(out / "python-app.tar.gz", installed)

(out / "notebook.ipynb").write_bytes((here / "notebook.ipynb").read_bytes())
