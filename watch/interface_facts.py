"""Extract public names only, from local copies of the pinned release metadata."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import zlib

OUTPUT = Path(__file__).with_name("interfaces")
DIGESTS = {
    "libsodium.so.23": "85e2e494494f4f50c4b6d2b4ae90e885da1bfdefd52c4cc5767fd10abff62505",
    "libssl.so.3": "9592038e92d1f41affcbb625334d0b6e788714c889104fa6d5b107cf9fd657f2",
    "libcrypto.so.3": "8ae56f0a9481280a68c19f59809cd242a07a91ad7142944d21a878221992244b",
    "bc.js": "5ab6e96da9d96cfff27ea204b322cd8e5bb2af426e4324df4975eed55de1d472",
    "java.js": "00657bb3ee38398c217f18ec4037e3ea4826ab2331f36811dd0b65d019ad1a69",
    "py.inv": "969442b94334c58f759e25ce7027a1e1419dccda42722f0202cfbeeba051867a",
}


def pinned(folder, name):
    path = folder / name
    if path.stat().st_size > 8 << 20:
        raise ValueError("oversize input")
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != DIGESTS[name]:
        raise ValueError(f"wrong release for {name}")
    return path


def types(path, roots):
    text = path.read_text(encoding="utf8")
    items, _ = json.JSONDecoder().raw_decode(text[text.index("["):])
    for item in items:
        package = item.get("p", "") + "."
        if package.startswith(roots):
            yield package + item["l"]


def python_names(path):
    data = path.read_bytes().split(b"\n", 4)[4]
    inventory = zlib.decompressobj()
    names = inventory.decompress(data, 4 << 20)
    if not inventory.eof:
        raise ValueError("oversize or incomplete inventory")
    for row in names.decode().splitlines():
        name, kind, *_ = row.split()
        if kind in {"py:class", "py:function", "py:method", "py:classmethod", "py:staticmethod"}:
            if name.startswith("cryptography."):
                yield name


def functions(paths):
    for path in paths:
        symbols = subprocess.check_output(["nm", "-D", "--defined-only", "-P", path],
                                          text=True, timeout=15)
        for symbol in symbols.splitlines():
            name, kind, *_ = symbol.split()
            if kind in {"T", "W"}:
                yield name.split("@")[0]


def save(key, items):
    names = sorted(set(items))
    if not names or any(not re.fullmatch(r"[A-Za-z_][\w.]{0,255}", s, re.ASCII) for s in names):
        raise ValueError(f"unexpected names for {key}")
    print(key, len(names))
    (OUTPUT / f"{key}.txt").write_bytes("".join(name + "\n" for name in names).encode())


if __name__ == "__main__":
    folder = Path(sys.argv[1])
    save("java", types(pinned(folder, "java.js"), ("java.security.", "javax.crypto.", "javax.net.ssl.")))
    save("bc", types(pinned(folder, "bc.js"), ("org.bouncycastle.crypto.", "org.bouncycastle.pqc.crypto.")))
    save("python", python_names(pinned(folder, "py.inv")))
    save("openssl", functions([pinned(folder, "libcrypto.so.3"), pinned(folder, "libssl.so.3")]))
    save("sodium", functions([pinned(folder, "libsodium.so.23")]))
