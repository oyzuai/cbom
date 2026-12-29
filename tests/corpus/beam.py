#!/usr/bin/env python3
"""Package the compiler-built BEAM fixtures without loading any BEAM code.

The checked-in inputs were made with Erlang/OTP 25.3.2.8 (compiler 8.2.6.3)
and Elixir 1.14.0 built for OTP 25. To recreate them with those Oyzu tools,
run from the repository root (embedded source paths depend on the checkout):

  src="$PWD/tests/corpus/src/beam"
  out="$PWD/tests/corpus/built"
  erlc -o "$out" "$src/cbom_planted.erl" "$src/cbom_clean.erl"
  erlc +debug_info -o "$out" "$src/old.erl" "$src/cur.erl" "$src/plain.erl"
  elixirc -o "$out" "$src/cbom_indirect.ex"
  python3 -I tests/corpus/beam.py

With the BEAM files already present, only the last command is needed.
"""

import gzip
import hashlib
import io
from pathlib import Path
import tarfile
import zipfile


def tar(files):
    output = io.BytesIO()
    with tarfile.open(fileobj=output, mode="w", format=tarfile.USTAR_FORMAT) as archive:
        for name, data in files:
            entry = tarfile.TarInfo(name)
            entry.mode = 0o644
            entry.size = len(data)
            archive.addfile(entry, io.BytesIO(data))
    return output.getvalue()


def main():
    here = Path(__file__).resolve().parent
    built = here / "built"
    beam = (built / "cbom_planted.beam").read_bytes()
    with zipfile.ZipFile(built / "cbom_planted.ez", "w") as archive:
        archive.writestr(zipfile.ZipInfo("cbom_planted-1.0/ebin/cbom_planted.beam"), beam)
    source = (here / "src/beam/cbom_planted.erl").read_bytes()
    (built / "cbom_planted.erl").write_bytes(source)
    (built / "cbom_indirect.ex").write_bytes((here / "src/beam/cbom_indirect.ex").read_bytes())
    version = b"3"
    metadata = b'{<<"name">>,<<"cbom_planted">>}.\n{<<"version">>,<<"1.0.0">>}.\n'
    output = io.BytesIO()
    with gzip.GzipFile(fileobj=output, mode="wb", mtime=0) as stream:
        stream.write(tar([("ebin/cbom_planted.beam", beam), ("src/cbom_planted.erl", source)]))
    contents = output.getvalue()
    checksum = hashlib.sha256(version + metadata + contents).hexdigest().upper().encode()
    (built / "cbom_planted-hex.tar").write_bytes(tar([
        ("VERSION", version), ("CHECKSUM", checksum), ("metadata.config", metadata), ("contents.tar.gz", contents),
    ]))


if __name__ == "__main__":
    main()
