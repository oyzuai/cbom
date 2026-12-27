#!/usr/bin/env python3
"""Make byte fixtures with no compiler, or package locally compiled equivalents.

For OTP 27.3.4 with the Oyzu-provided Erlang tools on PATH, run from the root:
  mkdir -p .oyzu/beam-compiled
  erlc +deterministic -o .oyzu/beam-compiled tests/corpus/src/beam/cbom_planted.erl tests/corpus/src/beam/cbom_clean.erl
With Elixir 1.18.4 built for OTP 27 and the same Erlang tools on PATH, run:
  elixirc -o .oyzu/beam-compiled tests/corpus/src/beam/cbom_indirect.ex
  python3 tests/corpus/beam.py --compiled .oyzu/beam-compiled

The checked-in fixtures use the byte construction below. Running this script
without --compiled reproduces those bytes. Neither mode loads a BEAM file.
The compiler can lower constant apply and capture expressions to direct calls.
"""

import argparse
import gzip
import hashlib
import io
from pathlib import Path
import struct
import tarfile
import zipfile
import zlib


def words(*numbers):
    return struct.pack(f">{len(numbers)}I", *numbers)


def chunk(tag, data):
    return tag + words(len(data)) + data + bytes(-len(data) % 4)


def term(tag, value):
    assert 0 <= value < 16
    return bytes([value * 16 + tag])


def atom(value):
    return term(2, value)


def u(value):
    return term(0, value)


def x(value):
    return term(3, value)


def op(code, *args):
    return bytes([code]) + b"".join(args)


def etf_atom(name):
    return bytes([119, len(name)]) + name


def etf_list(*items):
    return b"l" + words(len(items)) + b"".join(items) + b"j"


def etf_pair(key, value):
    return b"h\x02" + etf_atom(key) + value


def etf_string(text):
    return b"k" + struct.pack(">H", len(text)) + text


def module(names, imports, functions, literal, *, last_opcode=78, modern_atoms=False, compressed=False):
    code = b""
    exports = b""
    for index, (function, arity, body) in enumerate(functions):
        label = 2 * index + 1
        code += op(1, term(5, label))
        code += op(2, atom(1), atom(function), u(arity))
        code += op(1, term(5, label + 1)) + body
        exports += words(function, arity, label + 1)
    if modern_atoms:
        def length(n):
            return u(n) if n < 16 else bytes([8 | (n >> 8) << 5, n & 255])
        atoms = words(2**32 - len(names)) + b"".join(length(len(n)) + n for n in names)
    else:
        atoms = words(len(names)) + b"".join(bytes([len(n)]) + n for n in names)
    literal_table = words(1, len(literal) + 1) + b"\x83" + literal
    if compressed:
        literal_table = words(len(literal_table)) + zlib.compress(literal_table)
    else:
        literal_table = words(0) + literal_table
    chunks = [
        chunk(b"AtU8", atoms),
        chunk(b"Code", words(16, 0, last_opcode, 2 * len(functions) + 1, len(functions)) + code + op(3)),
        chunk(b"StrT", b""),
        chunk(b"ImpT", words(len(imports)) + b"".join(words(*entry) for entry in imports)),
        chunk(b"ExpT", words(len(functions)) + exports),
        chunk(b"LitT", literal_table),
    ]
    form = b"BEAM" + b"".join(chunks)
    return b"FOR1" + words(len(form)) + form


def planted():
    names = [b"cbom_planted", b"digest", b"crypto", b"hash", b"sha256", b"connect", b"ssl"]
    digest = op(64, x(0), x(1)) + op(64, atom(5), x(0)) + op(78, u(2), u(0))
    connect = op(64, b"\x47" + u(0), x(1)) + op(78, u(2), u(1))
    tls = etf_list(
        etf_pair(b"verify", etf_atom(b"verify_none")),
        etf_pair(b"versions", etf_list(etf_atom(b"tlsv1.3"))),
        etf_pair(b"ciphers", etf_list(etf_string(b"TLS_AES_128_GCM_SHA256"))),
    )
    return module(names, [(3, 4, 2), (7, 6, 2)], [(2, 1, digest), (6, 1, connect)], tls)


def clean():
    names = [b"cbom_clean", b"value"]
    value = op(64, b"\x47" + u(0), x(0)) + op(19)
    atoms = [b"crypto", b"hash", b"sha256", b"verify_none"]
    literal = b"h\x04" + b"".join(map(etf_atom, atoms))
    return module(names, [], [(2, 0, value)], literal)


def indirect():
    names = [b"Elixir.CbomIndirect", b"through_apply", b"through_capture", b"crypto", b"hash",
             b"sha384", b"sha512", b"erlang", b"apply", b"safe"]
    apply = op(69, x(0), atom(0), x(2)) + op(69, atom(6), x(2), x(2))
    apply += op(64, atom(4), x(0)) + op(64, atom(5), x(1)) + op(78, u(3), u(0))
    capture = op(12, u(0), u(1)) + op(64, x(0), x(1)) + op(64, atom(7), x(0))
    capture += op(64, b"\x47" + u(0), x(2)) + op(178, atom(10), u(2), x(2))
    capture += op(18, u(0)) + op(19)
    export = b"q" + etf_atom(b"crypto") + etf_atom(b"hash") + b"a\x02"
    return module(names, [(8, 9, 3)], [(2, 1, apply), (3, 1, capture)], export,
                  last_opcode=178, modern_atoms=True, compressed=True)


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
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compiled", type=Path)
    args = parser.parse_args()
    here = Path(__file__).resolve().parent
    built = args.compiled or here / "built"
    if not args.compiled:
        (built / "cbom_planted.beam").write_bytes(planted())
        (built / "cbom_clean.beam").write_bytes(clean())
        (built / "Elixir.CbomIndirect.beam").write_bytes(indirect())
    beam = (built / "cbom_planted.beam").read_bytes()
    with zipfile.ZipFile(built / "cbom_planted.ez", "w") as archive:
        archive.writestr(zipfile.ZipInfo("cbom_planted-1.0/ebin/cbom_planted.beam"), beam)
    source = (here / "src/beam/cbom_planted.erl").read_bytes()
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
