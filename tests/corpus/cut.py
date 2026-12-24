"""Cuts the engine out of a program that Bun, Deno or Node made, which is all but
a few KB of its 100 MB. What is left is the beginning of the program, and the
scripts exactly as that tool has packed them, from the first mark to the last."""

import sys

kind, program, out = sys.argv[1:]
with open(program, "rb") as file:
    data = file.read()

if kind == "bun":
    end = data.rindex(b"\n---- Bun! ----\n")
    size = int.from_bytes(data[end - 32 : end - 24], "little")
    # The other mark is in Bun itself.
    parts = [data[data.index(b"\n---- Bun! ----\n") :][:16], data[end - 32 - size : end + 16]]
elif kind == "deno":
    end = data.rindex(b"d3n0l4nd") + 8
    parts = [data[data.rindex(b'd3n0l4nd', 0, data.rindex(b'{"argv":')) : end]]
else:
    fuse = data.index(b"NODE_SEA_FUSE_")
    blob = open(kind, "rb").read()
    assert blob in data
    parts = [data[fuse : fuse + 48], blob]

with open(out, "wb") as file:
    file.write(b"\0".join([data[:4096], *parts, bytes(64)]))
