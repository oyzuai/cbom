"""Writes installers for Windows whose own tools only run there: windows.py ROOT OUT
ARCHIVE CABINET, with a 7z archive and a cabinet that are packed already."""

import struct
import sys
from pathlib import Path

BLOCK = 32 << 10


def aligned(data: bytes, to: int = 512) -> bytes:
    return data + bytes(-len(data) % to)


def program(resource: bytes = b"") -> bytes:
    """The smallest that says it has one section, with this in it as CABINET."""
    base, section = 0x1000, b"\xc3".ljust(16, b"\0")
    folders = [(0, 0)] * 16
    if resource:
        name = "CABINET".encode("utf-16-le")
        level = lambda named, key, place: struct.pack("<12xHHII", named, 1 - named, key, place)
        table = level(0, 10, 1 << 31 | 24) + level(1, 1 << 31 | 88, 1 << 31 | 48)
        table += level(0, 1033, 72) + struct.pack("<IIII", base + 104, len(resource), 0, 0)
        table += struct.pack("<H", 7) + name
        section = table.ljust(104, b"\0") + resource
        folders[2] = (base, len(section))
    raw = aligned(section)
    options = struct.pack("<HBBIIIIIIIIIHHHHHHIIIIHHIIIIII", 0x10B, 14, 0, 512, 0, 0, base, base, base,
                          0x400000, 4096, 512, 6, 0, 0, 0, 6, 0, 0, base + aligned(section, 4096).__len__(),
                          512, 0, 3, 0, 1 << 20, 4096, 1 << 20, 4096, 0, 16)
    options += b"".join(struct.pack("<II", *folder) for folder in folders)
    head = b"MZ".ljust(60, b"\0") + struct.pack("<I", 64)
    head += b"PE\0\0" + struct.pack("<HHIIIHH", 0x14C, 1, 0, 0, 0, len(options), 0x102) + options
    head += struct.pack("<8sIIII12xI", b".rsrc", len(section), base, len(raw), 512, 0x60000020)
    return aligned(head) + raw


def lzx(files: dict[str, bytes]) -> bytes:
    """A cabinet in the form of LZX, with blocks that say they are not compressed."""
    data, entries = b"", b""
    for name, content in files.items():
        entries += struct.pack("<IIHHHH", len(content), len(data), 0, 0x5C21, 0, 0x20) + name.encode() + b"\0"
        data += content
    chunks = [data[at : at + BLOCK] for at in range(0, len(data), BLOCK)]
    blocks = b""
    for chunk in chunks:
        # No jumps to translate (only said once), then the kind of block and its size.
        first = "" if blocks else "0"
        bits = first + "011" + format(len(chunk), "024b")
        bits += "0" * (-len(bits) % 16)
        words = [int(bits[at : at + 16], 2) for at in range(0, len(bits), 16)]
        packed = struct.pack(f"<{len(words)}H", *words) + struct.pack("<III", 1, 1, 1)
        packed += chunk + bytes(len(chunk) % 2)
        blocks += struct.pack("<IHH", 0, len(packed), len(chunk)) + packed
    start = 36 + 8 + len(entries)
    folder = struct.pack("<IHH", start, len(chunks), 3 | 15 << 8)
    size = start + len(blocks)
    head = struct.pack("<4sIIIIIBBHHHHH", b"MSCF", 0, size, 0, 44, 0, 3, 1, 1, len(files), 0, 0, 0)
    return head + folder + entries + blocks


def main(root: Path, out: Path, archive: Path, cabinet: Path) -> None:
    files = {str(p.relative_to(root)).replace("/", "\\"): p for p in sorted(root.rglob("*"))}
    files = {name: p.read_bytes() for name, p in files.items() if p.is_file() and not p.is_symlink()}
    settings = b";!@Install@!UTF-8!\nRunProgram=\"setup.exe\"\n;!@InstallEnd@!"
    (out / "planted-7z.exe").write_bytes(program() + settings + archive.read_bytes())
    # One among the resources, as IExpress does it, and one behind the end, as WiX does.
    names = list(files)
    inside = lzx({name: files[name] for name in names[:1]})
    behind = cabinet.read_bytes()
    (out / "planted-cab.exe").write_bytes(program(inside) + behind)
    (out / "lzx.cab").write_bytes(lzx(files))


main(*map(Path, sys.argv[1:]))
