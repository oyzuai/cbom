"""Writes what no common tool makes alone: disk.py mbr|gpt OUT PART..., which divides
a disk, disk.py elf OUT, a program that a file system can be put behind, and
disk.py attributes FOLDER CERTIFICATE, which gives the files there attributes."""

import os
import struct
import sys
import zlib
from pathlib import Path

SECTOR = 512
START = 2048 * SECTOR


def lay(images: list[bytes], gap: int) -> tuple[bytearray, list[tuple[int, int]]]:
    disk, places = bytearray(START), []
    for image in images:
        disk += bytes(gap)
        places.append((len(disk) // SECTOR, len(image) // SECTOR))
        disk += image
    return disk, places


def table(entries: list[tuple[int, int, int]]) -> bytes:
    rows = [struct.pack("<4xB3xII", *entry) for entry in entries]
    return b"".join(rows).ljust(64, b"\0") + b"\x55\xaa"


def mbr(images: list[bytes]) -> bytes:
    """The first is a part of its own, the others are a chain in the second."""
    disk, places = lay(images, SECTOR)
    first, *others = places
    begin = others[0][0] - 1
    end = len(disk) // SECTOR
    disk[446:512] = table([(0x83, *first), (0x05, begin, end - begin)])
    for index, (start, size) in enumerate(others):
        rows = [(0x83, 1, size)]
        if index + 1 < len(others):
            following = others[index + 1]
            rows.append((0x05, following[0] - 1 - begin, following[1] + 1))
        at = (start - 1) * SECTOR
        disk[at + 446 : at + 512] = table(rows)
    return bytes(disk)


def gpt(images: list[bytes]) -> bytes:
    disk, places = lay(images, 0)
    kind, rows = bytes(range(16)), b""
    for index, (start, size) in enumerate(places):
        rows += struct.pack("<16s16sQQQ72x", kind, bytes([index + 1] * 16), start, start + size - 1, 0)
    rows = rows.ljust(128 * 128, b"\0")
    last = len(disk) // SECTOR
    fields = (b"EFI PART", 0x10000, 92, 0, 0, 1, last, 34, last - 1, kind, 2, 128, 128, zlib.crc32(rows))
    head = struct.pack("<8sIIIIQQQQ16sQIII", *fields)
    head = head[:16] + struct.pack("<I", zlib.crc32(head)) + head[20:]
    disk[446:512] = table([(0xEE, 1, last)])
    disk[512 : 512 + len(head)] = head
    disk[1024 : 1024 + len(rows)] = rows
    return bytes(disk)


def elf() -> bytes:
    """As small as one can be, with the mark of an AppImage and a table of sections."""
    names = b"\0.shstrtab\0".ljust(16, b"\0")
    start = b"\x7fELF\x02\x01\x01\0AI\x02".ljust(16, b"\0")
    head = start + struct.pack("<HHIQQQIHHHHHH", 2, 62, 1, 0, 0, 64 + len(names), 0, 64, 0, 0, 64, 2, 1)
    return head + names + bytes(64) + struct.pack("<IIQQQQIIQQ", 1, 3, 0, 0, 64, 11, 0, 0, 1, 0)


def attributes(folder: Path, certificate: bytes) -> None:
    """One value is there twice, which SquashFS keeps in one place."""
    file = folder / "lib/a.txt"
    for path, name, value in [
        (folder / "lib", "user.cert", certificate),
        (folder / "lib/link", "trusted.cert", certificate),
        (file, "trusted.cert", certificate),
        (file, "security.ima", b"\3\2\4" + bytes(128)),
        (file, "security.evm", b"\2" + bytes(20)),
        (file, "security.capability", struct.pack("<IIIII", 0x02000001, 0x400, 0, 0, 0)),
    ]:
        os.setxattr(path, name, value, follow_symlinks=False)


def shared(image: Path) -> None:
    """Give every file of an ext4 image with blocks of 64 KiB the same long attribute."""
    data, block = bytearray(image.read_bytes()), 65536
    per_group = struct.unpack_from("<I", data, 1024 + 40)[0]
    value = b"q" * 65000
    entry = struct.pack("<BBHIII", 1, 1, block - len(value), 0, len(value), 0) + b"v"
    last = len(data) // block - 1
    assert not any(data[last * block :])
    head = struct.pack("<IIII", 0xEA020000, 1024, 1, 0).ljust(32, b"\0") + entry
    data[last * block :] = head.ljust(block - len(value), b"\0") + value
    for number in range(11, struct.unpack_from("<I", data, 1024)[0]):
        table = struct.unpack_from("<I", data, block + number // per_group * 32 + 8)[0]
        at = table * block + number % per_group * 128
        if struct.unpack_from("<H", data, at)[0] & 0xF000 == 0x8000:
            struct.pack_into("<I", data, at + 104, last)
    image.write_bytes(data)


def main(kind: str, out: str, *parts: str) -> None:
    if kind == "attributes":
        attributes(Path(out), Path(parts[0]).read_bytes())
        return
    if kind == "shared":
        shared(Path(out))
        return
    images = [Path(part).read_bytes() for part in parts]
    Path(out).write_bytes({"mbr": mbr, "gpt": gpt}[kind](images) if images else elf())


main(*sys.argv[1:])
