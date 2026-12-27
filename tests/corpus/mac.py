"""Writes installers and disk images of macOS, whose own tools only run there:
mac.py ROOT OUT IMAGES. It needs lzfse, and nothing else that isn't Python's own.

The file systems have what is needed to read them, and nothing to write to them."""

import base64
import bz2
import gzip
import lzma
import plistlib
import struct
import subprocess
import sys
import zlib
from pathlib import Path

SECTOR = 512
CHUNK = 64 << 10


def aligned(data: bytes, to: int) -> bytes:
    return data + bytes(-len(data) % to)


# How Apple compresses.


def lzfse(data: bytes) -> bytes:
    return subprocess.run(["lzfse", "-encode"], input=data, stdout=subprocess.PIPE, check=True).stdout


def matches(data: bytes, most: int, far: int):
    """Pieces of (bytes as they are, distance, count), found in the simplest way."""
    seen, at, start = {}, 0, 0
    while at < len(data):
        key = data[at : at + 4]
        before = seen.get(key) if len(key) == 4 else None
        seen[key] = at
        if before is None or at - before > far:
            at += 1
            continue
        count = 4
        while count < most and at + count < len(data) and data[before + count] == data[at + count]:
            count += 1
        yield data[start:at], at - before, count
        at += count
        start = at
    yield data[start:], 0, 0


def lzvn(data: bytes) -> bytes:
    out = b""
    for plain, distance, count in matches(data, 271, 0xFFFF):
        for at in range(0, len(plain), 271):
            piece = plain[at : at + 271]
            out += bytes([0xE0, len(piece) - 16]) if len(piece) > 15 else bytes([0xE0 | len(piece)])
            out += piece
        if count:
            first = min(count, 10)
            out += struct.pack("<BH", (first - 3) << 3 | 7, distance)
            if count - first > 15:
                out += bytes([0xF0, count - first - 16])
            elif count > first:
                out += bytes([0xF0 | count - first])
    return out + b"\x06" + bytes(7)


def adc(data: bytes) -> bytes:
    out = b""
    for plain, distance, count in matches(data, 67, 0xFFFF):
        for at in range(0, len(plain), 128):
            piece = plain[at : at + 128]
            out += bytes([0x80 | len(piece) - 1]) + piece
        if count:
            out += struct.pack(">BH", 0x40 | count - 4, distance - 1)
    return out


# How a file is compressed that has its bytes in an attribute or in its second fork.


def packed(data: bytes, how: str) -> tuple[bytes, bytes]:
    kind = {"zlib": 3, "lzvn": 7, "lzfse": 11}[how]
    pack = {"zlib": zlib.compress, "lzvn": lzvn, "lzfse": lzfse}[how]
    # The first block of all is kept as it is.
    plain = {"zlib": b"\xff", "lzvn": b"\x06", "lzfse": b"\xff"}[how]
    if len(data) < 2000:
        return struct.pack("<4sIQ", b"fpmc", kind, len(data)) + pack(data), b""
    pieces = [data[at : at + CHUNK] for at in range(0, len(data), CHUNK)]
    pieces = [pack(piece) for piece in pieces] if how != "zlib" else [plain + pieces[0]] + [
        pack(piece) for piece in pieces[1:]
    ]
    if how == "zlib":
        place = 4 + 8 * len(pieces)
        table = struct.pack("<I", len(pieces))
        for piece in pieces:
            table += struct.pack("<II", place, len(piece))
            place += len(piece)
        inner = table + b"".join(pieces)
        fork = struct.pack(">IIII", 256, 260 + len(inner), 4 + len(inner), 50).ljust(256, b"\0")
        fork += struct.pack(">I", len(inner)) + inner + bytes(50)
    else:
        place = 4 * (len(pieces) + 1)
        table = struct.pack("<I", place)
        for piece in pieces:
            place += len(piece)
            table += struct.pack("<I", place)
        fork = table + b"".join(pieces)
    return struct.pack("<4sIQ", b"fpmc", kind + 1, len(data)), fork


def tree_of(files: dict[str, bytes]) -> list[tuple[int, int, str, bytes | None]]:
    """(folder, number, name, contents) of everything, from the top on."""
    numbers, rows, following = {"": 2}, [], 20
    for path, content in files.items():
        parts = path.split("/")
        for depth in range(1, len(parts)):
            folder = "/".join(parts[:depth])
            if folder not in numbers:
                numbers[folder] = following
                rows.append((numbers["/".join(parts[: depth - 1])], following, parts[depth - 1], None))
                following += 1
        rows.append((numbers["/".join(parts[:-1])], following, parts[-1], content))
        following += 1
    return rows


# HFS+.


def hfs(
    files: dict[str, bytes],
    how: str = "",
    block: int = 4096,
    scatter: bool = False,
    leads: bytes = b"etc/ssl",
    attached: dict[str, dict[str, bytes]] = {},
    behind: bytes = b"",
) -> bytes:
    """`attached` are the extended attributes by the names of the files, and `behind` is
    put behind what is in the second fork of each compressed file."""
    node = 4096
    blocks = [bytes(block)] * (4096 // block)
    longer: list[bytes] = []

    def store(data: bytes, number: int = 0, kind: int = 0) -> bytes:
        """The description of a fork, once its bytes are on the disk."""
        pieces = [data[at : at + block].ljust(block, b"\0") for at in range(0, len(data), block)]
        places = []
        for piece in pieces:
            places.append([len(blocks), 1])
            blocks.append(piece)
            if scatter and number > 15:
                blocks.append(b"\xaa" * block)
            elif len(places) > 1:
                places.pop()
                places[-1][1] += 1
        rows = [struct.pack(">II", *place) for place in places]
        for at in range(8, len(rows), 8):
            key = struct.pack(">HBxII", 10, kind, number, at)
            longer.append(key + b"".join(rows[at : at + 8]).ljust(64, b"\0"))
        return struct.pack(">QII", len(data), 0, len(pieces)) + b"".join(rows[:8]).ljust(64, b"\0")

    def btree(records: list[bytes], longest: int) -> bytes:
        leaves, now, size = [], [], 16
        for record in records:
            record = aligned(record, 2)
            if size + len(record) + 2 > node:
                leaves.append(now)
                now, size = [], 16
            now.append(record)
            size += len(record) + 2
        if now:
            leaves.append(now)

        def one(entries, following, kind, height, before=0):
            head, places = struct.pack(">IIbBHH", following, before, kind, height, len(entries), 0), []
            for entry in entries:
                places.append(len(head))
                head += entry
            places.append(len(head))
            table = b"".join(struct.pack(">H", place) for place in reversed(places))
            return head.ljust(node - len(table), b"\0") + table

        nodes = [
            one(leaf, index + 2 if index + 1 < len(leaves) else 0, -1, 1, index)
            for index, leaf in enumerate(leaves)
        ]
        root = 1 if leaves else 0
        if len(leaves) > 1:
            keys = [leaf[0][: 2 + struct.unpack(">H", leaf[0][:2])[0]] for leaf in leaves]
            nodes.append(one([key + struct.pack(">I", at + 1) for at, key in enumerate(keys)], 0, 0, 2))
            root = len(nodes)
        about = struct.pack(
            ">HIIIIHHIIHIBBI", min(len(leaves), 2), root, len(records), 1 if leaves else 0, len(leaves),
            node, longest, len(nodes) + 1, 0, 0, 0, 0, 0, 2 if longest == 10 else 6
        )
        bits = len(nodes) + 1
        used = b"\xff" * (bits // 8) + bytes([0xFF00 >> bits % 8 & 0xFF])
        head = one([about.ljust(106, b"\0"), bytes(128), used.ljust(node - 256, b"\0")], 0, 1, 0)
        return head + b"".join(nodes)

    def key(folder: int, name: str) -> bytes:
        text = name.encode("utf-16-be")
        return struct.pack(">HIH", 6 + len(text), folder, len(text) // 2) + text

    def attribute(number: int, data: bytes, name: str = "com.apple.decmpfs") -> bytes:
        text = name.encode("utf-16-be")
        head = struct.pack(">HHIIH", 12 + len(text), 0, number, 0, len(text) // 2) + text
        if len(data) > 1500:
            return head + struct.pack(">II", 0x20, 0) + store(data)
        return head + struct.pack(">IQI", 0x10, 0, len(data)) + data

    def entry(number, mode, flags=0, special=0, kind=b"", data=b"", fork=b""):
        about = struct.pack(">HHII20x", 2, 0, 0, number) + struct.pack(">IIBBHI", 0, 0, 0, flags, mode, special)
        about += kind.ljust(16, b"\0") + bytes(24)
        return about + (data or bytes(80)) + (fork or bytes(80))

    rows = [((1, "Planted"), struct.pack(">HHII", 1, 0, 0, 2).ljust(88, b"\0"))]
    attributes = []
    linked = 0
    for name, value in attached.get("", {}).items():
        attributes.append(attribute(2, value, name))
    for folder, number, name, content in tree_of(files):
        for key_, value in attached.get(name, {}).items():
            attributes.append(attribute(number, value, key_))
        if content is None:
            rows.append(((folder, name), struct.pack(">HHII", 1, 0, 0, number).ljust(88, b"\0")))
            continue
        if how:
            about, fork = packed(content, how)
            fork += behind if fork else b""
            attributes.append(attribute(number, about))
            made = entry(number, 0o100644, 0x20, fork=store(fork, number, 0xFF))
        else:
            made = entry(number, 0o100644, data=store(content, number))
        # One of them has two names.
        if how == "zlib" and not linked:
            linked = number
            rows.append(((2, "\0\0\0\0HFS+ Private Data"), struct.pack(">HHII", 1, 0, 0, 18).ljust(88, b"\0")))
            rows.append(((18, f"iNode{number}"), made))
            made = entry(900, 0o100444, special=number, kind=b"hlnkhfs+")
            rows.append(((2, "again"), entry(901, 0o100444, special=number, kind=b"hlnkhfs+")))
        rows.append(((folder, name), made))
    # A link, a file with a second fork, and enough of them for more than one node.
    rows.append(((2, "link"), entry(902, 0o120755, data=store(leads, 902))))
    rows.append(((2, "icon"), entry(903, 0o100644, fork=store(b"An icon.", 903, 0xFF))))
    for number in range(20):
        rows.append(((2, f"text {number}"), entry(910 + number, 0o100644, data=store(b"Text.", 910 + number))))
    # How many entries a folder has.
    for at, (place, made) in enumerate(rows):
        if made[:2] == b"\0\1":
            count = sum(folder == struct.unpack(">I", made[8:12])[0] for (folder, _), _ in rows)
            rows[at] = (place, made[:4] + struct.pack(">I", count) + made[8:])
    # The way back from a number to its name.
    for (folder, name), made in list(rows):
        text = name.encode("utf-16-be")
        way = struct.pack(">HHIH", 2 + struct.unpack(">H", made[:2])[0], 0, folder, len(text) // 2)
        rows.append(((struct.unpack(">I", made[8:12])[0], ""), way + text))
    rows.sort(key=lambda row: (row[0][0], row[0][1].lower()))
    catalog = store(btree([key(*place) + about for place, about in rows], 516))
    attributes = store(btree(attributes, 266))
    longer.sort(key=lambda row: (row[4:8], row[2], row[8:12]))
    extents = store(btree(longer, 10))
    # Its head is there again, right before the end.
    blocks += [bytes(block)] * (1 if block > 512 else 2)
    head = struct.pack(">2sHI32x", b"HX" if scatter else b"H+", 5 if scatter else 4, 1 << 8)
    head += struct.pack(">II", block, len(blocks)).ljust(72, b"\0") + store(b"") + extents + catalog
    head += attributes + store(b"")
    whole = b"".join(blocks)
    return whole[:1024] + head.ljust(512, b"\0") + whole[1536:-1024] + head.ljust(512, b"\0") + bytes(512)


def wrapped(volume: bytes) -> bytes:
    """In the file system that came before it."""
    volume = aligned(volume, 4096)
    head = b"BD".ljust(20, b"\0") + struct.pack(">I4xH", 4096, 16)
    head = head.ljust(124, b"\0") + struct.pack(">2sHH", b"H+", 1, len(volume) // 4096)
    return bytes(1024) + head.ljust(16 * 512 + 4096 - 1024, b"\0") + volume + bytes(1024)


# APFS.


def apfs(
    files: dict[str, bytes],
    how: str = "",
    has_sums: bool = True,
    leads: bytes = b"etc/ssl",
    attached: dict[str, dict[str, bytes]] = {},
    behind: bytes = b"",
) -> bytes:
    block = 4096
    blocks: list[bytes] = [b""] * 8

    def whole(data: bytes, number: int, kind: int, time: int = 5, of: int = 0) -> bytes:
        """With the head that each block has, and its sum."""
        data = (bytes(8) + struct.pack("<QQII", number, time, kind, of) + data[32:]).ljust(block, b"\0")
        one = two = 0
        for (word,) in struct.iter_unpack("<I", data[8:]):
            one = (one + word) % 0xFFFFFFFF
            two = (two + one) % 0xFFFFFFFF
        low = 0xFFFFFFFF - (one + two) % 0xFFFFFFFF
        high = 0xFFFFFFFF - (one + low) % 0xFFFFFFFF
        return struct.pack("<II", low, high) + data[8:]

    def store(data: bytes) -> int:
        start = len(blocks)
        for at in range(0, len(data), block):
            blocks.append(data[at : at + block].ljust(block, b"\0"))
        return start

    def node(rows: list[tuple[bytes, bytes]], level: int, is_root: bool, is_fixed: bool, below=()) -> bytes:
        """The root also has the longest key and value, and how many entries and nodes there are."""
        flags = (1 if is_root else 0) | (2 if level == 0 else 0) | (4 if is_fixed else 0)
        table, keys, values = b"", b"", b""
        for key, value in rows:
            values = value + values
            if is_fixed:
                table += struct.pack("<HH", len(keys), len(values))
            else:
                table += struct.pack("<HHHH", len(keys), len(key), len(values), len(value))
            keys += key
        head = bytes(32) + struct.pack("<HHI", flags, level, len(rows)) + struct.pack("<HH", 0, len(table))
        head = head.ljust(56, b"\0") + table + keys
        about = b""
        if is_root:
            leaves = below or [rows]
            most = [max((len(row[at]) for leaf in leaves for row in leaf), default=0) for at in (0, 1)]
            sizes = (16, 16) if is_fixed else (0, 0)
            about = struct.pack("<6I", 0, block, *sizes, *most)
            about += struct.pack("<QQ", sum(map(len, leaves)), 1 + len(below))
        return head.ljust(block - len(values) - len(about), b"\0") + values + about

    def fits(rows: list[tuple[bytes, bytes]]) -> bool:
        return sum(len(key) + len(value) + 8 for key, value in rows) < block - 100

    def omap(places: dict[int, int]) -> int:
        """What is in no map has the place it is at for its number. With so few entries in
        a node, there are two levels of them."""
        rows = [(struct.pack("<QQ", key, 5), struct.pack("<IIQ", 0, block, at)) for key, at in sorted(places.items())]
        leaves = [rows[at : at + 2] for at in range(0, len(rows), 2)]
        if len(leaves) > 1:
            root = []
            for leaf in leaves:
                place = store(whole(node(leaf, 0, False, True), len(blocks), 0x40000003, of=11))
                root.append((leaf[0][0], struct.pack("<Q", place)))
            tree = node(root, 1, True, True, leaves)
        else:
            tree = node(rows, 0, True, True)
        tree = store(whole(tree, len(blocks), 0x40000002, of=11))
        head = bytes(32) + struct.pack("<IIII", 0, 0, 0x40000002, 0x40000002) + struct.pack("<Q", tree)
        return store(whole(head, len(blocks), 0x4000000B))

    records: list[tuple[int, int, bytes, bytes]] = []

    def record(number: int, kind: int, more: bytes, value: bytes) -> None:
        records.append((number, kind, struct.pack("<Q", kind << 60 | number) + more, value))

    def contents(number: int, data: bytes) -> bytes:
        # In two pieces, if there is enough for them.
        first = (len(data) // 2 + block - 1) // block * block
        for start, piece in [(0, data[:first]), (first, data[first:])]:
            if piece:
                size = len(aligned(piece, block))
                record(number, 8, struct.pack("<Q", start), struct.pack("<QQQ", size, store(piece), 0))
        return struct.pack("<QQQQQ", len(data), len(aligned(data, block)), 0, 0, 0)

    def inode(folder, number, mode, stream=b"", flags=0, sums=0) -> None:
        value = struct.pack("<QQ32xQiIIIIIHH8x", folder, number, 0, 1, 0, 0, flags, 0, 0, mode, 0)
        value = value[:92]
        if stream:
            # The name comes first in the list of what is behind.
            value += struct.pack("<HH", 2, 56) + struct.pack("<BBHBBH", 4, 2, 5, 8, 0, 40)
            value += b"name\0".ljust(8, b"\0") + stream
        elif sums:
            value += struct.pack("<HHBBHQ", 1, 8, 10, 0, 8, sums)
        else:
            value += struct.pack("<HH", 0, 0)
        record(number, 3, b"", value)

    def named(folder, name, number, kind, link=0) -> None:
        """A file with more than one name has a number for each of them."""
        name = name.encode() + b"\0"
        size = struct.pack("<I", len(name) | 0x1234 << 10) if has_sums else struct.pack("<H", len(name))
        value = struct.pack("<QQH", number, 0, kind)
        if link:
            value += struct.pack("<HHBBHQ", 1, 8, 1, 2, 8, link)
            record(number, 5, struct.pack("<Q", link), struct.pack("<QH", folder, len(name)) + name)
            record(link, 12, b"", struct.pack("<Q", number))
        record(folder, 9, size + name, value)

    def attribute(number, name, value, flags=2) -> None:
        name = name.encode() + b"\0"
        record(number, 4, struct.pack("<H", len(name)) + name, struct.pack("<HH", flags, len(value)) + value)

    def attach(number, path) -> None:
        for at, (name, value) in enumerate(attached.get(path, {}).items()):
            if len(value) > 1500:
                stream = contents(number + 700 + at, value)
                attribute(number, name, struct.pack("<Q", number + 700 + at) + stream, 1)
            else:
                attribute(number, name, value)

    # How much is in the folder on top.
    inode(1, 2, 0o040755, sums=960)
    record(960, 10, b"", struct.pack("<QQQQ", 31, 150, 0, 1))
    attach(2, "")
    for folder, number, name, content in tree_of(files):
        attach(number, name)
        named(folder, name, number, 4 if content is None else 8)
        if content is None:
            inode(folder, number, 0o040755)
        elif how:
            about, fork = packed(content, how)
            inode(folder, number, 0o100644, flags=0x20)
            attribute(number, "com.apple.decmpfs", about)
            if fork:
                stream = contents(number + 500, fork + behind)
                attribute(number, "com.apple.ResourceFork", struct.pack("<Q", number + 500) + stream, 1)
        else:
            inode(folder, number, 0o100644, contents(number, content))
    named(2, "link", 902, 10)
    inode(2, 902, 0o120755)
    attribute(902, "com.apple.fs.symlink", leads + b"\0")
    for number in range(30):
        named(2, f"text {number}", 910 + number, 8, 0 if number else 950)
        inode(2, 910 + number, 0o100644, contents(910 + number, b"Text."))
    named(2, "text again", 910, 8, 951)
    record(910, 6, b"", struct.pack("<I", 1))
    # How many entries a folder has, and how many names a file.
    for at, (number, kind, key, value) in enumerate(records):
        if kind == 3:
            is_folder = value[80:82] == struct.pack("<H", 0o040755)
            named_by = [row for row in records if row[1] == 9]
            if is_folder:
                count = sum(row[0] == number for row in named_by)
            else:
                count = sum(row[3][:8] == struct.pack("<Q", number) for row in named_by)
            records[at] = (number, kind, key, value[:56] + struct.pack("<i", count) + value[60:])
    records.sort(key=lambda row: (row[0], row[1], row[2][8:] if row[1] != 8 else row[2][8:16]))

    leaves, now = [], []
    for _, _, key, value in records:
        if not fits(now + [(key, value)]):
            leaves.append(now)
            now = []
        now.append((key, value))
    leaves.append(now)
    places = {}
    for index, leaf in enumerate(leaves):
        places[1100 + index] = store(whole(node(leaf, 0, False, False), 1100 + index, 3, of=14))
    root = [(leaf[0][0], struct.pack("<Q", 1100 + index)) for index, leaf in enumerate(leaves)]
    places[1099] = store(whole(node(root, 1, True, False, leaves), 1099, 2, of=14))
    volume = bytes(32) + struct.pack("<4sIQQQ", b"APSB", 0, 0, 0, 9 if has_sums else 0)
    volume = volume.ljust(128, b"\0") + struct.pack("<QQ", omap(places), 1099)
    volume = volume.ljust(264, b"\0") + struct.pack("<Q", 1)
    volume = volume.ljust(704, b"\0") + b"Planted\0"
    map_at = omap({1026: store(whole(volume, 1026, 13))})

    def head(newest: bool) -> bytes:
        """An older one has its map where nothing is."""
        data = bytes(32) + struct.pack("<4sIQ", b"NXSB", block, len(blocks)).ljust(72, b"\0")
        data += struct.pack("<IIQQ", 4, 0, 1, 0).ljust(56, b"\0") + struct.pack("<Q", map_at if newest else 1 << 40)
        data = data.ljust(184, b"\0") + struct.pack("<Q", 1026)
        data = data[:96] + struct.pack("<Q", 6 if newest else 5) + data[104:]
        return whole(data, 1, 0x80000001, 5 if newest else 4)

    # The first block is often an older one, and the last can be cut off.
    blocks[0] = head(False)
    blocks[1] = whole(b"", 0, 0)
    blocks[2] = head(True)
    blocks[3] = b"\x01" * 32 + b"NXSB" + b"\x02" * (block - 36)
    blocks = [aligned(piece, block) or bytes(block) for piece in blocks]
    return b"".join(blocks)


# Whole disks, and images of them.


def apple_disk(volume: bytes, kind: str) -> list[tuple[str, int, bytes]]:
    volume = aligned(volume, SECTOR)
    sectors = len(volume) // SECTOR
    head = struct.pack(">2sHI", b"ER", SECTOR, 64 + sectors).ljust(SECTOR, b"\0")
    table = b""
    for name, start, size in [("Apple_partition_map", 1, 63), (kind, 64, sectors)]:
        entry = struct.pack(">2sHIII", b"PM", 0, 2, start, size) + b"disk image".ljust(32, b"\0")
        table += (entry + name.encode().ljust(32, b"\0")).ljust(SECTOR, b"\0")
    return [("Driver Descriptor Map", 0, head), ("Apple", 1, table.ljust(63 * SECTOR, b"\0")), (kind, 64, volume)]


def new_disk(volume: bytes) -> list[tuple[str, int, bytes]]:
    volume = aligned(volume, SECTOR)
    last = 40 + len(volume) // SECTOR - 1
    entry = b"\xef\x57\x34\x7c\0\0\xaa\x11\xaa\x11\0\x30\x65\x43\xec\xac" + b"\x07" * 16
    entry += struct.pack("<QQQ", 40, last, 0)

    def head(here: int, copy: int, table: int) -> bytes:
        places = struct.pack("<QQQQ16sQ", here, copy, 34, last, b"\x05" * 16, table)
        head = struct.pack("<8sIIII", b"EFI PART", 1 << 16, 92, 0, 0) + places + struct.pack("<III", 128, 128, 0)
        return head.ljust(SECTOR, b"\0")

    old = bytes(446) + struct.pack("<B3xB3xII", 0, 0xEE, 1, last + 33) + bytes(48) + b"\x55\xaa"
    table = entry.ljust(32 * SECTOR, b"\0")
    return [
        ("Protective Master Boot Record", 0, old),
        ("GPT Header", 1, head(1, last + 33, 2)),
        ("GPT Partition Data", 2, table),
        ("Apple_APFS", 40, volume),
        ("Backup GPT Table", last + 1, table),
        ("Backup GPT Header", last + 33, head(last + 33, 1, last + 1)),
    ]


def dmg(disk: list[tuple[str, int, bytes]], how: str) -> bytes:
    pack = {
        "plain": (1, bytes),
        "adc": (0x80000004, adc),
        "zlib": (0x80000005, lambda data: zlib.compress(data, 9)),
        "bzip2": (0x80000006, bz2.compress),
        "lzfse": (0x80000007, lzfse),
        "xz": (0x80000008, lzma.compress),
    }[how]
    data, parts, end = b"", [], 0
    for index, (name, first, content) in enumerate(disk):
        rows, count = b"", 0
        for at in range(0, len(content), CHUNK):
            piece = content[at : at + CHUNK]
            row = (at // SECTOR, len(piece) // SECTOR)
            if not any(piece):
                rows += struct.pack(">IIQQQQ", index % 2 * 2, 0, *row, 0, 0)
            else:
                small = pack[1](piece)
                rows += struct.pack(">IIQQQQ", pack[0], 0, *row, len(data), len(small))
                data += small
            count += 1
        size = len(content) // SECTOR
        rows += struct.pack(">IIQQQQ", 0xFFFFFFFF, 0, size, 0, len(data), 0)
        head = struct.pack(">4sIQQQII", b"mish", 1, first, size, 0, 2056, index).ljust(200, b"\0")
        table = head + struct.pack(">I", count + 1) + rows
        parts.append({"Attributes": "0x0050", "CFName": name, "Data": table, "ID": str(index), "Name": name})
        end = max(end, first + size)
    more = {"blkx": parts, "plst": [{"Attributes": "0x0050", "Data": bytes(8), "ID": "0", "Name": ""}]}
    more["TEXT"] = [{"Attributes": "0x0000", "Data": b"Terms.", "ID": "5000", "Name": "English"}]
    listed = plistlib.dumps({"resource-fork": more})
    foot = struct.pack(">4sIIIQQQQQII", b"koly", 4, 512, 1, 0, 0, len(data), 0, 0, 1, 1)
    foot = foot.ljust(216, b"\0") + struct.pack(">QQ", len(data), len(listed))
    foot = foot.ljust(488, b"\0") + struct.pack(">IQ", 1, end)
    return data + listed + foot.ljust(512, b"\0")


# Installers.


def cpio(files: dict[str, bytes]) -> bytes:
    out = b""
    for number, (name, content) in enumerate([*files.items(), ("TRAILER!!!", b"")]):
        name = (name if name == "TRAILER!!!" else f"./{name}").encode() + b"\0"
        mode = 0o100644 if content else 0
        out += b"070707" + b"".join(b"%06o" % n for n in (0, number, mode, 0, 0, 1, 0))
        out += b"%011o%06o%011o" % (0, len(name), len(content)) + name + content
    return aligned(out, 512)


def pbzx(data: bytes) -> bytes:
    out = b"pbzx" + struct.pack(">Q", CHUNK)
    for at in range(0, len(data), CHUNK):
        piece = data[at : at + CHUNK]
        # The last one is kept as it is.
        small = lzma.compress(piece) if at == 0 else piece
        out += struct.pack(">QQ", len(piece), len(small)) + small
    return out


def hidden(certificate: bytes) -> bytes:
    """A certificate at each place of an installer that is no file."""
    text = zlib.compress(b"Text.")
    size = len(certificate)
    # Behind the packed bytes of the file, as its attribute, and in between.
    heap = bytes(20) + text + certificate + certificate + certificate
    at = 20 + len(text) + size
    listed = f"""<?xml version="1.0" encoding="UTF-8"?>
<xar><toc><checksum style="sha1"><offset>0</offset><size>20</size></checksum>
<file id="1"><name>a.txt</name><type>file</type><data><length>{at - 20}</length><offset>20</offset>
<size>5</size><encoding style="application/x-gzip"/></data>
<ea id="0"><name>user.cert</name><length>{size}</length><offset>{at}</offset><size>{size}</size>
<encoding style="application/octet-stream"/></ea></file>
<note>{certificate.decode()}</note></toc></xar>"""
    small = zlib.compress(listed.encode())
    return struct.pack(">4sHHQQI", b"xar!", 28, 1, len(small), len(listed), 1) + small + heap


def pkg(files: dict[str, bytes], payload, certificate: bytes, leads: str = "../planted.pkg") -> bytes:
    script = b"#!/bin/sh\nopenssl genrsa -out /etc/planted.key 2048\n"
    inside = {
        "Bom": (b"BOMStore" + bytes(24), "x-bzip2", bz2.compress),
        "Payload": (payload(cpio(files)), "octet-stream", bytes),
        "Scripts": (gzip.compress(cpio({"postinstall": script}), mtime=0), "octet-stream", bytes),
        "PackageInfo": (b"<pkg-info/>", "x-gzip", zlib.compress),
    }
    heap, rows = bytes(20), ""
    for number, (name, (content, how, pack)) in enumerate(inside.items()):
        small = pack(content)
        rows += f'<file id="{number + 2}"><data><length>{len(small)}</length><offset>{len(heap)}</offset>'
        rows += f'<size>{len(content)}</size><encoding style="application/{how}"/></data>'
        rows += f"<type>file</type><name>{name}</name></file>"
        heap += small
    text = base64.b64encode(certificate).decode()
    listed = f"""<?xml version="1.0" encoding="UTF-8"?>
<xar><toc><checksum style="sha1"><offset>0</offset><size>20</size></checksum>
<signature style="RSA"><offset>0</offset><size>20</size><KeyInfo><X509Data>
<X509Certificate>{text}</X509Certificate></X509Data></KeyInfo></signature>
<file id="1"><type>directory</type><name>planted.pkg</name>{rows}
<file id="9"><type>symlink</type><link type="directory">{leads}</link><name>link</name></file></file></toc></xar>"""
    small = zlib.compress(listed.encode())
    return struct.pack(">4sHHQQI", b"xar!", 28, 1, len(small), len(listed), 1) + small + heap


def main(root: Path, out: Path, images: Path) -> None:
    files = [path for path in sorted(root.rglob("*")) if path.is_file() and not path.is_symlink()]
    files = {path.relative_to(root).as_posix(): path.read_bytes() for path in files}
    lines = files["etc/ssl/cert.pem"].decode().split("-----")[2]
    certificate = base64.b64decode(lines)
    text = files["etc/ssl/cert.pem"]
    few = {"lib/a.txt": b"Text.", "lib/long.txt": b"Some text.\n" * 20000}
    attached = {
        "": {"user.cert": text},
        "lib": {"user.cert": text},
        "a.txt": {
            "com.apple.FinderInfo": bytes(32),
            "com.apple.cs.CodeSignature": b"\xfa\xde\x0b\x01",
            "user.cert": text,
            "user.long": b"Text.\n" * 500 + text,
        },
    }
    (out / "planted.pkg").write_bytes(pkg(files, lambda data: gzip.compress(data, mtime=0), certificate))
    (out / "planted.dmg").write_bytes(dmg(apple_disk(hfs(files), "Apple_HFS"), "zlib"))
    (out / "planted-apfs.dmg").write_bytes(dmg(new_disk(apfs(files)), "lzfse"))
    for name, image in {
        "pbzx.pkg": pkg(files, pbzx, certificate),
        "bzip2.dmg": dmg(apple_disk(hfs(files, "zlib"), "Apple_HFS"), "bzip2"),
        "xz.dmg": dmg(new_disk(apfs(files, "lzvn", False)), "xz"),
        "adc.dmg": dmg(apple_disk(hfs(files, "lzfse", 512, True), "Apple_HFSX"), "adc"),
        "plain.dmg": dmg([("whole disk", 0, wrapped(hfs(files, "lzvn")))], "plain"),
        "apfs.img": apfs(files, "zlib"),
        "scattered.img": hfs(files, "", 512, True),
        "links.pkg": pkg({}, pbzx, certificate, "Resources/away"),
        "links.hfs": hfs({}, leads=b"etc/away"),
        "apps.hfs": hfs({}, leads=b"/Applications"),
        "links.apfs": apfs({}, leads=b"etc/away"),
        "hidden.hfs": hfs(few, "zlib", attached=attached, behind=text),
        "hidden.apfs": apfs(few, "lzfse", attached=attached, behind=text),
        "hidden.pkg": hidden(text),
    }.items():
        (images / name).write_bytes(image)


main(*map(Path, sys.argv[1:]))
