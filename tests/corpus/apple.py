"""Puts programs for macOS into the files that Apple's tools make: an app for
iPhones, the same as an app store encrypts it, a Mac app and a static library
for two processors."""

import hashlib
import plistlib
import struct
import subprocess
import sys
import zipfile
from pathlib import Path

HEADER = 32
SEGMENT, BUILD_VERSION, SIGNATURE, ENCRYPTION = 0x19, 0x32, 0x1D, 0x2C
IOS = 2
PAGE = 4096
ROOM = 8192


def commands(program):
    count = struct.unpack_from("<I", program, 16)[0]
    at = HEADER
    for _ in range(count):
        command, size = struct.unpack_from("<II", program, at)
        yield command, at
        at += size


def place(program, wanted):
    return next(at for command, at in commands(program) if command == wanted)


def segment(program, name):
    for command, at in commands(program):
        if command == SEGMENT and program[at + 8 : at + 24].rstrip(b"\0") == name:
            return at


def for_iphone(program):
    """The compiler here makes programs for macOS only. Those for iPhones differ
    in the system that they name."""
    program = bytearray(program)
    struct.pack_into("<I", program, place(program, BUILD_VERSION) + 8, IOS)
    return bytes(program)


def add(program, command, *values):
    """One more command, where the linker left room."""
    count, length = struct.unpack_from("<II", program, 16)
    end, size = HEADER + length, 8 + 4 * len(values)
    code = struct.unpack_from("<I", program, segment(program, b"__TEXT") + 72 + 48)[0]
    assert end + size <= code and not any(program[end : end + size])
    struct.pack_into(f"<{2 + len(values)}I", program, end, command, size, *values)
    struct.pack_into("<II", program, 16, count + 1, length + size)


def encrypted(program):
    """The code can't be read any more, and a command says so."""
    program = bytearray(program)
    section = segment(program, b"__TEXT") + 72
    size, start = struct.unpack_from("<QI", program, section + 40)
    add(program, ENCRYPTION, start, size, 1, 0)
    noise = hashlib.shake_256(b"an app store").digest(size)
    program[start : start + size] = noise
    return bytes(program)


def part(magic, content):
    return struct.pack(">II", magic, 8 + len(content)) + content


def split(der):
    """The first value, taken apart into its tag and content, and what is behind it."""
    size, start = der[1], 2
    if size >= 0x80:
        start += size - 0x80
        size = int.from_bytes(der[2:start], "big")
    return der[:1], der[start : start + size], der[start + size :]


def with_open_lengths(message):
    """How Apple's codesign writes a signature: the outer parts don't say how long
    they are, and end with two zeros. It takes apart what `openssl cms` writes
    today, at fixed places."""
    def opened(tag, *parts):
        return tag + b"\x80" + b"".join(parts) + bytes(2)

    outer, content, _ = split(message)
    kind = content[: 2 + content[1]]
    inner, content, _ = split(content[len(kind) :])
    data, content, _ = split(content)
    # Its version and digests.
    first = content[: 3 + 2 + content[4]]
    about, what, rest = split(content[len(first) :])
    return opened(outer, kind, opened(inner, opened(data, first, opened(about, what), rest)))


def signed(program, name):
    """With the signature of a person, and not only the digests that the linker
    puts there."""
    program = bytearray(program)
    if SIGNATURE not in dict(commands(program)):
        program += bytes(-len(program) % 16)
        add(program, SIGNATURE, len(program), 0)
    at = place(program, SIGNATURE)
    start = struct.unpack_from("<I", program, at + 8)[0]
    struct.pack_into("<I", program, at + 12, ROOM)
    end = segment(program, b"__LINKEDIT")
    offset = struct.unpack_from("<Q", program, end + 40)[0]
    struct.pack_into("<Q", program, end + 48, start + ROOM - offset)
    del program[start:]

    pages = [program[i : i + PAGE] for i in range(0, start, PAGE)]
    digests = b"".join(hashlib.sha256(page).digest() for page in pages)
    identity = f"com.example.{name}".encode() + b"\0"
    fixed = 44
    directory = part(
        0xFADE0C02,
        struct.pack(
            ">7I4BI", 0x20001, 0, fixed + len(identity), fixed, 0, len(pages), start, 32, 2, 0, 12, 0
        )
        + identity
        + digests,
    )
    message = subprocess.run(
        ["openssl", "cms", "-sign", "-binary", "-outform", "DER", "-md", "sha256"]
        + ["-signer", "signer.pem", "-inkey", "key.pem"],
        input=directory,
        capture_output=True,
        check=True,
    ).stdout
    message = part(0xFADE0B01, with_open_lengths(message))
    first = 12 + 2 * 8
    index = struct.pack(">I4I", 2, 0, first, 0x10000, first + len(directory))
    block = part(0xFADE0CC0, index + directory + message)
    assert len(block) <= ROOM
    return bytes(program + block.ljust(ROOM, b"\0"))


def universal(arm, intel):
    """One file for two processors."""
    start, out, header = 1 << 14, b"", struct.pack(">II", 0xCAFEBABE, 2)
    for kind, below, content in ((0x01000007, 3, intel), (0x0100000C, 0, arm)):
        header += struct.pack(">5I", kind, below, start + len(out), len(content), 14)
        out += content.ljust(-(-len(content) >> 14 << 14), b"\0")
    return header.ljust(start, b"\0") + out


def about(name, kind="APPL"):
    keys = {
        "CFBundleExecutable": name,
        "CFBundleIdentifier": f"com.example.{name}",
        "CFBundlePackageType": kind,
        "CFBundleShortVersionString": "1.0",
    }
    return plistlib.dumps(keys, fmt=plistlib.FMT_BINARY)


def resources(files):
    """What a signature says of the other files."""
    listed = {name: {"hash2": hashlib.sha256(data).digest()} for name, data in files.items()}
    return plistlib.dumps({"files2": listed, "rules2": {"^.*": True}})


def write(path, files):
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as out:
        for name, data in files.items():
            entry = zipfile.ZipInfo(name)
            entry.compress_type = zipfile.ZIP_DEFLATED
            entry.external_attr = 0o755 << 16
            out.writestr(entry, data)


def main(out):
    read = lambda name: Path(name).read_bytes()
    vault, store = (for_iphone(read(f"{name}-aarch64")) for name in ("vault", "store"))
    for name, change in (("Vault.ipa", lambda it: it), ("VaultFromStore.ipa", encrypted)):
        framework = "Frameworks/Store.framework/"
        app = {
            "Info.plist": about("Vault"),
            framework + "Info.plist": about("Store", "FMWK"),
            framework + "Store": signed(change(store), "Store"),
        }
        app["_CodeSignature/CodeResources"] = resources(app)
        app["Vault"] = signed(change(vault), "Vault")
        write(out / name, {f"Payload/Vault.app/{path}": data for path, data in app.items()})

    both = universal(*(signed(read(f"vault-{it}"), "Vault") for it in ("aarch64", "x86_64")))
    contents = {"Info.plist": about("Vault"), "PkgInfo": b"APPL????", "MacOS/Vault": both}
    write(out / "Vault-mac.zip", {f"Vault.app/Contents/{path}": data for path, data in contents.items()})
    library = universal(*(read(f"libvault-{it}.a") for it in ("aarch64", "x86_64")))
    write(out / "Vault.xcframework.zip", {"Vault.xcframework/macos-arm64_x86_64/libVault.a": library})


main(Path(sys.argv[1]))
