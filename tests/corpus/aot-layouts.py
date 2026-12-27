#!/usr/bin/env python3
"""Build small layout models. No output of this script is a compiler artifact."""

import gzip
from pathlib import Path
from struct import pack, pack_into


OUT = Path(__file__).parent / "built"
PE_BASE = 0x140000000
PE_RVA = 0x1000
FROZEN = 0x100
JAVA_PROPERTIES = (
    b"\0com.oracle.svm.core.VM.Java.Version\0"
    b"\0com.oracle.svm.core.VM.Target.Platform\0"
)


def module(frozen_at=0, frozen_size=0):
    return (
        pack("<4sHHIHBB", b"RTR\0", 16, 0, 0, 2, 24, 1)
        + pack("<IIQQ", 204, 0, 0, 0)
        + pack("<IIQQ", 206, 1, frozen_at, frozen_at + frozen_size)
    )


def elf(data):
    header = pack(
        "<16sHHIQQQIHHHHHH",
        b"\x7fELF\x02\x01\x01", 2, 62, 1, 0, 64, 0, 0, 64, 56, 1, 64, 0, 0,
    )
    segment = pack("<II6Q", 1, 6, 120, 0x400000, 0x400000, len(data), len(data), 1)
    return header + segment + data


def pe(section, data, imports=0, sbom=None):
    raw_size = (len(data) + 0x1FF) & ~0x1FF
    header = bytearray(0x200)
    header[:2] = b"MZ"
    pack_into("<I4x", header, 60, 64)
    pack_into("<4sHHIIIHH", header, 64, b"PE\0\0", 0x8664, 1 + (sbom is not None), 0, 0, 0, 240, 2)
    opt = 88
    pack_into("<H", header, opt, 0x20B)
    pack_into("<QII", header, opt + 24, PE_BASE, 0x1000, 0x200)
    pack_into("<II", header, opt + 56, 0x3000 if sbom is not None else 0x2000, 0x200)
    pack_into("<I", header, opt + 108, 16)
    if imports:
        pack_into("<II", header, opt + 120, PE_RVA + imports, 40)
    pack_into(
        "<8sIIII12xI", header, opt + 240,
        section, len(data), PE_RVA, raw_size, len(header), 0xC0000040,
    )
    image_data = data.ljust(raw_size, b"\0")
    if sbom is not None:
        size = (len(sbom) + 0x1FF) & ~0x1FF
        pack_into(
            "<8sIIII12xI", header, opt + 280,
            b".sbom", len(sbom), 0x2000, size, len(header) + raw_size, 0x40000040,
        )
        image_data += sbom.ljust(size, b"\0")
    return bytes(header) + image_data


def cng():
    # An object with a UTF-16 string and a real import table naming the provider API.
    frozen = pack("<QI", 0, 6) + "SHA256\0".encode("utf-16le")
    data = bytearray(0x200)
    data[:64] = module(PE_BASE + PE_RVA + FROZEN, len(frozen))
    data[FROZEN:FROZEN + len(frozen)] = frozen
    pack_into("<5I", data, 0x40, PE_RVA + 0x70, 0, 0, PE_RVA + 0x90, PE_RVA + 0x80)
    pack_into("<Q", data, 0x70, PE_RVA + 0xA0)
    pack_into("<Q", data, 0x80, PE_RVA + 0xA0)
    data[0x90:0x9B] = b"bcrypt.dll\0"
    hint = b"\0\0BCryptOpenAlgorithmProvider\0"
    data[0xA0:0xA0 + len(hint)] = hint
    return pe(b".data", data, imports=0x40)


def main():
    shim = b"CryptoNative_EvpSha256"
    provider = b"sun.security.provider.SHA2$SHA256"
    java = JAVA_PROPERTIES + pack("<I", len(provider)) + provider + b"\0"
    sbom = gzip.compress(
        b'{"bomFormat":"CycloneDX","components":[{"group":"org.bouncycastle","name":"bcprov-jdk18on"}]}',
        mtime=0,
    )
    # Use the Windows gzip header byte in the PE model on every build host.
    sbom = sbom[:9] + b"\x0a" + sbom[10:]
    for name, data in {
        "aot-layout-dotnet-linux": elf(module() + bytes([2 * len(shim)]) + shim),
        "aot-layout-dotnet-windows.exe": cng(),
        "aot-layout-graal-linux": elf(java),
        "aot-layout-graal-windows.exe": pe(b".svm_hea", java, sbom=sbom),
        "aot-layout-dotnet-clean": elf(module() + b"\0CryptoNative_EvpSha256\0"),
        "aot-layout-graal-clean": elf(JAVA_PROPERTIES + b"\0" + provider + b"\0"),
    }.items():
        (OUT / name).write_bytes(data)


if __name__ == "__main__":
    main()
