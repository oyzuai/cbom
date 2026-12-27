from pathlib import Path
from zipfile import ZipFile, ZipInfo


def pack(destination, members):
    with ZipFile(destination, "w") as archive:
        for name, data in sorted(members):
            entry = ZipInfo(name, (2026, 1, 1, 0, 0, 0))
            entry.create_system = 0
            archive.writestr(entry, data)


if __name__ == "__main__":
    here = Path(__file__).resolve().parent
    sources = here / "src/java/newer-algorithms"
    for fixture, files in {
        "java-newer-algorithms": ["NewAlgorithms.java"],
        "kotlin-newer-algorithms": ["NewAlgorithms.kt"],
        "java-newer-algorithms-clean": ["Clean.java", "Clean.kt"],
    }.items():
        pack(
            here / "built" / f"{fixture}.zip",
            [(name, (sources / name).read_bytes().replace(b"\r\n", b"\n")) for name in files],
        )
