"""Pack the source fixtures and extract small, unmodified publisher class files."""

import io
import sys
from pathlib import Path
from zipfile import ZipFile, ZipInfo


HERE = Path(__file__).resolve().parent


def pack(destination, members):
    with ZipFile(destination, "w") as archive:
        for name, data in sorted(members):
            entry = ZipInfo(name, (2026, 1, 1, 0, 0, 0))
            entry.create_system = 0
            archive.writestr(entry, data)


def sources():
    source = HERE / "src/java/newer-algorithms"
    for fixture, files in {
        "java-newer-algorithms": ["NewAlgorithms.java"],
        "kotlin-newer-algorithms": ["NewAlgorithms.kt"],
        "java-newer-algorithms-clean": ["Clean.java", "Clean.kt"],
    }.items():
        pack(
            HERE / "built" / f"{fixture}.zip",
            [(name, (source / name).read_bytes().replace(b"\r\n", b"\n")) for name in files],
        )


def published(packages):
    fixture = HERE / "published" / "java-newer-algorithms"
    fixture.mkdir(parents=True, exist_ok=True)
    with ZipFile(packages / "bc.jar") as bc:
        falcon = "org/bouncycastle/pqc/jcajce/spec/FalconParameterSpec.class"
        (fixture / "FalconParameterSpec.class").write_bytes(bc.read(falcon))
        (fixture / "BouncyCastle-LICENSE.md").write_bytes((packages / "bc-LICENSE.md").read_bytes())
    with ZipFile(packages / "androidx.aar") as aar:
        license = "META-INF/androidx/security/security-crypto/LICENSE.txt"
        (fixture / "AndroidX-LICENSE.txt").write_bytes(aar.read(license).rstrip() + b"\n")
        with ZipFile(io.BytesIO(aar.read("classes.jar"))) as classes:
            for name in ("MasterKey$KeyScheme.class", "EncryptedFile$FileEncryptionScheme.class"):
                (fixture / name).write_bytes(classes.read(f"androidx/security/crypto/{name}"))


if __name__ == "__main__":
    sources()
    if len(sys.argv) > 1:
        published(Path(sys.argv[1]))
