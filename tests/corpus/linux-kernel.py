"""Pack the Linux Crypto API source fixtures without running them."""

from pathlib import Path
from tarfile import TarFile, TarInfo


def pack(root: Path, out: Path) -> None:
    with TarFile(out, "w") as archive:
        for path in sorted(root.iterdir()):
            if path.is_file():
                entry = TarInfo(path.name)
                with path.open("rb") as source:
                    entry.size = path.stat().st_size
                    archive.addfile(entry, source)


corpus = Path(__file__).resolve().parent
source = corpus / "src" / "linux-kernel"
pack(source, corpus / "built" / "linux-kernel-source.tar")
pack(source / "clean", corpus / "built" / "linux-kernel-clean.tar")
