"""Pack only the source files under src/secret-generators. Never run them.

To regenerate the one-letter bundle with esbuild 0.28.2, run from the repository root:
esbuild tests/corpus/src/secret-generators/compact/index.js --bundle --minify --format=iife --outfile=tests/corpus/src/secret-generators/clean/compact.min.js
Then run python tests/corpus/secret-generators.py.
"""

from pathlib import Path
from zipfile import ZipFile, ZipInfo


here = Path(__file__).resolve().parent
for case in ("planted", "clean"):
    with ZipFile(here / "built" / f"secret-generators-{case}.zip", "w") as archive:
        for path in sorted((here / "src" / "secret-generators" / case).iterdir()):
            archive.writestr(ZipInfo(path.name), path.read_bytes().replace(b"\r\n", b"\n"))
