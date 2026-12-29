"""Copy settings fixtures that programs read as written."""

from pathlib import Path
from shutil import copyfile

here = Path(__file__).resolve().parent
for folder in ("generic", "tls-groups"):
    for source in sorted((here / "src/settings" / folder).iterdir()):
        copyfile(source, here / "built" / source.name)
