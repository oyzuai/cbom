"""Copy settings fixtures that programs read as written."""

from pathlib import Path
from shutil import copyfile

here = Path(__file__).resolve().parent
for directory in ["generic", "signature-names", "tls-groups"]:
    for source in sorted((here / "src/settings" / directory).iterdir()):
        copyfile(source, here / "built" / source.name)
