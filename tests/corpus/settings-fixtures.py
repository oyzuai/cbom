"""Copy the plain settings and TOML fixtures, which programs read as written."""

from pathlib import Path
from shutil import copyfile

here = Path(__file__).resolve().parent
for source in sorted((here / "src/settings/generic").iterdir()):
    copyfile(source, here / "built" / source.name)
