"""Make the planted and clean password-stretching source archives."""
from pathlib import Path
from zipfile import ZipFile, ZipInfo

built = Path(__file__).resolve().parent / "built"


def archive(name, files):
    with ZipFile(built / f"{name}.zip", "w") as out:
        for path, contents in files.items():
            out.writestr(ZipInfo(path), contents)


archive("stretch-python", {"derive.py": """\
from hashlib import pbkdf2_hmac as stretch, scrypt

COUNT = 10_000
MEMORY = (1 << 16)

def keys(word, material, configured):
    stretch("sha256", word, material, COUNT)
    stretch("sha256", word, material, 0x4e20); stretch("sha256", word, material, 30_000)
    stretch("sha256", word, material, iterations=configured)
    scrypt(word, salt=material, n=MEMORY, r=8, p=2)
"""})
archive("stretch-python-clean", {"derive.py": """\
def stretch(word, material, count):
    return word, material, count

stretch("a", "b", 10_000)
"""})
