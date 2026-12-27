"""Make the planted and clean password-stretching source archives."""
import subprocess
import sys
from base64 import b64encode
from pathlib import Path
from tempfile import TemporaryDirectory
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

archive("stretch-node", {"derive.cjs": """\
const { pbkdf2Sync, scryptSync, argon2Sync } = require("node:crypto");
const count = 10_000;
function keys(word, material, configured) {
    pbkdf2Sync(word, material, count, 32, "sha256");
    pbkdf2Sync(word, material, 0x4e20, 32, "sha256");
    pbkdf2Sync(word, material, configured, 32, "sha256");
    scryptSync(word, material, 32, {N: 1 << 16, blockSize: 8, p: 2});
    scryptSync(word, material, 32, {});
    argon2Sync("argon2id", {message: word, nonce: material, memory: 65536, passes: 3, parallelism: 4, tagLength: 32});
}
"""})
archive("stretch-node-clean", {"derive.cjs": """\
function local(value, count) {
    return [value, count];
}
local("a", 10_000);
"""})

JAVA = """\
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

class Derive {
    private static final int COUNT = 10_000;

    void keys(char[] word, byte[] material, int configured) throws Exception {
        SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        factory.generateSecret(new PBEKeySpec(word, material, COUNT, 256));
        factory.generateSecret(new PBEKeySpec(word, material, 1 << 16));
        factory.generateSecret(new PBEKeySpec(word, material, configured));
    }
}
"""
JAVA_CLEAN = """\
class Derive {
    static int rounds(int value) {
        return value;
    }
}
"""
archive("stretch-java-source", {"Derive.java": JAVA})
archive("stretch-java-clean-source", {"Derive.java": JAVA_CLEAN})

CSHARP = """\
using System.Security.Cryptography;

class Derive {
    public static void Keys(string word, byte[] material, int configured) {
        var a = new Rfc2898DeriveBytes(word, material, 10_000);
        var b = new Rfc2898DeriveBytes(word, material, configured);
        var c = new Rfc2898DeriveBytes(word, material);
    }
}
"""
archive("stretch-csharp-source", {"Derive.cs": CSHARP})
archive("stretch-csharp-clean-source", {"Derive.cs": "class Derive { int Count() { return 10000; } }\n"})

GO = """\
package main

import (
    "crypto/sha256"
    "golang.org/x/crypto/argon2"
    "golang.org/x/crypto/bcrypt"
    kdf "golang.org/x/crypto/pbkdf2"
    "golang.org/x/crypto/scrypt"
)

const n = 1 << 16

func keys(word, material []byte, configured int) {
    _ = kdf.Key(word, material, 10_000, 32, sha256.New)
    _ = kdf.Key(word, material, configured, 32, sha256.New)
    _, _ = scrypt.Key(word, material, n, 8, 2, 32)
    _ = argon2.IDKey(word, material, 3, 0x10000, 4, 32)
    _, _ = bcrypt.GenerateFromPassword(word, 10)
}
"""
archive("stretch-go-source", {"main.go": GO})
archive("stretch-go-clean-source", {"main.go": "package main\nfunc main() { _ = 10_000 }\n"})

C_SOURCE = """\
#include <openssl/evp.h>

static const int written = 0x2710;

void keys(const char *word, const unsigned char *material, unsigned char *out, int configured) {
    PKCS5_PBKDF2_HMAC(word, -1, material, 16, written, EVP_sha256(), 32, out);
    PKCS5_PBKDF2_HMAC(word, -1, material, 16, (1 << 16), EVP_sha256(), 32, out);
    PKCS5_PBKDF2_HMAC(word, -1, material, 16, configured, EVP_sha256(), 32, out);
}
"""
archive("stretch-c-source", {"derive.c": C_SOURCE})
archive("stretch-c-clean-source", {"derive.c": "int count(void) { return 10000; }\n"})

# These records are synthetic. Their opaque fields are encodings of made-up
# words, and are present only to exercise the readers of stored hash formats.
def opaque(word):
    return b64encode(word.encode("ascii")).decode("ascii").rstrip("=")

BCRYPT_BODY = opaque("glimnorkingquosthrindlewumpflinderblortle")[:53]
ARGON_FIELDS = opaque("quastlement") + "$" + opaque("splimwiffleglunter")
SHA_FIELDS = opaque("shromfleep") + "$" + opaque("plithermubblefozzlening")
archive("stretch-settings", {"shadow": (
    "synthetic-a:$2y$10$" + BCRYPT_BODY + ":1::::::\n"
    "synthetic-b:$argon2id$v=19$m=65536,t=3,p=4$" + ARGON_FIELDS + ":1::::::\n"
    "synthetic-c:$6$rounds=5000$" + SHA_FIELDS + ":1::::::\n"
    "synthetic-d:$6$" + SHA_FIELDS + ":1::::::\n"
)})
archive("stretch-settings-clean", {"shadow": "synthetic:!:1::::::\n"})

archive("stretch-php", {"derive.php": """\
<?php
function derive($word, $configured) {
    $count = 10;
    password_hash($word, PASSWORD_BCRYPT, ['cost' => $count]);
    password_hash($word, PASSWORD_BCRYPT);
    password_hash($word, PASSWORD_ARGON2ID, ['memory_cost' => 1 << 16, 'time_cost' => 3, 'threads' => 4]);
    password_hash($word, PASSWORD_BCRYPT, ['cost' => $configured]);
}
"""})
archive("stretch-php-clean", {"derive.php": "<?php function count_words($word) { return strlen($word); }\n"})

archive("stretch-ruby", {"derive.rb": """\
require 'openssl'
require 'bcrypt'

def keys(word, material, configured)
  count = 10_000
  OpenSSL::KDF.pbkdf2_hmac(word, salt: material, iterations: count, length: 32, hash: 'SHA256')
  OpenSSL::PKCS5.pbkdf2_hmac_sha1(word, material, configured, 32)
  OpenSSL::KDF.scrypt(word, salt: material, N: 1 << 16, r: 8, p: 2, length: 32)
  BCrypt::Password.create(word, cost: 10)
end
"""})
archive("stretch-ruby-clean", {"derive.rb": "def count_words(word)\n  word.size\nend\n"})

archive("stretch-rust-source", {"src/lib.rs": """\
use bcrypt::hash as make;
use pbkdf2::pbkdf2_hmac;
use sha2::Sha256;

const COUNT: u32 = 10_000;
pub fn keys(word: &[u8], material: &[u8], configured: u32) {
    let _ = make(word, 10);
    let _ = pbkdf2_hmac::<Sha256>(word, material, COUNT, &mut [0; 32]);
    let _ = pbkdf2_hmac::<Sha256>(word, material, configured, &mut [0; 32]);
    let _ = scrypt::Params::new(16, 8, 2);
    let _ = argon2::Params::new(1 << 16, 3, 4, None);
}
"""})
archive("stretch-rust-clean-source", {"src/lib.rs": "pub fn count() -> u32 { 10_000 }\n"})

# Optional compiler evidence, using JDK 25.0.5 and .NET SDK 10.0.100.
# Run: python tests/corpus/build-stretch.py --compiled
# Then scan the resulting files as data. Building them never runs them.
if "--compiled" in sys.argv:
    with TemporaryDirectory(prefix="stretch-fixtures-", dir=built.parent) as tmp:
        work = Path(tmp)
        java = work / "Derive.java"
        java.write_text(JAVA, encoding="utf-8")
        subprocess.run(
            ["javac", "-g:source,lines", "--release", "17", "-d", str(work), str(java)],
            check=True,
        )
        archive("stretch-java-classes", {"Derive.class": (work / "Derive.class").read_bytes()})
        project = work / "Derive.csproj"
        project.write_text(
            '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup>'
            '<TargetFramework>net10.0</TargetFramework>'
            '</PropertyGroup></Project>\n',
            encoding="utf-8",
        )
        (work / "Derive.cs").write_text(CSHARP, encoding="utf-8")
        subprocess.run(
            [
                "dotnet", "build", str(project), "-c", "Release", "-o", str(work / "out"),
                # Its symbols would name the folder that it was made in.
                "-p:DebugType=none",
            ],
            check=True,
        )
        archive("stretch-dotnet-assembly", {"Derive.dll": (work / "out/Derive.dll").read_bytes()})
