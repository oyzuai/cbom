"""Scan published files, check their saved CBOMs, and optionally compare a base build.

From the repository root, run:
python tests/corpus/rules-named-tls.py ./target/debug/oyzu-cbom [BASE_BINARY]

The checked-in JAR and DLL were made by compilers. To rebuild just the fixtures
with OpenJDK 25.0.2 and .NET SDK 10.0.100, run these from the repository root:
    mkdir -p target/named-tls-proof/java
    javac -g:source,lines --release 17 -d target/named-tls-proof/java tests/corpus/src/java/planted/ex/Names.java
    jar --create --file target/named-tls-proof/names.jar -C target/named-tls-proof/java .
    cp -R tests/corpus/src/dotnet/planted target/named-tls-proof/dotnet
    (cd target/named-tls-proof/dotnet && dotnet publish --nologo -o ../dll)
Pass the resulting names.jar or dll/Planted.dll to the same scanner.

With the same JDK and SDK, the following Bash commands build a JVM call
without line numbers and a .NET call with a typed authentication argument.

mkdir -p target/named-tls-proof/no-lines
cat > target/named-tls-proof/no-lines/Shared.java <<'JAVA'
import javax.net.ssl.SSLSocket;
class Shared {
    void configure(SSLSocket socket, String[] options) {
        socket.setEnabledProtocols(new String[]{"TLSv1.2"});
        socket.setEnabledProtocols(options);
    }
}
JAVA
javac -g:none --release 17 target/named-tls-proof/no-lines/Shared.java

dotnet new classlib --framework net10.0 --no-restore -n TlsAuthentication -o target/named-tls-proof/auth
cat > target/named-tls-proof/auth/Class1.cs <<'CS'
using System.Net.Security;
using System.Security.Authentication;
public static class TlsExample {
    public static void Connect(SslStream stream) {
        stream.AuthenticateAsClient("example.com", null, SslProtocols.Tls, true);
    }
}
CS
dotnet build target/named-tls-proof/auth/TlsAuthentication.csproj -c Release
python tests/corpus/rules-named-tls.py ./target/debug/oyzu-cbom --compiler-fixtures
"""

import argparse
import json
import shutil
import subprocess
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory
from urllib.request import urlretrieve


ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "target" / "named-tls-proof"
PUBLISHED = {
    "ab.c": "https://raw.githubusercontent.com/apache/httpd/2.4.7/support/ab.c",
    "s_client.c": "https://raw.githubusercontent.com/openssl/openssl/OpenSSL_1_0_2u/apps/s_client.c",
}
ANSWERS = ("broken", "kept", "unknown")


def run(binary, *arguments):
    result = subprocess.run([binary, *arguments], capture_output=True, timeout=120)
    if result.returncode not in (0, 3):
        raise RuntimeError((arguments, result.returncode, result.stderr.decode(errors="replace")))
    return json.loads(result.stdout)


def where(path):
    """Source has to be asked for, and is a folder."""
    if path.suffix in (".py", ".c", ".java", ".go", ".cs", ".vb"):
        folder = OUT / "one"
        shutil.rmtree(folder, ignore_errors=True)
        folder.mkdir(parents=True)
        shutil.copy(path, folder)
        return "--source", folder
    return (path,)


def scan(binary, path, rules):
    return run(binary, "scan", "--rules", rules, "--format", "json", *where(path))


def by_rule(report):
    return {row["id"]: row for row in report["rules"]}


def real_files(binary):
    rules = OUT / "proof.jsonl"
    rules.write_text(
        "".join(
            json.dumps({
                "id": name,
                "because": "Read the configured version.",
                "protocol_version": version,
            }) + "\n"
            for name, version in (("tls10", "TLS 1.0"), ("tls11", "TLS 1.1"),
                                  ("tls12", "TLS 1.2"), ("tls13", "TLS 1.3"))
        ),
        encoding="utf-8",
    )
    with TemporaryDirectory(dir=OUT) as scratch:
        inputs = Path(scratch)
        for name, url in PUBLISHED.items():
            urlretrieve(url, inputs / name)
        for path, expected in (
            (inputs / "ab.c", ("tls10", "tls11", "tls12")),
            (inputs / "s_client.c", ("tls10", "tls11", "tls12")),
            (ROOT / "tests/corpus/built/Planted.dll", ("tls12",)),
            (ROOT / "tests/corpus/built/planted.jar", ("tls13",)),
            (ROOT / "tests/corpus/built/android-debug.apk", ()),
        ):
            saved_bom = inputs / "saved.cdx.json"
            subprocess.run(
                [binary, "scan", "--output", saved_bom, *where(path)],
                check=True,
                timeout=120,
            )
            live = scan(binary, path, rules)
            saved = run(binary, "check", "--rules", rules, "--format", "json", saved_bom)
            assert live == saved, path
            print(path.name, {key: row["broken"] for key, row in by_rule(live).items()})
            for version in expected:
                assert by_rule(live)[version]["broken"] > 0, (path, live)


def compare(base, head, allowed_losses=()):
    files = subprocess.check_output(["git", "ls-files", "-z", "tests/corpus"], cwd=ROOT)
    totals = {scope: [Counter(), Counter()] for scope in ("built", "other corpus files")}
    losses = []
    acknowledged = set()
    for name in files.decode().split("\0"):
        if not name:
            continue
        path = ROOT / name
        scope = "built" if name.startswith("tests/corpus/built/") else "other corpus files"
        before, after = (by_rule(scan(binary, path, "broken-today")) for binary in (base, head))
        for counts, rows in zip(totals[scope], (before, after)):
            counts["files"] += 1
            for answer in ANSWERS:
                counts[answer] += sum(row[answer] for row in rows.values())
        for rule, row in before.items():
            current = after[rule]
            for key in ANSWERS:
                if row[key] != current[key]:
                    print(f"{name} {rule} {key} {row[key]} -> {current[key]}")
            if row["broken"] > current["broken"]:
                loss = (name, rule, row["broken"], current["broken"])
                if loss in allowed_losses:
                    acknowledged.add(loss)
                    print(f"{name} {rule} reason {allowed_losses[loss]}")
                else:
                    losses.append(loss)
    for scope, (before, after) in totals.items():
        print(scope, "before", dict(before), "after", dict(after))
    assert not losses, losses
    assert acknowledged == set(allowed_losses), set(allowed_losses) - acknowledged


def compiler_fixtures(binary):
    java = by_rule(scan(binary, OUT / "no-lines" / "Shared.class", OUT / "proof.jsonl"))
    tls10 = java["tls10"]
    assert tls10["kept"] == 0 and tls10["broken"] == 0, tls10
    assert any("Shared.class" in word for word in tls10["unknown_at"]), tls10
    assert java["tls12"]["broken"] == 1, java["tls12"]
    dotnet = by_rule(scan(
        binary,
        OUT / "auth" / "bin" / "Release" / "net10.0" / "TlsAuthentication.dll",
        "broken-today",
    ))["tls10"]
    assert dotnet["broken"] == 1, dotnet


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("head", type=Path)
    parser.add_argument("base", nargs="?", type=Path)
    parser.add_argument("--compiler-fixtures", action="store_true")
    parser.add_argument("--allow-losses", type=Path, help="JSON rows [file, rule, before, after, reason]")
    args = parser.parse_args()
    OUT.mkdir(parents=True, exist_ok=True)
    if args.base:
        exceptions = {}
        if args.allow_losses:
            for name, rule, before, after, reason in json.loads(args.allow_losses.read_text(encoding="utf-8")):
                assert reason.strip() and (name, rule, before, after) not in exceptions
                exceptions[name, rule, before, after] = reason
        compare(args.base.resolve(), args.head.resolve(), exceptions)
    real_files(args.head.resolve())
    if args.compiler_fixtures:
        compiler_fixtures(args.head.resolve())
