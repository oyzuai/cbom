#!/usr/bin/env python3
"""Build planted and clean x64 images on Linux or Windows with the local toolchain.

Requires the .NET SDK 10.0.101, Oracle GraalVM JDK 25.0.1, Node.js 22.24.0
and the platform linker (.NET and GraalVM Windows builds use the x64 developer
environment). Run from the repository with the toolchain already on PATH:

    python tests/corpus/build-aot.py path/to/scratch

The output stays in scratch until the images have been checked and recorded in
cases.json. This script never runs the programs it builds.
"""

from pathlib import Path
import os
import platform
import shutil
import subprocess
import sys


HERE = Path(__file__).resolve().parent
SOURCE = HERE / "src" / "aot"
SDK = "10.0.101"


def run(*command, **kwargs):
    return subprocess.run(command, check=True, **kwargs)


def pack(program, output):
    with program.open("rb") as data, output.with_suffix(output.suffix + ".zst").open("wb") as zstd:
        run("node", HERE / "zstd.js", stdin=data, stdout=zstd)


def main(work):
    host = platform.system()
    if host not in ("Linux", "Windows") or platform.machine().lower() not in ("x86_64", "amd64"):
        raise SystemExit("Run on an x64 Linux or Windows host.")
    rid = "win-x64" if host == "Windows" else "linux-x64"
    suffix = ".exe" if host == "Windows" else ""
    work.mkdir(parents=True, exist_ok=False)
    (work / "global.json").write_text(
        '{"sdk":{"version":"' + SDK + '","rollForward":"disable"}}\n', encoding="utf-8"
    )
    os.environ["DOTNET_CLI_TELEMETRY_OPTOUT"] = "1"
    os.environ["DOTNET_NOLOGO"] = "1"
    native = "native-image.cmd" if host == "Windows" else "native-image"
    version = run(native, "--version", capture_output=True, text=True)
    if "25.0.1" not in version.stdout or "GraalVM" not in version.stdout:
        raise SystemExit(f"Expected Oracle GraalVM JDK 25.0.1, got {version.stdout.strip()}")

    classes = work / "classes"
    classes.mkdir()
    run("javac", "-d", classes, SOURCE / "Planted.java", SOURCE / "Clean.java", cwd=work)
    for kind in ("Planted", "Clean"):
        project = work / kind
        project.mkdir()
        shutil.copyfile(SOURCE / "NativeAot.csproj", project / "NativeAot.csproj")
        shutil.copyfile(SOURCE / (kind + ".cs"), project / "Program.cs")
        dotnet = project / "publish"
        run("dotnet", "publish", "-maxcpucount:6", "-c", "Release", "-r", rid, "-o", dotnet,
            cwd=project)
        pack(dotnet / ("NativeAot" + suffix), work / f"dotnet-aot-{rid}-{kind.lower()}{suffix}")
        graal = f"graal-aot-{rid}-{kind.lower()}"
        sbom = "embed" if kind == "Planted" else "false"
        run(native, "--no-fallback", "-Os", "-J-Xmx3g", "--parallelism=6", f"--enable-sbom={sbom}",
            "-cp", "classes", "-o", graal, kind, cwd=work)
        pack(work / (graal + suffix), work / (graal + suffix))


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit(__doc__)
    main(Path(sys.argv[1]).resolve())
