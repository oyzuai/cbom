#!/usr/bin/env python3
"""Pack C# fixtures without running them.

For the compiled sample, use .NET SDK 8.0.408 through the managed toolchain.
From the repository root on Linux:

    work=$(mktemp -d "$PWD/.dotnet-library-fixture.XXXXXX")
    cp tests/corpus/src/dotnet/library-meanings/{Calls.cs,Calls.csproj} "$work/"
    dotnet new globaljson --sdk-version 8.0.408 --roll-forward disable --output "$work"
    (cd "$work" && dotnet build Calls.csproj --configuration Release --output out)
    cp "$work/out/Calls.dll" tests/corpus/built/dotnet-library-calls.dll
    rm -r "$work"

The DLL is optional until the compiler is available. The source ZIPs are
complete fixtures and do not require the SDK.
"""

from pathlib import Path
from zipfile import ZipFile, ZipInfo


here = Path(__file__).resolve().parent
sources = here / "src/dotnet/library-meanings"
for fixture, files in {
    "dotnet-library-calls": ("Calls.cs", "External.cs", "Imports.cs", "LocalTool.cs", "SodiumLocal.cs"),
    "dotnet-library-clean": ("Clean.cs", "LocalTool.cs"),
}.items():
    with ZipFile(here / "built" / f"{fixture}.zip", "w") as archive:
        for file in files:
            entry = ZipInfo(file)
            entry.create_system = 0
            archive.writestr(entry, (sources / file).read_bytes().replace(b"\r\n", b"\n"))
