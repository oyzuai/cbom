#!/bin/sh
# Run here with the .NET 8.0.408 SDK. Only the three sample methods are built.
set -eu
out=$PWD
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
for lang in CS VB FS; do
  ext=$(printf %s "$lang" | tr A-Z a-z)
  mkdir "$lang"
  cp "$out/Hash.$ext" "$lang"
  project="$lang/$lang.${ext}proj"
  cat > "$project" <<END
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <TargetFramework>net8.0</TargetFramework>
    <EnableDefaultCompileItems>false</EnableDefaultCompileItems>
    <PathMap>$PWD/$lang=/_/sample</PathMap>
    <NuGetAudit>false</NuGetAudit>
  </PropertyGroup>
  <ItemGroup><Compile Include="Hash.$ext" /></ItemGroup>
</Project>
END
  dotnet build "$project" -c Release -o built
  cp "built/$lang.dll" "built/$lang.pdb" "$out/"
done
dotnet build CS/CS.csproj -c Release -o embedded -t:Rebuild -p:DebugType=embedded
cp embedded/CS.dll "$out/embedded.dll"
